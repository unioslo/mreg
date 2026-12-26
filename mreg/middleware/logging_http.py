"""Middleware to handle logging of HTTP requests and responses."""
import http
import logging
from time import monotonic
import uuid
from typing import Callable, cast

import structlog
import sentry_sdk
from django.conf import settings
from django.http import HttpRequest, HttpResponse

mreg_logger = structlog.getLogger("mreg.http")

LOGMAP = {
    "ERROR": logging.ERROR,
    "CRITICAL": logging.CRITICAL,
    "WARNING": logging.WARNING,
    "INFO": logging.INFO,
    "DEBUG": logging.DEBUG,
}


def _scrub_http_event(event, hint):
    """Keep traceback locations without raw input, breadcrumbs or local values."""
    for key in ("request", "breadcrumbs", "extra", "user", "logentry", "message"):
        event.pop(key, None)
    for item in event.get("exception", {}).get("values", ()):
        item.pop("value", None)
        for frame in item.get("stacktrace", {}).get("frames", ()):
            frame.pop("vars", None)
    return event


class LoggingMiddleware:
    """Middleware to log HTTP requests and responses.

    This middleware checks the status code of the response and logs a message
    based on the response code range (success, redirection, client error, or server error).
    The time it took to process the response is also logged.
    """

    def __init__(self, get_response: Callable[[HttpRequest], HttpResponse]) -> None:
        """Initialize the middleware.

        :param get_response: A reference to the next middleware or view in the chain.
        """
        self.get_response = get_response

    def __call__(self, request: HttpRequest) -> HttpResponse:
        """Process the request and log the response.

        :param request: The incoming request.
        :return: A response object
        """
        start_time = monotonic()

        try:
            self.log_request(request)
            try:
                response = self.get_response(request)
            except Exception as exc:
                try:
                    self.log_exception(request, exc, start_time)
                except Exception:
                    # A telemetry failure must never replace the application exception.
                    pass
                raise
            return self.log_response(request, response, start_time)
        finally:
            structlog.contextvars.clear_contextvars()

    def _get_request_header(
        self, request: HttpRequest, header_key: str, meta_key: str
    ) -> str:
        """Get the value of a header from the request, either via headers or META."""
        if hasattr(request, "headers"):
            return request.headers.get(header_key)

        return request.META.get(meta_key)

    def log_request(self, request: HttpRequest) -> None:
        """Log the request."""
        request_id = self._get_request_header(
            request, "x-request-id", "HTTP_X_REQUEST_ID"
        ) or str(uuid.uuid4())
        correlation_id = self._get_request_header(
            request, "x-correlation-id", "HTTP_X_CORRELATION_ID"
        )
        structlog.contextvars.bind_contextvars(request_id=request_id)
        if correlation_id:
            structlog.contextvars.bind_contextvars(correlation_id=correlation_id)

        remote_ip = request.META.get("REMOTE_ADDR")

        # Check for a proxy address
        x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
        if x_forwarded_for:
            proxy_ip = x_forwarded_for.split(",")[0]
        else:
            proxy_ip = ""

        mreg_logger.bind(
            method=request.method,
            remote_ip=remote_ip,
            proxy_ip=proxy_ip,
            request_size=request.META.get("CONTENT_LENGTH"),
        ).info("request")

    def log_response(
        self, request: HttpRequest, response: HttpResponse, start_time: float
    ) -> HttpResponse:
        """Log the response."""
        end_time = monotonic()
        status_code = response.status_code
        run_time_ms = (end_time - start_time) * 1000

        status_label = cast(str, http.client.responses[status_code])

        if status_code in range(200, 399):
            log_level = logging.INFO
        elif status_code in range(400, 499):
            log_level = logging.WARNING
        else:
            log_level = logging.ERROR

        extra_data = {}

        if run_time_ms >= settings.REQUESTS_THRESHOLD_VERY_SLOW:
            extra_data["original_log_level"] = log_level
            extra_data["very_slow_response"] = True
            log_level = LOGMAP[settings.REQUESTS_LOG_LEVEL_VERY_SLOW.upper()]
        elif run_time_ms >= settings.REQUESTS_THRESHOLD_SLOW:
            extra_data["original_log_level"] = log_level
            extra_data["slow_response"] = True
            log_level = LOGMAP[settings.REQUESTS_LOG_LEVEL_SLOW.upper()]

        mreg_logger.bind(
            user=getattr(getattr(request, "user", None), "username", None),
            method=request.method,
            status_code=status_code,
            status_label=status_label,
            route=getattr(getattr(request, "resolver_match", None), "view_name", None),
            response_size=response.get("Content-Length"),
            **extra_data,
            run_time_ms=round(run_time_ms, 2),
        ).log(log_level, "response")

        contextvars = structlog.contextvars.get_contextvars()
        response["X-Request-ID"] = contextvars["request_id"]
        if "correlation_id" in contextvars:
            response["X-Correlation-ID"] = contextvars["correlation_id"]

        return response

    def log_exception(self, request: HttpRequest, exception: Exception, start_time: float) -> None:
        """Log an exception that occurred during request processing."""
        end_time = monotonic()
        run_time_ms = (end_time - start_time) * 1000

        context = {
            "method": request.method,
            "route": getattr(getattr(request, "resolver_match", None), "view_name", None),
            "run_time_ms": round(run_time_ms, 2),
            "exception_type": type(exception).__name__,
        }
        mreg_logger.bind(**context).error("Unhandled exception occurred")
        with sentry_sdk.new_scope() as scope:
            scope.add_event_processor(_scrub_http_event)
            scope.set_context("http", context)
            sentry_sdk.capture_exception(exception)
