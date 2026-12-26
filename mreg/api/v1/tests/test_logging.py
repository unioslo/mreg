"""Test logging middleware and logging output."""


import io
import logging
from types import SimpleNamespace
from typing import List
from unittest.mock import MagicMock, patch

from django.contrib.auth import get_user_model
from django.http import HttpRequest, HttpResponse
from django.test import SimpleTestCase
from structlog import get_logger
from structlog.testing import capture_logs

from mreg.api.v1.tests.tests import MregAPITestCase
from mreg.log_processors import (
    RequestColorTracker,
    collapse_request_id_processor,
    filter_sensitive_data,
    reorder_keys_processor,
)
from mreg.middleware.logging_http import LoggingMiddleware, _scrub_http_event
from mreg.models.base import ExpiringToken


class CustomLogHandler(logging.Handler):
    """Custom log handler to capture logs for testing."""

    def __init__(self) -> None:
        super().__init__()
        self.logs: List[str] = []

    def emit(self, record: logging.LogRecord) -> None:
        """Capture a log record.

        :param record: The log record to capture.
        """
        self.logs.append(self.format(record))


class SensitiveDataProcessorTests(SimpleTestCase):
    def test_base_token_event(self):
        for model in ("Token", "TokenProxy"):
            event = {"model": model, "_str": "secret-canary-key", "id": "secret-canary-key"}
            self.assertNotIn("secret-canary-key", str(filter_sensitive_data(None, None, event)))

    def test_redacts_password_from_json_string(self):
        event = {
            "path": "/api/token-auth/",
            "method": "POST",
            "event": "request",
            "content": '{"username":"alice","password":"secret"}',
        }

        processed = filter_sensitive_data(None, None, event)

        self.assertNotIn("content", processed)

    def test_omits_token_response(self):
        token = "abcdefghijklmnopqrstuvwxyz"
        event = {
            "path": "/api/token-auth/",
            "method": "POST",
            "event": "response",
            "content": f'{{"token":"{token}"}}',
        }

        processed = filter_sensitive_data(None, None, event)

        self.assertNotIn("content", processed)


class LoggingMiddlewareUnitTests(SimpleTestCase):
    def test_response_exception_is_logged_and_reraised(self):
        error = RuntimeError("response failed")
        middleware = LoggingMiddleware(MagicMock(side_effect=error))
        request = HttpRequest()
        request.method = "GET"
        request.path_info = "/example"
        request._body = b""
        request.user = SimpleNamespace(username="test-user")

        with patch("mreg.middleware.logging_http.sentry_sdk.capture_exception") as capture_exception:
            with capture_logs() as logs:
                with self.assertRaisesRegex(RuntimeError, "response failed"):
                    middleware(request)

        self.assertEqual(logs[-1]["event"], "Unhandled exception occurred")
        self.assertEqual(logs[-1]["exception_type"], "RuntimeError")
        capture_exception.assert_called_once_with(error)
        self.assertNotIn("response failed", str(logs))

    def test_failure_and_cleanup(self):
        from structlog.contextvars import get_contextvars

        request = HttpRequest()
        request.path_info = "/admin/login/"
        request.META["QUERY_STRING"] = "key=canary"
        request._body = b"password=canary"
        middleware = LoggingMiddleware(MagicMock(side_effect=ValueError("canary")))
        with patch("mreg.middleware.logging_http.sentry_sdk.new_scope", side_effect=RuntimeError), capture_logs() as logs:
            with self.assertRaisesRegex(ValueError, "canary"):
                middleware(request)
        self.assertNotIn("canary", str(logs))
        self.assertNotIn("request_id", get_contextvars())

    def test_sentry_event_removes_automatic_request_details(self):
        frame = {"vars": {"body": "canary"}, "function": "view"}
        value = {"value": "canary", "stacktrace": {"frames": [frame]}}
        event = {"request": {"data": "canary"}, "exception": {"values": [value]}}
        self.assertNotIn("canary", str(_scrub_http_event(event, {})))
        self.assertEqual(frame, {"function": "view"})


class TestLoggingInternals(MregAPITestCase):
    """Test internals in the logging framework."""

    def test_reorder_keys_processor(self) -> None:
        """Test that the keys are reordered properly."""
        # Simulate a logging event
        event = {
            "event": "Event 1",
            "request_id": "request_id",
            "another_key": "value",
        }

        # Process the event
        processed_event = reorder_keys_processor(None, None, event)

        # Check that request_id is the first key
        first_key = next(iter(processed_event.keys()))
        self.assertEqual(first_key, "request_id")

    def test_collapse_request_id_processor(self):
        """Test that the request ID is collapsed properly."""
        testcases = [
            ("", "..."),  # length 0
            ("12345", "..."),  # length 5
            ("1234567890", "..."),  # length 10
            ("12345678901", "123...901"),  # length 11
            ("12345678901234567890", "123...890"),  # length 20
        ]

        for original_request_id, expected_request_id in testcases:
            # Simulate a logging event
            event = {"event": "Event 1", "request_id": original_request_id}

            # Process the event
            processed_event = collapse_request_id_processor(None, None, event)

            # Check that the request ID has been replaced and properly formatted
            self.assertEqual(processed_event["request_id"], expected_request_id)

    def test_filtering_of_sensitive_data(self):
        """Test that sensitive data is filtered correctly."""
        source_dicts = [
            {
                "model": "ExpiringToken",
                "_str": "1234567890123456789012345678901234567890",
                "id": "1234567890123456789012345678901234567890",
            },
            {
                "model": "ExpiringToken",
                "_str": "123456789",
                "id": "123456789",
            },
            {
                "model": "Session",
                "_str": "123456789012345678901234567890123456789a",
                "id": "123456789012345678901234567890123456789a",
            },
        ]

        expected_dicts = [
            {
                "model": "ExpiringToken",
                "_str": "123...890",
                "id": "123...890",
            },
            {
                "model": "ExpiringToken",
                "_str": "...",
                "id": "...",
            },
            {
                "model": "Session",
                "_str": "123...89a",
                "id": "123...89a",
            },
        ]

        for source_dict, expected_dict in zip(source_dicts, expected_dicts):
            self.assertEqual(
                filter_sensitive_data(None, None, source_dict), expected_dict
            )

    def test_binary_request_body(self) -> None:
        """Test logging of a request with a binary body."""
        middleware = LoggingMiddleware(MagicMock())

        def mock_get_response(_):
            return HttpResponse(status=200)

        middleware.get_response = mock_get_response

        with capture_logs() as cap_logs:
            get_logger().bind()
            request = HttpRequest()
            request._read_started = False
            request.user = get_user_model().objects.get(username="superuser")

            # Mock a binary request body
            binary_body = b"\x80abc\x01\x02\x03\x04\x05"
            request._stream = io.BytesIO(binary_body)

            middleware(request)

            self.assertFalse(request._read_started)
            self.assertNotIn("content", cap_logs[0])


class TestLoggingMiddleware(MregAPITestCase):
    """Test logging middleware."""

    def test_run_time_ms_escalation(self):
        """Test run_time_ms escalation for logging levels."""
        middleware = LoggingMiddleware(MagicMock())

        # mock the get_response method to return a response with a specified status code and delay
        def mock_get_response(_):
            return HttpResponse(status=200)

        middleware.get_response = mock_get_response

        # test the behavior of the logging system with different delays
        delay_responses = [
            (0.1, "info"),
            (0.25, "info"),
            (0.5, "info"),
            (1.0, "warning"),
            (2.0, "warning"),
            (5.0, "critical"),
            (5.5, "critical"),
        ]

        for delay, expected_level in delay_responses:
            with patch("mreg.middleware.logging_http.monotonic", side_effect=[0.875, 0.875 + delay]):
                with capture_logs() as cap_logs:
                    get_logger().bind()
                    request = HttpRequest()
                    request._body = b"Some request body"
                    request.user = get_user_model().objects.get(username="superuser")
                    middleware(request)
                    # cap_logs[0] is the request, cap_logs[1] is the response
                    self.assertEqual(cap_logs[1]["log_level"], expected_level)
                    self.assertEqual(cap_logs[1]["run_time_ms"], 1000 * delay)

    def test_return_500_error(self) -> None:
        """Test middleware returning 500 error."""
        middleware = LoggingMiddleware(MagicMock())

        def mock_get_response(_):
            return HttpResponse(status=500)

        middleware.get_response = mock_get_response

        with capture_logs() as cap_logs:
            get_logger().bind()
            request = HttpRequest()
            request._read_started = False
            request._stream = io.BytesIO(b"request body")  # mock the _stream attribute
            request.user = get_user_model().objects.get(username="superuser")
            middleware(request)
            self.assertEqual(cap_logs[1]["status_code"], 500)

    def test_proxy_ip_in_logs(self) -> None:
        """Check that a proxy IP is logged."""
        middleware = LoggingMiddleware(MagicMock())

        def mock_get_response(_):
            return HttpResponse(status=500)

        middleware.get_response = mock_get_response

        with capture_logs() as cap_logs:
            get_logger().bind()
            request = HttpRequest()
            request._read_started = False
            request._stream = io.BytesIO(b"request body")
            request.user = get_user_model().objects.get(username="superuser")
            request.META["HTTP_X_FORWARDED_FOR"] = "192.0.2.0"  # set a proxy IP
            middleware(request)
            self.assertEqual(cap_logs[0]["proxy_ip"], "192.0.2.0")

    def test_request_color_tracker(self) -> None:
        """Test that the request color tracker works as expected."""
        color_tracker = RequestColorTracker()

        events = [
            {"request_id": "abc123", "event": "Event 1"},
            {"request_id": "def456", "event": "Event 2"},
            {"request_id": "abc123", "event": "Event 3"},
            {"request_id": "abc123", "event": "Event 3"},
            {"request_id": "ghi789", "event": "Event 3"},
        ]

        expected_colors = [
            color_tracker.COLORS[0],
            color_tracker.COLORS[1],
            color_tracker.COLORS[0],
            color_tracker.COLORS[0],
            color_tracker.COLORS[2],
        ]

        for i, event in enumerate(events):
            expected_color = expected_colors[i]
            colored_bubble = color_tracker._colorize(expected_color, " • ")
            expected_event = colored_bubble + event["event"]
            colored_event = color_tracker(None, None, event)

            self.assertEqual(colored_event["event"], expected_event)

    # We can't use capture_logs() as we need processors to run, so we use
    # a custom handler instead.
    def test_auth_secrets_not_in_log(self) -> None:
        """Test to ensure that sensitive authentication secrets are not logged."""

        handler = CustomLogHandler()
        logger = get_logger("mreg.http")
        logger.setLevel(logging.DEBUG)  # Make sure we capture all logs
        handler.setLevel(logging.DEBUG)  # Ditto for the handler
        logger.addHandler(handler)

        try:
            logger.bind()
            the_password = "test"  # because we can't easily extract it from self.user

            self.assert_post_and_200(
                "/api/token-auth/",
                {"username": self.user.username, "password": the_password},
            )

            the_token = ExpiringToken.objects.get(user=self.user).key

            req = handler.logs[0]
            res = handler.logs[1]

            self.assertNotIn(the_password, req)
            self.assertNotIn(the_token, res)
            self.assertNotIn("content", req)
            self.assertNotIn("content", res)

        finally:
            logger.removeHandler(handler)

    def test_no_correlation_id_in_request(self) -> None:
        """Test middleware behavior when no correlation_id is provided."""
        middleware = LoggingMiddleware(MagicMock())

        def mock_get_response(_):
            return HttpResponse(status=200)

        middleware.get_response = mock_get_response

        with capture_logs() as cap_logs:
            get_logger().bind()
            request = HttpRequest()
            request._read_started = False
            request._stream = io.BytesIO(b"request body")
            request.user = get_user_model().objects.get(username="superuser")
            # Don't set x-correlation-id header
            response = middleware(request)

            # Verify that correlation_id is not in request log
            self.assertNotIn("correlation_id", cap_logs[0])
            # Verify that X-Correlation-ID header is not in response
            self.assertNotIn("X-Correlation-ID", response)

    def test_request_without_headers_attribute(self) -> None:
        """Test _get_request_header when request has no headers attribute."""
        middleware = LoggingMiddleware(MagicMock())

        # Create a mock request without the headers attribute
        request = MagicMock(spec=['META', 'user', 'method', 'path_info', 'body', '_read_started', '_stream'])
        request.META = {
            'HTTP_USER_AGENT': 'TestAgent/1.0',
            'HTTP_X_REQUEST_ID': 'test-request-id',
        }
        request.user = get_user_model().objects.get(username="superuser")
        request.method = 'GET'
        request.path_info = '/test/'
        request.body = b'test body'

        # Call _get_request_header - should use META fallback
        user_agent = middleware._get_request_header(request, "user-agent", "HTTP_USER_AGENT")
        self.assertEqual(user_agent, "TestAgent/1.0")

        request_id = middleware._get_request_header(request, "x-request-id", "HTTP_X_REQUEST_ID")
        self.assertEqual(request_id, "test-request-id")

    def test_with_correlation_id_in_request(self) -> None:
        """Test middleware behavior when correlation_id is provided."""
        middleware = LoggingMiddleware(MagicMock())

        def mock_get_response(_):
            return HttpResponse(status=200)

        middleware.get_response = mock_get_response

        request = HttpRequest()
        request._read_started = False
        request._stream = io.BytesIO(b"request body")
        request.user = get_user_model().objects.get(username="superuser")
        # Set x-correlation-id header via META (before Django creates headers attribute)
        request.META["HTTP_X_CORRELATION_ID"] = "test-correlation-id"
        # Ensure request has headers attribute pointing to META
        from django.http.request import HttpHeaders
        request.headers = HttpHeaders(request.META)

        response = middleware(request)

            # Verify that X-Correlation-ID header is in the response.
        self.assertEqual(response["X-Correlation-ID"], "test-correlation-id")

    def test_return_400_error(self) -> None:
        """Test middleware returning 400 client error."""
        middleware = LoggingMiddleware(MagicMock())

        def mock_get_response(_):
            return HttpResponse(status=400)

        middleware.get_response = mock_get_response

        with capture_logs() as cap_logs:
            get_logger().bind()
            request = HttpRequest()
            request._read_started = False
            request._stream = io.BytesIO(b"request body")
            request.user = get_user_model().objects.get(username="superuser")
            middleware(request)
            # Response log should have warning level for 4xx errors
            self.assertEqual(cap_logs[1]["log_level"], "warning")
