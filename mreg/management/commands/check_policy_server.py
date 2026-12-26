"""Verify the deployed TreeTop contract outside the request path."""

from hashlib import file_digest
from pathlib import Path

from django.conf import settings
from django.core.management.base import BaseCommand, CommandError
import httpx
from treetop_client.client import TreeTopClient
from treetop_client.models import Endpoint, StatusResponse

from mreg.api.treetop import policy_enforcement_enabled, policy_revision


class Command(BaseCommand):
    help = "Check TreeTop readiness, schema, batch capacity and deployed policy revision"

    def add_arguments(self, parser):
        parser.add_argument("--if-enforcing", action="store_true")
        parser.add_argument("--archive", type=Path, help="Verify the loaded archive against this reviewed local copy")

    def handle(self, *args, **options):
        if options["if_enforcing"] and not policy_enforcement_enabled():
            return
        if not settings.POLICY_BASE_URL:
            raise CommandError("MREG_POLICY_BASE_URL is required")
        client = TreeTopClient(base_url=settings.POLICY_BASE_URL, timeout=settings.POLICY_TIMEOUT_SECONDS)
        try:
            if not client.readyz():
                raise CommandError("TreeTop is not ready")
            # SDK 0.2.0 drops policy_configuration.bundle. Read status once
            # and use the SDK parser for all the fields it supports.
            url = settings.POLICY_BASE_URL.rstrip("/") + Endpoint.STATUS.value
            raw = httpx.get(url, timeout=settings.POLICY_TIMEOUT_SECONDS).raise_for_status().json()
            status = StatusResponse.from_api(raw)
            bundle = raw["policy_configuration"].get("bundle")
            if not bundle or bundle["format_version"] != 2:
                raise CommandError("TreeTop has no format-2 bundle")
            if archive := options.get("archive"):
                with archive.open("rb") as source:
                    if file_digest(source, "sha256").hexdigest() != bundle["archive_sha256"]:
                        raise CommandError("TreeTop is serving a different archive")
            version = client.version()
        except CommandError:
            raise
        except Exception as exc:
            raise CommandError(f"Unable to check TreeTop server: {exc}") from exc
        finally:
            client.close()
        if not status.request_context.schema_backed or status.policy_configuration.schema_validation_mode != "strict":
            raise CommandError("TreeTop must use strict schema-backed validation")
        limit = status.request_limits.max_batch_size
        if limit < settings.POLICY_MAX_BATCH_SIZE:
            raise CommandError(f"MREG_POLICY_MAX_BATCH_SIZE exceeds the server limit of {limit}")
        revision = f"{bundle['bundle_id']}.{policy_revision(version.policies)}"
        if not version.schema or not version.policies.label_set:
            raise CommandError("Missing TreeTop schema or label set")
        if settings.POLICY_REVISION and settings.POLICY_REVISION != revision:
            raise CommandError("Unexpected TreeTop bundle, policy or label revision")
        self.stdout.write(f"TreeTop {version.version} schema={version.schema.hash} max_batch_size={limit}")
        self.stdout.write(f"MREG_POLICY_REVISION={revision}")
