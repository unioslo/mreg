"""Synchronous, versioned portable snapshots."""

from __future__ import annotations

import base64
import gzip
import hashlib
import ipaddress
import io
import json
import heapq
import math
import re
import tarfile
import tempfile
from collections import defaultdict
from contextlib import ExitStack, contextmanager
from dataclasses import dataclass, field
from datetime import datetime, timezone
from itertools import groupby
from pathlib import Path
from time import monotonic
from typing import Any, BinaryIO, Iterable, Iterator

import structlog
from django.conf import settings
from django.db import DatabaseError, connection, transaction
from django.db.models import Count, Prefetch
from django.http import FileResponse, StreamingHttpResponse
from drf_spectacular.utils import OpenApiParameter, OpenApiResponse, OpenApiTypes, extend_schema
from rest_framework.exceptions import PermissionDenied, Throttled
from rest_framework.permissions import IsAuthenticated
from rest_framework.renderers import JSONRenderer
from rest_framework.response import Response
from rest_framework.throttling import SimpleRateThrottle
from rest_framework.views import APIView

from hostpolicy.models import HostPolicyAtom, HostPolicyRole
from mreg import __version__
from mreg.models.auth import User
from mreg.models.base import Label, NameServer
from mreg.models.host import BACnetID, Host, HostContact, HostGroup, Ipaddress, PtrOverride
from mreg.models.network import NetGroupRegexPermission, Network, NetworkExcludedRange
from mreg.models.network_policy import (
    Community,
    HostCommunityMapping,
    NetworkPolicy,
    NetworkPolicyAttribute,
    NetworkPolicyAttributeValue,
)
from mreg.models.resource_records import Cname, Hinfo, Loc, Mx, Naptr, Srv, Sshfp, Txt
from mreg.models.snapshot import SnapshotThrottleState
from mreg.models.zone import (
    ForwardZone,
    ForwardZoneDelegation,
    ReverseZone,
    ReverseZoneDelegation,
)


ARCHIVE_FORMAT = "mreg-snapshot-v1"
JSON_FORMAT = "mreg-import-json-v1"
ARCHIVE_MEDIA_TYPE = "application/vnd.uio.mreg-snapshot+tar"
JSON_MEDIA_TYPE = "application/json"
SUPPORTED_OPTIONS = {
    "include_audit": "false",
    "validate": "true",
    "redact": "false",
}
DEFERRED_WILDCARD_RECORD_TYPES = frozenset({"HINFO", "LOC", "SSHFP"})
SNAPSHOT_ADVISORY_LOCK_ID = int.from_bytes(b"MREGSNAP", byteorder="big")

log = structlog.get_logger("mreg.snapshot")


class SnapshotArchiveRenderer(JSONRenderer):
    """Register the archive representation for DRF content negotiation."""

    media_type = ARCHIVE_MEDIA_TYPE
    format = ARCHIVE_FORMAT


class SnapshotJSONRenderer(JSONRenderer):
    """Register the JSON import representation's query format."""

    format = JSON_FORMAT


class SnapshotError(Exception):
    """An error safe to report to a snapshot client."""

    def __init__(self, message: str, *, model: str | None = None, object_id: Any = None):
        super().__init__(message)
        self.model = model
        self.object_id = object_id


class SnapshotRequestError(SnapshotError):
    pass


class SnapshotUnavailable(SnapshotError):
    pass


class SnapshotBusy(SnapshotError):
    pass


class SnapshotLimitExceeded(SnapshotError):
    pass


class SnapshotNotAcceptable(SnapshotRequestError):
    pass


class IsSnapshotterOrAdmin(IsAuthenticated):
    """Allow portable snapshots to dedicated group members and MREG admins."""

    def has_permission(self, request, view):
        if not super().has_permission(request, view):
            return False
        user = User.from_request(request)
        return user.is_mreg_snapshotter or user.is_mreg_superuser_or_admin


class SnapshotRateThrottle(SimpleRateThrottle):
    """Serialize per-principal rate decisions in PostgreSQL across all workers."""

    scope = "snapshot"

    def get_rate(self) -> str:
        return settings.MREG_SNAPSHOT_THROTTLE_RATE

    def allow_request(self, request, view) -> bool:
        if self.rate is None or not request.user or not request.user.is_authenticated:
            return True
        with transaction.atomic():
            state, _ = SnapshotThrottleState.objects.select_for_update().get_or_create(user_id=request.user.pk)
            self.now = self.timer()
            self.history = [timestamp for timestamp in state.history if timestamp > self.now - self.duration]
            if len(self.history) >= self.num_requests:
                return False
            self.history.insert(0, self.now)
            state.history = self.history
            state.save(update_fields=["history"])
        return True


def _discard_lock_session() -> None:
    # Django's close() returns pooled connections to the pool. Terminate the
    # PostgreSQL session first so a session-level lock cannot outlive this request.
    if connection.connection is not None:
        connection.connection.close()
    connection.close()


@contextmanager
def snapshot_generation_lock() -> Iterator[None]:
    """Allow one snapshot artifact to be generated per PostgreSQL database."""
    if connection.vendor != "postgresql":
        raise SnapshotUnavailable("A consistent PostgreSQL snapshot cannot be obtained")
    try:
        with connection.cursor() as cursor:
            cursor.execute("SELECT pg_try_advisory_lock(%s)", [SNAPSHOT_ADVISORY_LOCK_ID])
            acquired = cursor.fetchone()[0]
    except DatabaseError as error:
        _discard_lock_session()
        raise SnapshotUnavailable("The snapshot generation lock could not be acquired") from error
    if not acquired:
        raise SnapshotBusy("Another snapshot is already being generated")
    try:
        yield
    finally:
        try:
            with connection.cursor() as cursor:
                cursor.execute("SELECT pg_advisory_unlock(%s)", [SNAPSHOT_ADVISORY_LOCK_ID])
        except DatabaseError:
            _discard_lock_session()
            log.exception("snapshot_lock_release_failed")


def _validate_snapshot_options(snapshot_format: str, include_permissions: bool) -> None:
    if snapshot_format not in {ARCHIVE_FORMAT, JSON_FORMAT}:
        raise SnapshotRequestError(f"Unsupported snapshot format: {snapshot_format}")
    if include_permissions and snapshot_format != ARCHIVE_FORMAT:
        raise SnapshotRequestError("Option 'include_permissions=true' is only supported by mreg-snapshot-v1")


def _ref(kind: str, pk: Any) -> str:
    return f"{kind}:{pk}"


def _item(reference: str, kind: str, attributes: dict[str, Any]) -> dict[str, Any]:
    return {"ref": reference, "kind": kind, "operation": "create", "attributes": attributes}


def _without_none(data: dict[str, Any]) -> dict[str, Any]:
    return {key: value for key, value in data.items() if value is not None}


_MAC = re.compile(r"(?:[0-9a-fA-F]{2}[:.-]?){5}[0-9a-fA-F]{2}")
_MAC_SEPARATORS = str.maketrans("", "", ":.-")


def _normalized_mac(value: str) -> str | None:
    if not value:
        return None
    # Match the same octet boundaries as validate_normalizeable_mac_address.
    # Stripping arbitrary separators first would silently repair damaged rows.
    if not _MAC.fullmatch(value):
        raise SnapshotError(f"Invalid MAC address {value!r}")
    compact = value.translate(_MAC_SEPARATORS).lower()
    return ":".join(compact[index : index + 2] for index in range(0, 12, 2))


class NetworkIndex:
    """Look up the longest matching prefix without rebuilding CIDRs per address."""

    def __init__(self) -> None:
        by_family: dict[int, dict[int, dict[int, int]]] = {4: {}, 6: {}}
        for pk, network in Network.objects.values_list("pk", "network").order_by().iterator():
            by_mask = by_family[network.version]
            by_mask.setdefault(int(network.netmask), {})[int(network.network_address)] = pk
        self.prefixes = {version: sorted(by_mask.items(), reverse=True) for version, by_mask in by_family.items()}

    def match(self, value: str) -> int | None:
        address = ipaddress.ip_address(value)
        number = int(address)
        for mask, networks in self.prefixes[address.version]:
            if (network_id := networks.get(number & mask)) is not None:
                return network_id
        return None


def _attachment_ref(host_id: int, network_id: int, mac: str | None) -> str:
    suffix = mac.replace(":", "") if mac else "none"
    return f"host_attachment:{host_id}:{network_id}:{suffix}"


def _base_items(chunk_size: int) -> Iterator[dict[str, Any]]:
    for obj in Label.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(_ref("label", obj.pk), "label", {"name": obj.name, "description": obj.description})
    for obj in NameServer.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(_ref("nameserver", obj.pk), "nameserver", _without_none({"name": obj.name, "ttl": obj.ttl}))
    for obj in NetworkPolicyAttribute.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(
            _ref("network_policy_attribute", obj.pk),
            "network_policy_attribute",
            {"name": obj.name, "description": obj.description},
        )
    for obj in NetworkPolicy.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(
            _ref("network_policy", obj.pk),
            "network_policy",
            _without_none(
                {
                    "name": obj.name,
                    "description": obj.description,
                    "community_template_pattern": obj.community_template_pattern,
                }
            ),
        )
    values = NetworkPolicyAttributeValue.objects.order_by("pk")
    for obj in values.iterator(chunk_size=chunk_size):
        yield _item(
            _ref("network_policy_attribute_value", obj.pk),
            "network_policy_attribute_value",
            {
                "policy_name_ref": _ref("network_policy", obj.policy_id),
                "attribute_name_ref": _ref("network_policy_attribute", obj.attribute_id),
                "value": obj.value,
            },
        )


def _network_zone_items(chunk_size: int) -> Iterator[dict[str, Any]]:
    for obj in Network.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(
            _ref("network", obj.pk),
            "network",
            _without_none(
                {
                    "cidr": str(obj.network),
                    "description": obj.description,
                    "vlan": obj.vlan,
                    "dns_delegated": obj.dns_delegated,
                    "category": obj.category,
                    "location": obj.location,
                    "frozen": obj.frozen,
                    "reserved": obj.reserved,
                    "max_communities": obj.max_communities,
                    "policy_ref": _ref("network_policy", obj.policy_id) if obj.policy_id else None,
                }
            ),
        )
    ranges = NetworkExcludedRange.objects.order_by("pk")
    for obj in ranges.iterator(chunk_size=chunk_size):
        yield _item(
            _ref("excluded_range", obj.pk),
            "excluded_range",
            {
                "network_ref": _ref("network", obj.network_id),
                "start_ip": obj.start_ip,
                "end_ip": obj.end_ip,
                "description": "",
            },
        )
    yield from _community_items(chunk_size)
    yield from _zone_items(ForwardZone, "forward_zone", chunk_size)
    yield from _zone_items(ReverseZone, "reverse_zone", chunk_size)
    yield from _delegation_items(ForwardZoneDelegation, "forward_zone_delegation", "forward_zone", chunk_size)
    yield from _delegation_items(ReverseZoneDelegation, "reverse_zone_delegation", "reverse_zone", chunk_size)


def _community_items(chunk_size: int) -> Iterator[dict[str, Any]]:
    communities = Community.objects.select_related("network").only("name", "description", "network__policy_id").order_by("pk")
    for obj in communities.iterator(chunk_size=chunk_size):
        reasons = ["community_network_without_policy"] if obj.network.policy_id is None else []
        item = _item(
            _ref("community", obj.pk),
            "community",
            _without_none(
                {
                    "policy_name_ref": _ref("network_policy", obj.network.policy_id) if obj.network.policy_id else None,
                    "network_cidr_ref": _ref("network", obj.network_id),
                    "name": obj.name,
                    "description": obj.description,
                }
            ),
        )
        yield _deferred_item(item, reasons) if reasons else item


def _zone_items(model, kind: str, chunk_size: int) -> Iterator[dict[str, Any]]:
    queryset = model.objects.prefetch_related(Prefetch("nameservers", queryset=NameServer.objects.order_by("pk"))).order_by("pk")
    for obj in queryset.iterator(chunk_size=chunk_size):
        attributes = {
            "name": obj.name,
            "primary_ns": obj.primary_ns,
            "nameservers": [_ref("nameserver", ns.pk) for ns in obj.nameservers.all()],
            "email": obj.email,
            "serial_no": obj.serialno,
            "refresh": obj.refresh,
            "retry": obj.retry,
            "expire": obj.expire,
            "soa_ttl": obj.soa_ttl,
            "default_ttl": obj.default_ttl,
        }
        if kind == "reverse_zone":
            attributes["network"] = str(obj.network)
        yield _item(_ref(kind, obj.pk), kind, attributes)


def _delegation_items(model, kind: str, zone_kind: str, chunk_size: int) -> Iterator[dict[str, Any]]:
    queryset = model.objects.prefetch_related(Prefetch("nameservers", queryset=NameServer.objects.order_by("pk"))).order_by("pk")
    for obj in queryset.iterator(chunk_size=chunk_size):
        yield _item(
            _ref(kind, obj.pk),
            kind,
            {
                "zone_ref": _ref(zone_kind, obj.zone_id),
                "name": obj.name,
                "comment": obj.comment,
                "nameservers": [_ref("nameserver", ns.pk) for ns in obj.nameservers.all()],
            },
        )


def _host_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    queryset = Host.objects.order_by("pk")
    for obj in queryset.iterator(chunk_size=chunk_size):
        item = _item(
            _ref("host", obj.pk),
            "host",
            _without_none(
                {
                    "name": obj.name,
                    "zone_ref": _ref("forward_zone", obj.zone_id) if obj.zone_id else None,
                    "ttl": obj.ttl,
                    "comment": obj.comment,
                }
            ),
        )
        if "*" in obj.name:
            wildcards.add(obj.pk)
            _deferred_item(item, ["wildcard_host_not_supported_by_import_contract"])
        yield item


def _ip_rows(chunk_size: int):
    mappings = (
        HostCommunityMapping.objects.select_related("community__network")
        .only("ipaddress_id", "host_id", "community__network__policy_id")
        .order_by("pk")
    )
    return (
        Ipaddress.objects.only("host_id", "ipaddress", "macaddress")
        .prefetch_related(Prefetch("hostcommunitymapping_set", queryset=mappings, to_attr="snapshot_mappings"))
        .order_by("host_id", "pk")
        .iterator(chunk_size=chunk_size)
    )


def _shared_ip_addresses(wildcards: set[int]) -> set[str]:
    return set(
        Ipaddress.objects.exclude(host_id__in=wildcards)
        .values("ipaddress")
        .annotate(count=Count("pk"))
        .filter(count__gt=1)
        .values_list("ipaddress", flat=True)
    )


def _ip_deferred_reasons(address: str, match: int | None, shared: set[str]) -> list[str]:
    reasons = []
    if address in shared:
        reasons.append("ip_address_shared_by_multiple_hosts")
    if match is None:
        reasons.append("ip_address_outside_registered_networks")
    return reasons


def _deferred_item(item: dict[str, Any], reasons: list[str]) -> dict[str, Any]:
    item["deferred"] = {"reasons": reasons, "requires_manual_handling": True}
    return item


def _ip_items(index: NetworkIndex, wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    """Emit attachments before their first use and keep just one host's assignments.

    All sections share the same address classification, including PTR overrides
    and community memberships. A host can span several iterator batches.
    """
    shared = _shared_ip_addresses(wildcards)
    invalid_mac_addresses = set()
    for host_id, host_ips in groupby(_ip_rows(chunk_size), key=lambda ip: ip.host_id):
        attachments: dict[str, _AttachmentMemberships] = {}
        for ip in host_ips:
            network_id = index.match(ip.ipaddress)
            reasons = _ip_deferred_reasons(ip.ipaddress, network_id, shared)
            if host_id in wildcards:
                reasons.append("wildcard_host_not_supported_by_import_contract")
            attachment = None
            try:
                mac = _normalized_mac(ip.macaddress)
            except SnapshotError:
                mac = ip.macaddress
                reasons.append("invalid_mac_address")
                if host_id not in wildcards:
                    invalid_mac_addresses.add(ip.ipaddress)
            else:
                if network_id is not None and host_id not in wildcards:
                    attachment = _attachment_ref(host_id, network_id, mac)
                    if attachment not in attachments:
                        yield _item(
                            attachment,
                            "host_attachment",
                            _without_none(
                                {
                                    "host_name_ref": _ref("host", host_id),
                                    "network_ref": _ref("network", network_id),
                                    "mac_address": mac,
                                }
                            ),
                        )
            ref = _ref("ip_address", ip.pk)
            attributes = _without_none({"address": ip.ipaddress, "attachment_id_ref": attachment})
            if reasons:
                attributes.update(_without_none({"host_name_ref": _ref("host", host_id), "mac_address": mac}))
            item = _item(ref, "ip_address", attributes)
            yield _deferred_item(item, reasons) if reasons else item
            # Untranslatable IPs each keep their own original membership edges.
            key = attachment or ref
            if key not in attachments:
                attachments[key] = _AttachmentMemberships(attachment)
            attachments[key].add(ip, network_id, reasons)
        for memberships in attachments.values():
            yield from memberships.items()
    yield from _ptr_override_items(index, wildcards, shared, invalid_mac_addresses, chunk_size)


def _record_attributes(
    type_name: str,
    owner_name: str,
    data: dict[str, Any],
    *,
    ttl: int | None = None,
    owner_kind: str | None = None,
    anchor_ref: str | None = None,
) -> dict[str, Any]:
    return _without_none(
        {
            "type_name": type_name,
            "owner_kind": owner_kind,
            "owner_name": owner_name,
            "anchor_name_ref": anchor_ref,
            "ttl": ttl,
            "data": data,
        }
    )


def _parse_loc(value: str, *, pk: Any) -> dict[str, float]:
    tokens = value.split()
    try:
        lat_end = tokens.index("N") if "N" in tokens else tokens.index("S")
        lon_start = lat_end + 1
        lon_end = tokens.index("E") if "E" in tokens else tokens.index("W")

        def coordinate(parts: list[str], direction: str) -> float:
            numbers = [float(part) for part in parts]
            if not 1 <= len(numbers) <= 3 or any(not math.isfinite(number) or number < 0 for number in numbers):
                raise ValueError("invalid coordinate")
            if any(number >= 60 for number in numbers[1:]):
                raise ValueError("invalid coordinate minutes or seconds")
            result = numbers[0]
            if len(numbers) > 1:
                result += numbers[1] / 60
            if len(numbers) > 2:
                result += numbers[2] / 3600
            return -result if direction in {"S", "W"} else result

        remaining = [float(token.removesuffix("m")) for token in tokens[lon_end + 1 :]]
        if not 1 <= len(remaining) <= 4 or not all(math.isfinite(number) for number in remaining):
            raise ValueError("invalid altitude or precision")
        result = {
            "latitude": coordinate(tokens[:lat_end], tokens[lat_end]),
            "longitude": coordinate(tokens[lon_start:lon_end], tokens[lon_end]),
            "altitude_m": remaining[0],
        }
        for key, number in zip(("size_m", "horizontal_precision_m", "vertical_precision_m"), remaining[1:], strict=False):
            result[key] = number
        if abs(result["latitude"]) > 90 or abs(result["longitude"]) > 180 or any(number < 0 for number in remaining[1:]):
            raise ValueError("out-of-range LOC value")
        return result
    except (ValueError, IndexError) as error:
        raise SnapshotError("LOC value cannot be translated", model="Loc", object_id=pk) from error


def _split_dns_character_strings(value: str) -> list[str]:
    """Split text into RFC 1035 character-strings of at most 255 octets."""
    chunks: list[str] = []
    current: list[str] = []
    current_size = 0
    for character in value:
        character_size = len(character.encode("utf-8"))
        if current and current_size + character_size > 255:
            chunks.append("".join(current))
            current = []
            current_size = 0
        current.append(character)
        current_size += character_size
    chunks.append("".join(current))
    return chunks


_HOST_RECORD_SPECIFICATIONS = (
    (Hinfo, "HINFO", lambda obj: {"cpu": obj.cpu, "os": obj.os}, lambda obj: obj.host.ttl),
    (Loc, "LOC", lambda obj: _parse_loc(obj.loc, pk=obj.pk), lambda obj: obj.host.ttl),
    (Mx, "MX", lambda obj: {"preference": obj.priority, "exchange": obj.mx}, lambda obj: obj.host.ttl),
    (Txt, "TXT", lambda obj: {"value": _split_dns_character_strings(obj.txt)}, lambda obj: obj.host.ttl),
    (
        Naptr,
        "NAPTR",
        lambda obj: {
            "order": obj.order,
            "preference": obj.preference,
            "flags": obj.flag,
            "services": obj.service,
            "regexp": obj.regex,
            "replacement": obj.replacement,
        },
        lambda obj: obj.host.ttl,
    ),
    (
        Sshfp,
        "SSHFP",
        lambda obj: {
            "algorithm": obj.algorithm,
            "fp_type": obj.hash_type,
            "fingerprint": obj.fingerprint,
        },
        lambda obj: obj.ttl if obj.ttl is not None else obj.host.ttl,
    ),
)


def _wildcard_address_record_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    queryset = Ipaddress.objects.filter(host_id__in=wildcards).select_related("host").order_by("pk")
    for obj in queryset.iterator(chunk_size=chunk_size):
        address = ipaddress.ip_address(obj.ipaddress)
        yield _item(
            _ref("record_ip_address", obj.pk),
            "record",
            _record_attributes(
                "A" if address.version == 4 else "AAAA",
                obj.host.name,
                {"address": obj.ipaddress},
                ttl=obj.host.ttl,
            ),
        )


def _host_dns_record_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    for model, type_name, data_factory, ttl_factory in _HOST_RECORD_SPECIFICATIONS:
        queryset = model.objects.select_related("host").order_by("pk")
        for obj in queryset.iterator(chunk_size=chunk_size):
            wildcard = obj.host_id in wildcards
            reasons = (
                ["wildcard_owner_not_supported_by_import_contract"] if wildcard and type_name in DEFERRED_WILDCARD_RECORD_TYPES else []
            )
            if type_name == "MX" and not wildcard:
                owner_kind = "forward_zone"
                anchor_ref = _ref("forward_zone", obj.host.zone_id) if obj.host.zone_id else None
                if anchor_ref is None:
                    reasons.append("mx_owner_without_forward_zone")
            else:
                owner_kind = None if wildcard else "host"
                anchor_ref = None if wildcard else _ref("host", obj.host_id)
            try:
                data = data_factory(obj)
            except SnapshotError:
                if model is not Loc:
                    raise
                data = {"raw_loc": obj.loc}
                reasons.append("untranslatable_loc_value")
            item = _item(
                _ref(f"record_{model._meta.model_name}", obj.pk),
                "record",
                _record_attributes(
                    type_name,
                    obj.host.name,
                    data,
                    ttl=ttl_factory(obj),
                    owner_kind=owner_kind,
                    anchor_ref=anchor_ref,
                ),
            )
            if reasons:
                _deferred_item(item, reasons)
                # Keep the original single-reason field for existing consumers.
                item["deferred"]["reason"] = reasons[0]
                item["source_host_ref"] = _ref("host", obj.host_id)
            yield item


def _standalone_dns_record_items(chunk_size: int) -> Iterator[dict[str, Any]]:
    for model, type_name, data_factory in (
        (Cname, "CNAME", lambda obj: {"target": obj.host.name}),
        (
            Srv,
            "SRV",
            lambda obj: {
                "priority": obj.priority,
                "weight": obj.weight,
                "port": obj.port,
                "target": obj.host.name,
            },
        ),
    ):
        queryset = model.objects.select_related("host").order_by("pk")
        for obj in queryset.iterator(chunk_size=chunk_size):
            yield _item(
                _ref(f"record_{model._meta.model_name}", obj.pk),
                "record",
                _record_attributes(type_name, obj.name, data_factory(obj), ttl=obj.ttl),
            )


def _dns_record_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    yield from _wildcard_address_record_items(wildcards, chunk_size)
    yield from _host_dns_record_items(wildcards, chunk_size)
    yield from _standalone_dns_record_items(chunk_size)


def _ptr_override_items(
    index: NetworkIndex, wildcards: set[int], shared: set[str], invalid_mac_addresses: set[str], chunk_size: int
) -> Iterator[dict[str, Any]]:
    ptrs = PtrOverride.objects.order_by("pk")
    for obj in ptrs.iterator(chunk_size=chunk_size):
        reasons = _ip_deferred_reasons(obj.ipaddress, index.match(obj.ipaddress), shared)
        if obj.ipaddress in invalid_mac_addresses:
            reasons.append("ip_assignment_has_invalid_mac_address")
        if obj.host_id in wildcards:
            reasons.append("wildcard_ptr_target")
        item = _item(
            _ref("ptr_override", obj.pk),
            "ptr_override",
            {"host_name_ref": _ref("host", obj.host_id), "address": obj.ipaddress},
        )
        yield _deferred_item(item, reasons) if reasons else item


def _relationship_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    for obj in BACnetID.objects.order_by("pk").iterator(chunk_size=chunk_size):
        item = _item(
            _ref("bacnet_id", obj.pk),
            "bacnet_id",
            {"bacnet_id": obj.pk, "host_name_ref": _ref("host", obj.host_id)},
        )
        yield _deferred_item(item, ["wildcard_host_not_supported_by_import_contract"]) if obj.host_id in wildcards else item
    contacts = HostContact.objects.prefetch_related(Prefetch("hosts", queryset=Host.objects.only("pk").order_by("pk"))).order_by("pk")
    for obj in contacts.iterator(chunk_size=chunk_size):
        hosts = [_ref("host", host.pk) for host in obj.hosts.all() if host.pk not in wildcards]
        yield _item(_ref("host_contact", obj.pk), "host_contact", {"email": obj.email, "hosts": hosts})
        for host in obj.hosts.all():
            if host.pk in wildcards:
                yield _deferred_item(
                    _item(
                        f"host_contact_host:{obj.pk}:{host.pk}",
                        "host_contact_host",
                        {"contact_ref": _ref("host_contact", obj.pk), "host_name_ref": _ref("host", host.pk)},
                    ),
                    ["wildcard_host_not_supported_by_import_contract"],
                )
    yield from _host_group_items(wildcards, chunk_size)


@dataclass
class _AttachmentMemberships:
    """Only unanimous, complete per-IP memberships can become an attachment assignment."""

    attachment: str | None
    mappings: list[HostCommunityMapping] = field(default_factory=list)
    reasons: set[str] = field(default_factory=set)
    has_unassigned: bool = False

    def add(self, ip: Ipaddress, network_id: int | None, ip_reasons: list[str]) -> None:
        self.reasons.update(ip_reasons)
        if not ip.snapshot_mappings:
            self.has_unassigned = True
        for mapping in ip.snapshot_mappings:
            self.mappings.append(mapping)
            if mapping.host_id != ip.host_id:
                self.reasons.add("community_host_does_not_match_ip_host")
            if network_id is not None and mapping.community.network_id != network_id:
                self.reasons.add("community_does_not_match_ip_network")
            if mapping.community.network.policy_id is None:
                self.reasons.add("community_network_without_policy")

    def items(self) -> Iterator[dict[str, Any]]:
        if not self.mappings:
            return
        if self.has_unassigned:
            self.reasons.add("attachment_mixes_assigned_and_unassigned_ips")
        if len({mapping.community_id for mapping in self.mappings}) > 1:
            self.reasons.add("attachment_has_conflicting_communities")
        if self.reasons:
            for mapping in self.mappings:
                yield _deferred_item(
                    _item(
                        _ref("host_community_mapping", mapping.pk),
                        "host_community_mapping",
                        _without_none(
                            {
                                "host_name_ref": _ref("host", mapping.host_id),
                                "ip_address_ref": _ref("ip_address", mapping.ipaddress_id),
                                "community_name_ref": _ref("community", mapping.community_id),
                                "attachment_id_ref": self.attachment,
                            }
                        ),
                    ),
                    sorted(self.reasons),
                )
        else:
            mapping = min(self.mappings, key=lambda mapping: mapping.pk)
            yield _item(
                _ref("attachment_community_assignment", mapping.pk),
                "attachment_community_assignment",
                {
                    "attachment_id_ref": self.attachment,
                    "policy_name_ref": _ref("network_policy", mapping.community.network.policy_id),
                    "community_name_ref": _ref("community", mapping.community_id),
                },
            )


def _topological_group_order(group_ids: set[int], parent_links: list[tuple[int, int]]) -> tuple[list[int], dict[int, set[int]]]:
    parents_by_child = {group_id: set() for group_id in group_ids}
    children_by_parent: dict[int, set[int]] = defaultdict(set)
    for child_id, parent_id in parent_links:
        parents_by_child[child_id].add(parent_id)
        children_by_parent[parent_id].add(child_id)
    remaining_parent_count = {group_id: len(parents) for group_id, parents in parents_by_child.items()}
    ready = [group_id for group_id, count in remaining_parent_count.items() if count == 0]
    heapq.heapify(ready)
    ordered: list[int] = []
    while ready:
        group_id = heapq.heappop(ready)
        ordered.append(group_id)
        for child_id in sorted(children_by_parent[group_id]):
            remaining_parent_count[child_id] -= 1
            if remaining_parent_count[child_id] == 0:
                heapq.heappush(ready, child_id)
    # The remainder contains cycles and their dependants. Preserve those groups
    # separately; the normal stream keeps a complete, acyclic dependency graph.
    return ordered, parents_by_child


def _host_group_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    groups = {
        pk: (name, description) for pk, name, description in HostGroup.objects.order_by("pk").values_list("pk", "name", "description")
    }
    parent_field = HostGroup._meta.get_field("parent")
    parent_source = parent_field.m2m_field_name()
    parent_target = parent_field.m2m_reverse_field_name()
    parent_links = list(
        parent_field.remote_field.through.objects.order_by(f"{parent_source}_id", f"{parent_target}_id").values_list(
            f"{parent_source}_id", f"{parent_target}_id"
        )
    )
    ordered, parents_by_child = _topological_group_order(set(groups), parent_links)
    blocked = set(groups) - set(ordered)
    ordered += sorted(blocked)

    host_field = HostGroup._meta.get_field("hosts")
    host_source = host_field.m2m_field_name()
    host_target = host_field.m2m_reverse_field_name()
    owner_field = HostGroup._meta.get_field("owners")
    owner_source = owner_field.m2m_field_name()
    owner_target = owner_field.m2m_reverse_field_name()
    for start in range(0, len(ordered), chunk_size):
        batch = ordered[start : start + chunk_size]
        hosts_by_group: dict[int, list[int]] = defaultdict(list)
        host_links = (
            host_field.remote_field.through.objects.filter(**{f"{host_source}_id__in": batch})
            .order_by(f"{host_source}_id", f"{host_target}_id")
            .values_list(f"{host_source}_id", f"{host_target}_id")
        )
        for group_id, host_id in host_links:
            hosts_by_group[group_id].append(host_id)
        owners_by_group: dict[int, list[str]] = defaultdict(list)
        owner_links = (
            owner_field.remote_field.through.objects.filter(**{f"{owner_source}_id__in": batch})
            .order_by(f"{owner_source}_id", f"{owner_target}_id")
            .values_list(f"{owner_source}_id", f"{owner_target}__name")
        )
        for group_id, owner_name in owner_links:
            owners_by_group[group_id].append(owner_name)
        for group_id in batch:
            name, description = groups[group_id]
            deferred = group_id in blocked
            if not deferred:
                for host_id in hosts_by_group[group_id]:
                    if host_id in wildcards:
                        yield _deferred_item(
                            _item(
                                f"host_group_host:{group_id}:{host_id}",
                                "host_group_host",
                                {"group_ref": _ref("host_group", group_id), "host_name_ref": _ref("host", host_id)},
                            ),
                            ["wildcard_host_not_supported_by_import_contract"],
                        )
            item = _item(
                _ref("host_group", group_id),
                "host_group",
                {
                    "name": name,
                    "description": description,
                    "hosts": [_ref("host", host_id) for host_id in hosts_by_group[group_id] if deferred or host_id not in wildcards],
                    "parent_groups": [_ref("host_group", parent_id) for parent_id in sorted(parents_by_child[group_id])],
                    "owner_groups": owners_by_group[group_id],
                },
            )
            yield _deferred_item(item, ["host_group_parent_cycle_or_dependency"]) if deferred else item


def _host_policy_items(wildcards: set[int], chunk_size: int) -> Iterator[dict[str, Any]]:
    for obj in HostPolicyAtom.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(_ref("host_policy_atom", obj.pk), "host_policy_atom", {"name": obj.name, "description": obj.description})
    for obj in HostPolicyRole.objects.order_by("pk").iterator(chunk_size=chunk_size):
        yield _item(_ref("host_policy_role", obj.pk), "host_policy_role", {"name": obj.name, "description": obj.description})

    # A single role can have many hosts. Stream the join tables themselves
    # instead of materializing every related object in each role batch.
    for relationship, target_kind, ref_field in (
        ("atoms", "host_policy_atom", "atom_name_ref"),
        ("hosts", "host", "host_name_ref"),
        ("labels", "label", "label_name_ref"),
    ):
        field = HostPolicyRole._meta.get_field(relationship)
        source = field.m2m_field_name() + "_id"
        target = field.m2m_reverse_field_name() + "_id"
        links = field.remote_field.through.objects.order_by(source, target).values_list(source, target)
        kind = f"host_policy_role_{relationship[:-1]}"
        for role_id, target_id in links.iterator(chunk_size=chunk_size):
            item = _item(
                f"{kind}:{role_id}:{target_id}",
                kind,
                {"role_name_ref": _ref("host_policy_role", role_id), ref_field: _ref(target_kind, target_id)},
            )
            if target_kind == "host" and target_id in wildcards:
                _deferred_item(item, ["wildcard_host_not_supported_by_import_contract"])
            yield item


def iter_snapshot_items(chunk_size: int) -> Iterator[dict[str, Any]]:
    """Translate each row once. The writer separates deferred rows from normal items."""
    wildcards: set[int] = set()
    yield from _base_items(chunk_size)
    yield from _network_zone_items(chunk_size)
    yield from _host_items(wildcards, chunk_size)
    yield from _ip_items(NetworkIndex(), wildcards, chunk_size)
    yield from _dns_record_items(wildcards, chunk_size)
    yield from _relationship_items(wildcards, chunk_size)
    yield from _host_policy_items(wildcards, chunk_size)


@dataclass(frozen=True)
class SnapshotArtifact:
    path: Path
    temporary_directory: tempfile.TemporaryDirectory[str]
    digest_hex: str
    digest_base64: str
    filename: str
    content_type: str
    size: int
    requested_by: str
    snapshot_format: str
    include_permissions: bool

    def cleanup(self) -> None:
        self.temporary_directory.cleanup()


@dataclass(frozen=True)
class SnapshotOptions:
    snapshot_format: str
    include_permissions: bool


@dataclass(frozen=True)
class SnapshotDataFile:
    path: Path
    count: int
    sha256: str
    size: int

    def manifest_entry(self) -> dict[str, str | int]:
        return {
            "path": self.path.name,
            "count": self.count,
            "sha256": self.sha256,
            "bytes": self.size,
        }


@dataclass(frozen=True)
class SnapshotData:
    items: SnapshotDataFile
    deferred_records: SnapshotDataFile
    deferred_items: SnapshotDataFile
    permissions: SnapshotDataFile | None
    database_timestamp: datetime


@dataclass
class SnapshotResourceBudget:
    max_bytes: int
    deadline: float
    bytes_used: int = 0

    @classmethod
    def from_settings(cls) -> SnapshotResourceBudget:
        max_bytes = settings.MREG_SNAPSHOT_MAX_BYTES
        max_duration = settings.MREG_SNAPSHOT_MAX_DURATION_SECONDS
        if max_bytes <= 0 or max_duration <= 0:
            raise SnapshotUnavailable("Snapshot resource limits must be positive")
        return cls(max_bytes=max_bytes, deadline=monotonic() + max_duration)

    def check_deadline(self) -> None:
        if monotonic() > self.deadline:
            raise SnapshotLimitExceeded("Snapshot generation exceeded its time limit")

    def consume(self, size: int) -> None:
        self.check_deadline()
        if self.bytes_used + size > self.max_bytes:
            raise SnapshotLimitExceeded("Snapshot generation exceeded its temporary storage limit")
        self.bytes_used += size


class _BudgetedWriter:
    def __init__(self, output: BinaryIO, budget: SnapshotResourceBudget, digest=None):
        self.output = output
        self.budget = budget
        self.digest = digest

    def write(self, value: bytes) -> int:
        self.budget.consume(len(value))
        if self.digest is not None:
            self.digest.update(value)
        return self.output.write(value)

    def flush(self) -> None:
        self.output.flush()

    def tell(self) -> int:
        return self.output.tell()


class _DeadlineReader:
    def __init__(self, source: BinaryIO, budget: SnapshotResourceBudget):
        self.source = source
        self.budget = budget

    def read(self, size: int = -1) -> bytes:
        self.budget.check_deadline()
        return self.source.read(size)


def _json_bytes(value: Any) -> bytes:
    return json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")


def iter_permission_items(chunk_size: int) -> Iterator[dict[str, Any]]:
    """Yield legacy authorization rules separately from portable domain items."""
    queryset = NetGroupRegexPermission.objects.prefetch_related(Prefetch("labels", queryset=Label.objects.order_by("pk"))).order_by("pk")
    for permission in queryset.iterator(chunk_size=chunk_size):
        yield _item(
            _ref("netgroup_regex_permission", permission.pk),
            "netgroup_regex_permission",
            {
                "group": permission.group,
                "range": str(permission.range),
                "regex": permission.regex,
                "labels": [label.name for label in permission.labels.all()],
            },
        )


class _NDJSONWriter:
    def __init__(self, output: BinaryIO, budget: SnapshotResourceBudget):
        self.output = output
        self.budget = budget
        self.digest = hashlib.sha256()
        self.count = 0

    def write(self, value: dict[str, Any]) -> None:
        encoded = _json_bytes(value) + b"\n"
        self.budget.consume(len(encoded))
        self.output.write(encoded)
        self.digest.update(encoded)
        self.count += 1

    def metadata(self) -> SnapshotDataFile:
        return SnapshotDataFile(path=Path(self.output.name), count=self.count, sha256=self.digest.hexdigest(), size=self.output.tell())


def _write_snapshot_data(
    directory: Path,
    chunk_size: int,
    *,
    include_permissions: bool,
    budget: SnapshotResourceBudget | None = None,
) -> SnapshotData:
    budget = budget or SnapshotResourceBudget.from_settings()
    try:
        with transaction.atomic(), connection.cursor() as cursor:
            if connection.vendor != "postgresql":
                raise SnapshotUnavailable("A consistent PostgreSQL snapshot cannot be obtained")
            cursor.execute("SET TRANSACTION ISOLATION LEVEL REPEATABLE READ, READ ONLY")
            cursor.execute("SELECT transaction_timestamp()")
            database_timestamp = cursor.fetchone()[0]
            with ExitStack() as files:

                def writer(name: str) -> _NDJSONWriter:
                    return _NDJSONWriter(files.enter_context((directory / name).open("wb")), budget)

                items = writer("items.ndjson")
                deferred_records = writer("deferred-records.ndjson")
                deferred_items = writer("deferred-items.ndjson")
                for item in iter_snapshot_items(chunk_size):
                    if "deferred" not in item:
                        items.write(item)
                    elif item["kind"] == "record":
                        deferred_records.write(item)
                    else:
                        deferred_items.write(item)
                permissions = writer("permissions.ndjson") if include_permissions else None
                if permissions is not None:
                    for permission in iter_permission_items(chunk_size):
                        permissions.write(permission)
                return SnapshotData(
                    items=items.metadata(),
                    deferred_records=deferred_records.metadata(),
                    deferred_items=deferred_items.metadata(),
                    permissions=permissions.metadata() if permissions else None,
                    database_timestamp=database_timestamp,
                )
    except SnapshotError:
        raise
    except DatabaseError as error:
        raise SnapshotUnavailable("A consistent database snapshot could not be read") from error


def _write_json_array(output, path: Path, budget: SnapshotResourceBudget) -> None:
    first = True
    with path.open("rb") as values:
        for line in values:
            budget.check_deadline()
            if not first:
                output.write(b",")
            output.write(line.rstrip(b"\n"))
            first = False


def _build_json_artifact(
    data: SnapshotData,
    artifact_path: Path,
    requested_by: str,
    created_at: datetime,
    budget: SnapshotResourceBudget,
    digest,
) -> None:
    with (
        artifact_path.open("wb") as raw,
        gzip.GzipFile(
            filename="",
            fileobj=_BudgetedWriter(raw, budget, digest),
            mode="wb",
            mtime=int(created_at.timestamp()),
        ) as output,
    ):
        output.write(b'{"requested_by":')
        output.write(_json_bytes(requested_by))
        output.write(b',"items":[')
        _write_json_array(output, data.items.path, budget)
        output.write(b'],"deferred_records":[')
        _write_json_array(output, data.deferred_records.path, budget)
        output.write(b'],"deferred_items":[')
        _write_json_array(output, data.deferred_items.path, budget)
        output.write(b"]}\n")


def _tar_info(name: str, size: int, created_at: datetime) -> tarfile.TarInfo:
    info = tarfile.TarInfo(name)
    info.size = size
    info.mtime = int(created_at.timestamp())
    info.mode = 0o644
    return info


def _add_bytes_to_archive(archive: tarfile.TarFile, name: str, content: bytes, created_at: datetime) -> None:
    archive.addfile(_tar_info(name, len(content), created_at), io.BytesIO(content))


def _add_data_file_to_archive(
    archive: tarfile.TarFile,
    data_file: SnapshotDataFile,
    created_at: datetime,
    budget: SnapshotResourceBudget,
) -> None:
    with data_file.path.open("rb") as source:
        archive.addfile(
            _tar_info(data_file.path.name, data_file.size, created_at),
            _DeadlineReader(source, budget),
        )


def _build_archive(
    data: SnapshotData,
    artifact_path: Path,
    manifest: dict[str, Any],
    created_at: datetime,
    budget: SnapshotResourceBudget,
    digest,
) -> None:
    manifest_bytes = _json_bytes(manifest) + b"\n"
    with (
        artifact_path.open("wb") as raw,
        gzip.GzipFile(
            filename="",
            fileobj=_BudgetedWriter(raw, budget, digest),
            mode="wb",
            mtime=int(created_at.timestamp()),
        ) as compressed,
    ):
        with tarfile.open(fileobj=compressed, mode="w", format=tarfile.PAX_FORMAT) as archive:
            _add_bytes_to_archive(archive, "manifest.json", manifest_bytes, created_at)
            _add_data_file_to_archive(archive, data.items, created_at, budget)
            _add_data_file_to_archive(archive, data.deferred_records, created_at, budget)
            _add_data_file_to_archive(archive, data.deferred_items, created_at, budget)
            if data.permissions is not None:
                _add_data_file_to_archive(archive, data.permissions, created_at, budget)


def _build_manifest(data: SnapshotData, created_at: datetime, instance: str) -> dict[str, Any]:
    permissions_included = data.permissions is not None
    return {
        "format": "no.uio.mreg.snapshot",
        "format_version": 1,
        "created_at": created_at.isoformat().replace("+00:00", "Z"),
        "source": {"product": "django-mreg", "version": __version__, "instance": instance},
        "snapshot": {
            "consistent": True,
            "database_timestamp": data.database_timestamp.astimezone(timezone.utc).isoformat().replace("+00:00", "Z"),
        },
        "items": data.items.manifest_entry(),
        "deferred_records": data.deferred_records.manifest_entry(),
        "deferred_items": data.deferred_items.manifest_entry(),
        "permissions": data.permissions.manifest_entry() if data.permissions is not None else None,
        "semantics": {
            "dependency_ordered": True,
            "generated_records_omitted": [
                "A_from_ip_assignment",
                "AAAA_from_ip_assignment",
                "PTR_from_ip_assignment",
                "NS_from_zone",
            ],
            "audit_included": False,
            "permissions_included": permissions_included,
            "redacted": False,
            "fully_importable": data.deferred_records.count == 0 and data.deferred_items.count == 0,
        },
    }


def _remove_snapshot_data_files(data: SnapshotData) -> None:
    files = [data.items, data.deferred_records, data.deferred_items]
    if data.permissions is not None:
        files.append(data.permissions)
    for data_file in files:
        data_file.path.unlink()


def create_snapshot_artifact(
    snapshot_format: str,
    requested_by: str,
    instance: str,
    *,
    include_permissions: bool = False,
) -> SnapshotArtifact:
    _validate_snapshot_options(snapshot_format, include_permissions)
    chunk_size = settings.MREG_SNAPSHOT_CHUNK_SIZE
    if chunk_size <= 0:
        raise SnapshotUnavailable("MREG_SNAPSHOT_CHUNK_SIZE must be positive")
    budget = SnapshotResourceBudget.from_settings()
    temporary_directory = tempfile.TemporaryDirectory(dir=settings.MREG_SNAPSHOT_TMPDIR)
    directory = Path(temporary_directory.name)
    created_at = datetime.now(timezone.utc).replace(microsecond=0)
    try:
        data = _write_snapshot_data(
            directory,
            chunk_size,
            include_permissions=include_permissions,
            budget=budget,
        )
        if data.items.count + data.deferred_records.count + data.deferred_items.count == 0:
            raise SnapshotError("The source contains no snapshot items")
        timestamp = created_at.strftime("%Y%m%dT%H%M%SZ")
        digest = hashlib.sha256()
        if snapshot_format == ARCHIVE_FORMAT:
            artifact_path = directory / f"mreg-snapshot-{timestamp}-v1.tar.gz"
            manifest = _build_manifest(data, created_at, instance)
            _build_archive(data, artifact_path, manifest, created_at, budget, digest)
            content_type = ARCHIVE_MEDIA_TYPE
        else:
            artifact_path = directory / f"mreg-import-{timestamp}-v1.json.gz"
            _build_json_artifact(data, artifact_path, requested_by, created_at, budget, digest)
            content_type = JSON_MEDIA_TYPE
        digest_hex = digest.hexdigest()
        digest_base64 = base64.b64encode(digest.digest()).decode("ascii")
        artifact_size = artifact_path.stat().st_size
        _remove_snapshot_data_files(data)
        return SnapshotArtifact(
            path=artifact_path,
            temporary_directory=temporary_directory,
            digest_hex=digest_hex,
            digest_base64=digest_base64,
            filename=artifact_path.name,
            content_type=content_type,
            size=artifact_size,
            requested_by=requested_by,
            snapshot_format=snapshot_format,
            include_permissions=include_permissions,
        )
    except Exception:
        temporary_directory.cleanup()
        raise


class SnapshotFileResponse(FileResponse):
    # The counting wrapper bypasses sendfile, so avoid a Python iteration and
    # socket write per 4 KiB for large downloads.
    block_size = 64 * 1024

    def __init__(self, artifact: SnapshotArtifact):
        self.artifact = artifact
        self.bytes_sent = 0
        self.download_completed = False
        self._snapshot_close_logged = False
        source = None
        try:
            source = artifact.path.open("rb")
            super().__init__(source, as_attachment=True, filename=artifact.filename, content_type=artifact.content_type)
            self.streaming_content = self._track_stream(self.streaming_content)
        except Exception:
            if source is not None:
                source.close()
            artifact.cleanup()
            raise

    def _track_stream(self, chunks: Iterable[bytes]) -> Iterator[bytes]:
        for chunk in chunks:
            self.bytes_sent += len(chunk)
            yield chunk
        self.download_completed = True

    def close(self) -> None:
        should_log = not self._snapshot_close_logged
        self._snapshot_close_logged = True
        try:
            super().close()
        finally:
            try:
                self.artifact.cleanup()
            finally:
                if should_log:
                    log.info(
                        "snapshot_download_closed",
                        user=self.artifact.requested_by,
                        snapshot_format=self.artifact.snapshot_format,
                        include_permissions=self.artifact.include_permissions,
                        sha256=self.artifact.digest_hex,
                        artifact_bytes=self.artifact.size,
                        bytes_sent=self.bytes_sent,
                        completed=self.download_completed,
                    )


def _error_response(code: str, message: str, status_code: int, error: SnapshotError | None = None) -> Response:
    body: dict[str, Any] = {"error": code, "message": message}
    if error and error.model is not None:
        body["source"] = {"model": error.model, "id": error.object_id}
    return Response(body, status=status_code, content_type=JSON_MEDIA_TYPE)


def _header_allows(header: str, value: str) -> bool:
    """Return whether the most specific HTTP capability range permits value."""
    value_type = value.split("/", 1)[0] if "/" in value else None
    matches: list[tuple[int, float]] = []
    for entry in header.lower().split(","):
        parts = [part.strip() for part in entry.split(";")]
        candidate = parts[0]
        quality = 1.0
        for parameter in parts[1:]:
            if parameter.startswith("q="):
                try:
                    quality = float(parameter[2:])
                except ValueError:
                    quality = 0
        if not 0 <= quality <= 1:
            quality = 0
        if candidate == value.lower():
            matches.append((2, quality))
        elif value_type and candidate == f"{value_type}/*":
            matches.append((1, quality))
        elif candidate in {"*", "*/*"}:
            matches.append((0, quality))
    if not matches:
        return False
    specificity = max(match[0] for match in matches)
    return max(quality for match_specificity, quality in matches if match_specificity == specificity) > 0


def _parse_request(request) -> SnapshotOptions:
    allowed = {"format", "include_permissions", *SUPPORTED_OPTIONS}
    unknown = set(request.query_params) - allowed
    if unknown:
        raise SnapshotRequestError(f"Unsupported query parameter: {sorted(unknown)[0]}")
    for key in allowed:
        if len(request.query_params.getlist(key)) > 1:
            raise SnapshotRequestError(f"Query parameter {key!r} may only be supplied once")
    snapshot_format = request.query_params.get("format", ARCHIVE_FORMAT)
    include_permissions_value = request.query_params.get("include_permissions", "false")
    if include_permissions_value not in {"false", "true"}:
        raise SnapshotRequestError("Option 'include_permissions' must be 'true' or 'false'")
    include_permissions = include_permissions_value == "true"
    _validate_snapshot_options(snapshot_format, include_permissions)
    for key, expected in SUPPORTED_OPTIONS.items():
        actual = request.query_params.get(key, expected)
        if actual != expected:
            raise SnapshotRequestError(f"Option {key!r} only supports {expected!r} in version 1")
    media_type = ARCHIVE_MEDIA_TYPE if snapshot_format == ARCHIVE_FORMAT else JSON_MEDIA_TYPE
    accept = request.headers.get("Accept", "*/*")
    if not _header_allows(accept, media_type):
        raise SnapshotNotAcceptable(f"The requested format requires Accept: {media_type}")
    accept_encoding = request.headers.get("Accept-Encoding")
    if accept_encoding is not None and not _header_allows(accept_encoding, "gzip"):
        raise SnapshotNotAcceptable("The snapshot requires gzip content encoding")
    return SnapshotOptions(snapshot_format=snapshot_format, include_permissions=include_permissions)


class SnapshotView(APIView):
    permission_classes = (IsSnapshotterOrAdmin,)
    renderer_classes = (SnapshotArchiveRenderer, SnapshotJSONRenderer)
    throttle_classes = (SnapshotRateThrottle,)

    def get_throttles(self):
        # Metadata probes and unsupported methods never generate an artifact.
        return super().get_throttles() if self.request.method == "GET" else []

    def handle_exception(self, exc: Exception) -> Response:
        if isinstance(exc, PermissionDenied):
            return _error_response(
                "snapshot_forbidden",
                "The principal does not have snapshot permission",
                403,
            )
        if isinstance(exc, Throttled):
            response = _error_response(
                "snapshot_throttled",
                "Snapshot request rate limit exceeded",
                429,
            )
            if exc.wait is not None:
                response["Retry-After"] = str(exc.wait)
            return response
        return super().handle_exception(exc)

    @extend_schema(
        description=(
            "Create a consistent portable snapshot. Requires membership in the configured "
            "snapshot group, or MREG administrator or superuser access. Both representations "
            "are downloaded with gzip content encoding. Data that cannot safely be translated "
            "is preserved as non-authoritative source information in deferred_records and "
            "deferred_items. Consumers must handle both sections explicitly."
        ),
        parameters=[
            OpenApiParameter(
                "format",
                OpenApiTypes.STR,
                enum=[ARCHIVE_FORMAT, JSON_FORMAT],
                default=ARCHIVE_FORMAT,
                description="Snapshot representation; the Accept header must allow the selected media type.",
            ),
            OpenApiParameter(
                "include_permissions",
                OpenApiTypes.STR,
                enum=["false", "true"],
                default="false",
                description="Include legacy permission rules. Only supported by the archive representation.",
            ),
            *[OpenApiParameter(name, OpenApiTypes.STR, enum=[value], default=value) for name, value in SUPPORTED_OPTIONS.items()],
            OpenApiParameter("Content-Encoding", OpenApiTypes.STR, OpenApiParameter.HEADER, enum=["gzip"], response=[200]),
            OpenApiParameter(
                "Content-Digest",
                OpenApiTypes.STR,
                OpenApiParameter.HEADER,
                description="SHA-256 digest of the compressed response bytes.",
                response=[200],
            ),
        ],
        responses={
            (200, ARCHIVE_MEDIA_TYPE): OpenApiResponse(
                OpenApiTypes.BINARY, description="Gzip-compressed tar archive with manifest and NDJSON data."
            ),
            (200, JSON_MEDIA_TYPE): OpenApiResponse(
                OpenApiTypes.BINARY, description="Gzip-compressed JSON document with items, deferred_records, and deferred_items."
            ),
        },
    )
    def get(self, request):
        started_at = monotonic()
        try:
            options = _parse_request(request)
            if request.method == "HEAD":
                # Digest and length are unavailable without a full export.
                media_type = ARCHIVE_MEDIA_TYPE if options.snapshot_format == ARCHIVE_FORMAT else JSON_MEDIA_TYPE
                return StreamingHttpResponse(
                    (),
                    content_type=media_type,
                    headers={"Content-Encoding": "gzip", "Cache-Control": "private, no-store"},
                )
            with snapshot_generation_lock():
                artifact = create_snapshot_artifact(
                    options.snapshot_format,
                    request.user.username,
                    request.get_host(),
                    include_permissions=options.include_permissions,
                )
        except SnapshotNotAcceptable as error:
            return _error_response("snapshot_not_acceptable", str(error), 406, error)
        except SnapshotRequestError as error:
            return _error_response("invalid_snapshot_request", str(error), 400, error)
        except SnapshotBusy as error:
            response = _error_response("snapshot_busy", str(error), 429, error)
            response["Retry-After"] = "30"
            return response
        except SnapshotLimitExceeded as error:
            log.warning(
                "snapshot_generation_limited",
                user=request.user.username,
                error=str(error),
                duration_ms=round((monotonic() - started_at) * 1000, 2),
            )
            return _error_response("snapshot_limit_exceeded", str(error), 503, error)
        except SnapshotUnavailable as error:
            return _error_response("snapshot_unavailable", str(error), 503, error)
        except SnapshotError as error:
            return _error_response("snapshot_failed", str(error), 409, error)
        except OSError:
            return _error_response("snapshot_unavailable", "The snapshot artifact could not be created", 503)

        log.info(
            "snapshot_artifact_created",
            user=request.user.username,
            snapshot_format=options.snapshot_format,
            include_permissions=options.include_permissions,
            sha256=artifact.digest_hex,
            artifact_bytes=artifact.size,
            duration_ms=round((monotonic() - started_at) * 1000, 2),
        )
        response = SnapshotFileResponse(artifact)
        response["Content-Encoding"] = "gzip"
        response["Content-Digest"] = f"sha-256=:{artifact.digest_base64}:"
        response["ETag"] = f'"snapshot-{artifact.digest_hex}"'
        response["Cache-Control"] = "private, no-store"
        response["X-Content-Type-Options"] = "nosniff"
        return response
