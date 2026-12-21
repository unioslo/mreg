#!/usr/bin/env python3
"""Generate TreeTop policy data from existing MREG API endpoints."""

from __future__ import annotations

import argparse
from dataclasses import dataclass
import hashlib
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import sys
from typing import Any, Iterable, Mapping, Sequence
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode, urljoin, urlparse
from urllib.request import Request, urlopen


ROOT = Path(__file__).resolve().parents[2]
DEFAULT_SNAPSHOT = ROOT / "treetop/fixtures/policy-source.json"
DEFAULT_OUTPUT_DIR = ROOT / "treetop/data"
SNAPSHOT_SCHEMA_VERSION = 2
API_PAGE_SIZE = 1000

LABEL_RESOURCE_KINDS = (
    "MREG::Host",
    "MREG::Ipaddress",
    "MREG::Cname",
    "MREG::Hinfo",
    "MREG::Loc",
    "MREG::Mx",
    "MREG::Naptr",
    "MREG::NameServer",
    "MREG::PtrOverride",
    "MREG::Sshfp",
    "MREG::Srv",
    "MREG::Txt",
    "MREG::BACnetID",
    "MREG::HostPolicyRole",
)

STATIC_NAME_PATTERNS = (
    {"name": "dns_wildcard", "regex": r"\*"},
    {"name": "dns_wildcard_valid_depth", "regex": r"^(?:[^.]+\.){3,}[^.]+$"},
    {"name": "dns_underscore", "regex": "_"},
)

IP_SCOPED_ACTIONS = (
    "host_create",
    "host_update",
    "host_delete",
    "host_contacts_create",
    "host_contacts_delete",
    "ipaddress_create",
    "ipaddress_update",
    "ipaddress_delete",
    "cname_update",
    "cname_delete",
    "hinfo_create",
    "hinfo_update",
    "hinfo_delete",
    "loc_create",
    "loc_update",
    "loc_delete",
    "mx_create",
    "mx_update",
    "mx_delete",
    "naptr_create",
    "naptr_update",
    "naptr_delete",
    "ptr_override_create",
    "ptr_override_update",
    "ptr_override_delete",
    "sshfp_create",
    "sshfp_update",
    "sshfp_delete",
    "srv_create",
    "srv_update",
    "srv_delete",
    "txt_create",
    "txt_update",
    "txt_delete",
    "bacnet_id_create",
    "bacnet_id_update",
    "bacnet_id_delete",
)

NETWORK_SCOPED_ACTIONS = (
    "community_create",
    "community_update",
    "community_delete",
    "host_community_mapping_create",
    "host_community_mapping_delete",
)


class ConversionError(ValueError):
    """Raised when MREG API data cannot be converted safely."""


@dataclass(frozen=True, order=True)
class NetworkPermission:
    network: str
    group: str
    regex: str
    labels: tuple[str, ...]


@dataclass(frozen=True, order=True)
class HostPolicyRole:
    name: str
    labels: tuple[str, ...]
    id: int


@dataclass(frozen=True)
class GeneratedPolicy:
    labels: str
    cedar: str
    report: str


def _object(value: Any, context: str) -> Mapping[str, Any]:
    if not isinstance(value, dict):
        raise ConversionError(f"{context} must be a JSON object")
    return value


def _array(value: Any, context: str) -> list[Any]:
    if not isinstance(value, list):
        raise ConversionError(f"{context} must be a JSON array")
    return value


def _string(row: Mapping[str, Any], field: str, context: str) -> str:
    value = row.get(field)
    if not isinstance(value, str) or not value:
        raise ConversionError(f"{context}.{field} must be a non-empty string")
    return value


def _label_names(value: Any, context: str) -> tuple[str, ...]:
    labels = _array(value, context)
    if any(not isinstance(label, str) or not label for label in labels):
        raise ConversionError(f"{context} must contain only non-empty strings")
    return tuple(sorted(set(labels)))


def validate_grant_regex(regex: str, context: str) -> None:
    """Accept a common PostgreSQL ARE and Rust regex subset for DNS names."""
    # Reject dialect-dependent escapes, flags, lookarounds, backreferences,
    # POSIX/nested classes, set operations and non-ASCII collating elements.
    token = re.compile(
        r"\\[.\\^$*+?(){}\[\]|-]|\[(?:\^)?(?:[a-zA-Z0-9._*]|[a-zA-Z0-9]-[a-zA-Z0-9])+-?\]"
        r"|\{[0-9]+(?:,[0-9]*)?\}|[a-zA-Z0-9._ ^$*+?()|-]"
    )
    offset = 0
    while offset < len(regex):
        match = token.match(regex, offset)
        if not match or regex.startswith(("(?", "++", "*+", "?+", "***"), offset):
            raise ConversionError(f"{context}.regex: Invalid permission regex {regex!r}, unsupported syntax at offset {offset}")
        if regex[offset] == "{":
            bounds = match.group()[1:-1].split(",")
            if any(len(value) > 3 or int(value or "0") > 255 for value in bounds) or regex.startswith("+", match.end()):
                raise ConversionError(f"{context}.regex has unsupported repetition at offset {offset}")
        offset = match.end()
    try:
        re.compile(regex)
    except (re.error, OverflowError, RecursionError) as exc:
        raise ConversionError(f"{context}: Invalid permission regex {regex!r}: {exc}") from exc


def _permission(row: Mapping[str, Any], context: str) -> NetworkPermission:
    network_value = _string(row, "range", context)
    group = _string(row, "group", context)
    regex = _string(row, "regex", context)
    try:
        network = str(ipaddress.ip_network(network_value, strict=True))
    except ValueError as exc:
        raise ConversionError(f"Invalid permission range {network_value!r}: {exc}") from exc
    validate_grant_regex(regex, context)
    return NetworkPermission(
        network=network,
        group=group,
        regex=regex,
        labels=_label_names(row.get("labels"), f"{context}.labels"),
    )


def _role(row: Mapping[str, Any], context: str) -> HostPolicyRole:
    if type(row.get("id")) is not int or row["id"] < 1:
        raise ConversionError(f"{context}.id must be a positive integer")
    return HostPolicyRole(
        id=row["id"],
        name=_string(row, "name", context),
        labels=_label_names(row.get("labels"), f"{context}.labels"),
    )


def parse_snapshot(text: str) -> tuple[tuple[NetworkPermission, ...], tuple[HostPolicyRole, ...]]:
    """Parse the deterministic, normalized snapshot produced from MREG endpoints."""
    try:
        payload = _object(json.loads(text), "snapshot")
    except json.JSONDecodeError as exc:
        raise ConversionError(f"Snapshot is not valid JSON: {exc}") from exc
    schema_version = payload.get("schema_version")
    if type(schema_version) is not int or schema_version != SNAPSHOT_SCHEMA_VERSION:
        raise ConversionError(f"snapshot.schema_version must be {SNAPSHOT_SCHEMA_VERSION}")

    permission_rows = _array(payload.get("permissions"), "snapshot.permissions")
    permissions = {
        _permission(_object(row, f"snapshot.permissions[{index}]"), f"snapshot.permissions[{index}]")
        for index, row in enumerate(permission_rows)
    }

    role_rows = _array(payload.get("roles"), "snapshot.roles")
    roles_by_name: dict[str, HostPolicyRole] = {}
    for index, value in enumerate(role_rows):
        context = f"snapshot.roles[{index}]"
        role = _role(_object(value, context), context)
        if role.name in roles_by_name:
            raise ConversionError(f"Duplicate host-policy role {role.name!r}")
        roles_by_name[role.name] = role
    if len({role.id for role in roles_by_name.values()}) != len(roles_by_name):
        raise ConversionError("Duplicate host-policy role id")
    return tuple(sorted(permissions)), tuple(sorted(roles_by_name.values()))


def serialize_snapshot(
    permissions: Iterable[NetworkPermission],
    roles: Iterable[HostPolicyRole],
) -> str:
    """Serialize only the endpoint fields needed to reproduce generated policy."""
    payload = {
        "schema_version": SNAPSHOT_SCHEMA_VERSION,
        "permissions": [
            {
                "group": permission.group,
                "labels": list(permission.labels),
                "range": permission.network,
                "regex": permission.regex,
            }
            for permission in sorted(set(permissions))
        ],
        "roles": [{"id": role.id, "labels": list(role.labels), "name": role.name} for role in sorted(set(roles))],
    }
    return json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n"


def snapshot_from_endpoint_rows(
    permission_rows: Sequence[Mapping[str, Any]],
    role_rows: Sequence[Mapping[str, Any]],
    label_rows: Sequence[Mapping[str, Any]],
) -> str:
    """Normalize the three existing endpoint responses into one stable snapshot."""
    label_names: dict[int, str] = {}
    names_seen: set[str] = set()
    for index, row in enumerate(label_rows):
        context = f"labels[{index}]"
        label_id = row.get("id")
        if isinstance(label_id, bool) or not isinstance(label_id, int):
            raise ConversionError(f"{context}.id must be an integer")
        name = _string(row, "name", context)
        if label_id in label_names:
            raise ConversionError(f"Duplicate label id {label_id}")
        if name in names_seen:
            raise ConversionError(f"Duplicate label name {name!r}")
        label_names[label_id] = name
        names_seen.add(name)

    def resolve_labels(row: Mapping[str, Any], context: str) -> tuple[str, ...]:
        label_ids = _array(row.get("labels"), f"{context}.labels")
        resolved: set[str] = set()
        for label_id in label_ids:
            if isinstance(label_id, bool) or not isinstance(label_id, int):
                raise ConversionError(f"{context}.labels must contain only integer label ids")
            try:
                resolved.add(label_names[label_id])
            except KeyError as exc:
                raise ConversionError(f"{context} references unknown label id {label_id}") from exc
        return tuple(sorted(resolved))

    permissions: list[NetworkPermission] = []
    for index, row in enumerate(permission_rows):
        context = f"permissions[{index}]"
        normalized = dict(row)
        normalized["labels"] = list(resolve_labels(row, context))
        permissions.append(_permission(normalized, context))

    roles: list[HostPolicyRole] = []
    for index, row in enumerate(role_rows):
        context = f"roles[{index}]"
        normalized = dict(row)
        normalized["labels"] = list(resolve_labels(row, context))
        roles.append(_role(normalized, context))
    return serialize_snapshot(permissions, roles)


def _validated_api_base_url(value: str) -> str:
    url = value.rstrip("/")
    parsed = urlparse(url)
    if parsed.scheme.lower() not in {"http", "https"} or not parsed.netloc:
        raise ConversionError("MREG API base URL must be an absolute HTTP(S) URL")
    if parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ConversionError("MREG API base URL must not contain credentials, a query, or a fragment")
    return url


def _same_origin(url: str, base_url: str) -> bool:
    parsed = urlparse(url)
    base = urlparse(base_url)
    return (parsed.scheme.lower(), parsed.netloc.lower()) == (base.scheme.lower(), base.netloc.lower())


def _fetch_paginated_rows(
    *,
    base_url: str,
    path: str,
    token: str,
    timeout: float,
    ordering: str,
) -> list[Mapping[str, Any]]:
    query = urlencode({"ordering": ordering, "page_size": API_PAGE_SIZE})
    endpoint = urljoin(base_url + "/", path.lstrip("/"))
    next_url: str | None = f"{endpoint}?{query}"
    seen_urls: set[str] = set()
    seen_ids: set[int] = set()
    expected_count: int | None = None
    rows: list[Mapping[str, Any]] = []

    while next_url is not None:
        if next_url in seen_urls:
            raise ConversionError(f"MREG API pagination loop detected at {next_url}")
        if not _same_origin(next_url, base_url):
            raise ConversionError(f"MREG API pagination URL changed origin: {next_url}")
        if urlparse(next_url).path != urlparse(endpoint).path:
            raise ConversionError(f"MREG API pagination URL changed endpoint: {next_url}")
        seen_urls.add(next_url)
        request = Request(next_url, headers={"Accept": "application/json"})
        # Do not allow urllib to copy the API token to a redirected request.
        # The endpoint URLs already include their canonical trailing slash.
        request.add_unredirected_header("Authorization", f"Token {token}")
        try:
            with urlopen(request, timeout=timeout) as response:  # noqa: S310 - URL scheme and origin are validated.
                response_url = response.geturl()
                if not _same_origin(response_url, base_url):
                    raise ConversionError(f"MREG API response changed origin: {response_url}")
                if urlparse(response_url).path != urlparse(endpoint).path:
                    raise ConversionError(f"MREG API response changed endpoint: {response_url}")
                payload = _object(json.loads(response.read()), f"response from {next_url}")
        except HTTPError as exc:
            raise ConversionError(f"MREG API returned HTTP {exc.code} for {next_url}") from exc
        except URLError as exc:
            raise ConversionError(f"Unable to reach MREG API at {next_url}: {exc.reason}") from exc
        except (json.JSONDecodeError, UnicodeDecodeError) as exc:
            raise ConversionError(f"MREG API returned invalid JSON for {next_url}: {exc}") from exc

        page_rows = _array(payload.get("results"), f"response from {next_url}.results")
        for index, value in enumerate(page_rows):
            row = _object(value, f"response from {next_url}.results[{index}]")
            row_id = row.get("id")
            if type(row_id) is not int or row_id in seen_ids:
                raise ConversionError(f"Invalid or repeated row id {row_id!r} from {next_url}")
            seen_ids.add(row_id)
            rows.append(row)
        if "next" not in payload:
            raise ConversionError(f"response from {next_url} is missing next")
        following = payload["next"]
        if following is None:
            next_url = None
        elif isinstance(following, str) and following:
            next_url = urljoin(next_url, following)
        else:
            raise ConversionError(f"response from {next_url}.next must be a URL or null")
        # Page-number pagination can skip or repeat grants when the source
        # changes mid-export. Never silently publish a truncated policy.
        count = payload.get("count")
        if type(count) is not int or count < 0 or (expected_count is not None and count != expected_count):
            raise ConversionError(f"Invalid or changing result count from {endpoint}")
        expected_count = count
        if next_url is None:
            if len(rows) != count:
                raise ConversionError(f"Incomplete results from {endpoint}: got {len(rows)} of {count}")
        elif not page_rows or len(rows) >= count:
            raise ConversionError(f"Unexpected next page from {endpoint}")
    return rows


def fetch_policy_snapshot(base_url: str, token: str, timeout: float = 20.0) -> str:
    """Fetch current policy inputs from existing MREG endpoints."""
    base_url = _validated_api_base_url(base_url)
    token = token.strip()
    if not token or "\r" in token or "\n" in token:
        raise ConversionError("MREG_API_TOKEN must be a non-empty HTTP header value")
    if not math.isfinite(timeout) or timeout <= 0:
        raise ConversionError("MREG API timeout must be a finite number greater than zero")

    labels = _fetch_paginated_rows(
        base_url=base_url,
        path="/api/v1/labels/",
        token=token,
        timeout=timeout,
        ordering="name",
    )
    permissions = _fetch_paginated_rows(
        base_url=base_url,
        path="/api/v1/permissions/netgroupregex/",
        token=token,
        timeout=timeout,
        # Multiple regexes can share a range and group. Break ties across pages.
        ordering="range,group,id",
    )
    roles = _fetch_paginated_rows(
        base_url=base_url,
        path="/api/v1/hostpolicy/roles/",
        token=token,
        timeout=timeout,
        ordering="name",
    )
    return snapshot_from_endpoint_rows(permissions, roles, labels)


def _stable_name(prefix: str, *parts: str) -> str:
    digest = hashlib.sha256("\0".join(parts).encode()).hexdigest()[:12]
    return f"{prefix}_{digest}"


def _quote(value: str) -> str:
    return json.dumps(value, ensure_ascii=False)


def _actions(actions: Sequence[str], indent: str = "        ") -> str:
    values = [f"MREG::Action::{_quote(action)}" for action in actions]
    return "[" + (",\n" + indent).join(values) + "]"


def _network_values(networks: Sequence[str]) -> str:
    # A set keeps the expression shallow even with thousands of networks.
    values = ",\n     ".join(_quote(network) for network in networks)
    return f"[{values}].contains(resource.network)"


def _permit_ip_rule(group: str, regex: str, network: str) -> str:
    label = _stable_name("netgroup", regex)
    policy_id = _stable_name("netgroup_ip", group, regex, network)
    return f"""@id("MREG.generated.{policy_id}")
permit (
    principal in MREG::Group::{_quote("group/" + group)},
    action in
        {_actions(IP_SCOPED_ACTIONS)},
    resource
)
when {{
    resource has nameLabels &&
    resource.nameLabels.contains({_quote(label)}) &&
    resource has ip &&
    resource.ip.isInRange(ip({_quote(network)}))
}};
"""


def _permit_hostname_rule(group: str, regex: str) -> str:
    label = _stable_name("netgroup", regex)
    policy_id = _stable_name("netgroup_hostname", group, regex)
    return f"""@id("MREG.generated.{policy_id}")
permit (
    principal in MREG::Group::{_quote("group/" + group)},
    action in [MREG::Action::"cname_create", MREG::Action::"cname_rename"],
    resource is MREG::Cname
)
when {{
    resource has nameLabels &&
    resource.nameLabels.contains({_quote(label)})
}};
"""


def _permit_network_rule(group: str, networks: Sequence[str]) -> str:
    policy_id = _stable_name("netgroup_network", group)
    return f"""@id("MREG.generated.{policy_id}")
permit (
    principal in MREG::Group::{_quote("group/" + group)},
    action in
        {_actions(NETWORK_SCOPED_ACTIONS)},
    resource
)
when {{
    resource has network &&
    {_network_values(networks)}
}};
"""


def role_binding(role_id: int, labels: Iterable[str]) -> str:
    """Bind a generated grant to one role instance and its reviewed labels."""
    payload = json.dumps([role_id, sorted(set(labels))])
    return hashlib.sha256(payload.encode()).hexdigest()


def _permit_role_rule(group: str, regex: str, role: HostPolicyRole, network: str) -> str:
    label = _stable_name("netgroup", regex)
    policy_id = _stable_name("hostpolicy_role", group, regex, role.name, network)
    return f"""@id("MREG.generated.{policy_id}")
permit (
    principal in MREG::Group::{_quote("group/" + group)},
    action == MREG::Action::"hostpolicy_role_host_membership_update",
    resource == MREG::HostPolicyRole::{_quote(role.name)}
)
when {{
    resource has roleBinding &&
    resource.roleBinding == {_quote(role_binding(role.id, role.labels))} &&
    resource has nameLabels &&
    resource.nameLabels.contains({_quote(label)}) &&
    resource has ip &&
    resource.ip.isInRange(ip({_quote(network)}))
}};
"""


def _group_values(permissions: Iterable[NetworkPermission], *fields: str) -> dict[tuple[str, ...], set[str]]:
    grouped: dict[tuple[str, ...], set[str]] = {}
    for permission in permissions:
        key = tuple(str(getattr(permission, field)) for field in fields)
        grouped.setdefault(key, set()).add(permission.network)
    return grouped


def _normalized_networks(networks: Iterable[str]) -> tuple[str, ...]:
    """Sort and collapse redundant ranges without mixing address families."""
    parsed = [ipaddress.ip_network(network) for network in networks]
    collapsed = [
        network
        for version in (4, 6)
        for network in ipaddress.collapse_addresses(network for network in parsed if network.version == version)
    ]
    return tuple(str(network) for network in collapsed)


def generate_policy(permissions: Sequence[NetworkPermission], roles: Sequence[HostPolicyRole]) -> GeneratedPolicy:
    permissions = tuple(sorted(set(permissions)))
    roles = tuple(sorted(set(roles)))
    regexes = sorted({permission.regex for permission in permissions})
    patterns = [{"name": _stable_name("netgroup", regex), "regex": regex} for regex in regexes]
    labels = [
        {
            "target": {"resource_type": kind, "attribute": "nameLabels"},
            "field": "hostname",
            "patterns": [
                *STATIC_NAME_PATTERNS,
                *patterns,
            ],
        }
        for kind in LABEL_RESOURCE_KINDS
    ]

    rules: list[str] = [
        "// Generated from the normalized MREG API policy snapshot. Do not edit by hand.\n",
    ]
    rule_ids: list[str] = []

    by_group_regex = _group_values(permissions, "group", "regex")
    for (group, regex), networks_set in sorted(by_group_regex.items()):
        # Keep Cedar expressions shallow regardless of the number of grants.
        for network in _normalized_networks(networks_set):
            rules.append(_permit_ip_rule(group, regex, network))
            rule_ids.append(_stable_name("netgroup_ip", group, regex, network))
        rules.append(_permit_hostname_rule(group, regex))
        rule_ids.append(_stable_name("netgroup_hostname", group, regex))

    by_group = _group_values(permissions, "group")
    for (group,), networks_set in sorted(by_group.items()):
        # Unlike IP membership, network access tests exact CIDR equality.
        # Collapsing two /25s would grant a new /24 and lose both /25 grants.
        rules.append(_permit_network_rule(group, sorted(networks_set)))
        rule_ids.append(_stable_name("netgroup_network", group))

    roles_by_label: dict[str, set[HostPolicyRole]] = {}
    for role in roles:
        for label in role.labels:
            roles_by_label.setdefault(label, set()).add(role)

    role_networks: dict[tuple[str, str, HostPolicyRole], set[str]] = {}
    for permission in permissions:
        for label in permission.labels:
            for role in roles_by_label.get(label, ()):
                key = (permission.group, permission.regex, role)
                role_networks.setdefault(key, set()).add(permission.network)

    role_count = 0
    for (group, regex, role), networks_set in sorted(role_networks.items()):
        for network in _normalized_networks(networks_set):
            rules.append(_permit_role_rule(group, regex, role, network))
            rule_ids.append(_stable_name("hostpolicy_role", group, regex, role.name, network))
            role_count += 1

    permission_labels = {label for permission in permissions for label in permission.labels}
    role_labels = roles_by_label.keys()
    report_data = {
        "permission_rows": len(permissions),
        "role_rows": len(roles),
        "unique_regexes": len(regexes),
        "generated_rules": len(rule_ids),
        "generated_role_rules": role_count,
        "unused_permission_labels": sorted(permission_labels - role_labels),
        "unmatched_role_labels": sorted(role_labels - permission_labels),
        "derived_labels": {regex: _stable_name("netgroup", regex) for regex in regexes},
        "policy_ids": sorted(rule_ids),
    }
    return GeneratedPolicy(
        labels=json.dumps(labels, indent=2, ensure_ascii=False) + "\n",
        cedar="\n".join(rules).rstrip() + "\n",
        report=json.dumps(report_data, indent=2, ensure_ascii=False, sort_keys=True) + "\n",
    )


def _outputs(output_dir: Path, policy: GeneratedPolicy) -> dict[Path, str]:
    return {
        output_dir / "labels.json": policy.labels,
        output_dir / "netgroup.cedar": policy.cedar,
        output_dir / "netgroup-conversion-report.json": policy.report,
    }


def main(argv: Sequence[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--snapshot", type=Path, default=DEFAULT_SNAPSHOT)
    parser.add_argument(
        "--api-base-url",
        default=os.environ.get("MREG_API_BASE_URL"),
        help="fetch current inputs from MREG instead of using the checked-in snapshot",
    )
    parser.add_argument(
        "--api-timeout",
        default=os.environ.get("MREG_API_TIMEOUT", "20"),
        type=float,
        help="per-request MREG API timeout in seconds (default: 20)",
    )
    parser.add_argument("--output-dir", type=Path, default=DEFAULT_OUTPUT_DIR)
    parser.add_argument("--check", action="store_true", help="fail if generated output differs")
    args = parser.parse_args(argv)

    try:
        fetched_snapshot = None
        if args.api_base_url:
            token = os.environ.get("MREG_API_TOKEN", "")
            if not token:
                raise ConversionError("MREG_API_TOKEN is required when MREG_API_BASE_URL is configured")
            fetched_snapshot = fetch_policy_snapshot(args.api_base_url, token, args.api_timeout)
            snapshot = fetched_snapshot
        else:
            snapshot = args.snapshot.read_text()
        permissions, roles = parse_snapshot(snapshot)
        generated = generate_policy(permissions, roles)
    except (ConversionError, OSError) as exc:
        print(f"Unable to generate TreeTop policy: {exc}", file=sys.stderr)
        return 2

    outputs = _outputs(args.output_dir, generated)
    if args.check:
        stale = [path for path, content in outputs.items() if not path.exists() or path.read_text() != content]
        if fetched_snapshot is not None and (not args.snapshot.exists() or args.snapshot.read_text() != fetched_snapshot):
            stale.append(args.snapshot)
        if stale:
            print("Generated TreeTop policy is stale: " + ", ".join(str(path) for path in stale), file=sys.stderr)
            return 1
        print("Generated TreeTop permission policy matches the MREG API snapshot")
        return 0

    if fetched_snapshot is not None:
        args.snapshot.parent.mkdir(parents=True, exist_ok=True)
        args.snapshot.write_text(fetched_snapshot)
        print(f"wrote {args.snapshot}")
    args.output_dir.mkdir(parents=True, exist_ok=True)
    for path, content in outputs.items():
        path.write_text(content)
        print(f"wrote {path}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
