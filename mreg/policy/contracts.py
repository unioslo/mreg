"""Authoritative MREG policy resource and action contracts.

This module deliberately has no Django dependencies.  Runtime resource adapters
and the Cedar schema generator both consume these declarations so their view of
resource kinds, identifiers, attributes, and actions cannot drift.
"""

from __future__ import annotations

from dataclasses import dataclass


CRUD_OPERATIONS = ("create", "delete", "read", "update")


@dataclass(frozen=True)
class ResourceAttributeContract:
    """One optional Cedar resource attribute."""

    name: str
    cedar_type: str = "String"


@dataclass(frozen=True)
class ResourceContract:
    """Policy-facing resource metadata shared by Python and Cedar."""

    kind: str
    operations: tuple[str, ...] = ()
    attributes: tuple[ResourceAttributeContract, ...] = ()
    identifier_fields: tuple[str, ...] = ("pk", "id", "name", "cpk", "hostpk", "network")

    @property
    def actions(self) -> tuple[str, ...]:
        token = snake_case(self.kind)
        return tuple(f"{token}_{operation}" for operation in self.operations)


def snake_case(value: str) -> str:
    """Return the stable action token for a Python/Cedar resource name."""
    import re

    if value.startswith("BACnet"):
        value = f"Bacnet{value[len('BACnet') :]}"
    value = re.sub(r"(.)([A-Z][a-z]+)", r"\1_\2", value)
    value = re.sub(r"([a-z0-9])([A-Z])", r"\1_\2", value)
    value = value.replace("-", "_")
    return re.sub(r"[^a-zA-Z0-9_]+", "_", value).strip("_").lower() or "generic"


ENDPOINT_ATTRIBUTES = tuple(
    ResourceAttributeContract(name, cedar_type)
    for name, cedar_type in (
        ("kind", "String"),
        ("id", "String"),
        ("name", "String"),
        ("path", "String"),
        ("hostname", "String"),
        ("ip", "ipaddr"),
        ("nameLabels", "Set<String>"),
        ("selfAccess", "Bool"),
        ("requesterIsOwner", "Bool"),
        ("ownerMutation", "Bool"),
        ("descriptionUpdate", "Bool"),
        ("network", "String"),
        ("roleBinding", "String"),
        ("reserved", "Bool"),
        ("lastAddress", "Bool"),
    )
)

ENDPOINT_ATTRIBUTE_TYPES = {attribute.name: attribute.cedar_type for attribute in ENDPOINT_ATTRIBUTES}


RESOURCE_CONTRACTS = (
    ResourceContract("Generic", attributes=ENDPOINT_ATTRIBUTES),
    ResourceContract("Host", CRUD_OPERATIONS, ENDPOINT_ATTRIBUTES),
    ResourceContract("HostContact", attributes=ENDPOINT_ATTRIBUTES, identifier_fields=("pk", "id", "email")),
    ResourceContract(
        "Ipaddress",
        CRUD_OPERATIONS,
        ENDPOINT_ATTRIBUTES,
        identifier_fields=("pk", "id", "ipaddress"),
    ),
    *(
        ResourceContract(kind, CRUD_OPERATIONS, ENDPOINT_ATTRIBUTES)
        for kind in (
            "Cname",
            "Hinfo",
            "Loc",
            "Mx",
            "Naptr",
            "NameServer",
            "PtrOverride",
            "Sshfp",
            "Srv",
            "Txt",
            "BACnetID",
            "Community",
            "HostCommunityMapping",
            "Label",
            "Network",
            "NetworkPolicy",
            "NetworkPolicyAttribute",
            "NetworkPolicyAttributeValue",
            "HostGroup",
            "NetworkExcludedRange",
            "ForwardZone",
            "ForwardZoneDelegation",
            "ReverseZone",
            "ReverseZoneDelegation",
            "HostPolicyAtom",
            "HostPolicyRole",
            "NetGroupRegexPermission",
        )
    ),
)


RESOURCE_CONTRACT_BY_KIND = {contract.kind: contract for contract in RESOURCE_CONTRACTS}

MEMBERSHIP_ACTIONS = {
    "superuser": "superuser_access",
    "admin": "admin_access",
    "group_admin": "hostgroup_admin_access",
    "network_admin": "network_admin_access",
    "dns_wildcard": "dns_wildcard_admin_access",
    "dns_underscore": "dns_underscore_admin_access",
    "hostpolicy_admin": "hostpolicy_admin_access",
}

ACTION_RESOURCES = {
    **{action: (contract.kind,) for contract in RESOURCE_CONTRACTS for action in contract.actions},
    **{action: ("Generic",) for action in MEMBERSHIP_ACTIONS.values()},
    "authenticated_access": ("Generic",),
    "user_info_read": ("Generic",),
    "is_superuser": ("Generic",),
    "dns_name_update": ("Srv",),
    "cname_rename": ("Cname",),
    "ip_assignment": ("Ipaddress",),
    "host_contacts_read": ("Host",),
    "host_contacts_create": ("Host",),
    "host_contacts_delete": ("Host",),
    "hostgroup_membership_update": ("HostGroup",),
    "hostpolicy_role_atom_membership_update": ("HostPolicyRole",),
    "hostpolicy_role_host_membership_update": ("HostPolicyRole",),
}
POLICY_ACTIONS = tuple(sorted(ACTION_RESOURCES))


def render_cedar_schema() -> str:
    """Render the deterministic human-readable Cedar schema."""
    lines = [
        "namespace MREG {",
        "    entity Group;",
        "    entity User in [Group];",
        "",
    ]
    for contract in RESOURCE_CONTRACTS:
        if contract.attributes:
            lines.append(f"    entity {contract.kind} = {{")
            lines.extend(f"        {attribute.name}?: {attribute.cedar_type}," for attribute in contract.attributes)
            lines.append("    };")
        else:
            lines.append(f"    entity {contract.kind};")
    for contract in RESOURCE_CONTRACTS:
        actions = [action for action in POLICY_ACTIONS if contract.kind in ACTION_RESOURCES[action]]
        if actions:
            lines.extend(("", "    action", ",\n".join(f'        "{action}"' for action in actions)))
            lines.append(f"    appliesTo {{ principal: User, resource: {contract.kind} }};")
    lines.extend(("}", ""))
    return "\n".join(lines)
