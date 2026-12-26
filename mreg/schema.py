"""Shared API documentation, response and authentication conventions."""

import re

from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.openapi import AutoSchema


class MregAutoSchema(AutoSchema):
    """Describe MREG's common write responses without changing operation IDs."""

    def get_tags(self):
        resource = self.path.removeprefix("/api/").removeprefix("v1/").split("/")[0]
        if resource.startswith("token-") or self.path == "/api/meta/user":
            return ["Authentication"]
        if resource in {"networks", "dhcphosts"}:
            return ["Networks"]
        if resource in {"zones", "zonefiles"}:
            return ["Zones"]
        if resource in {"hostpolicy", "networkpolicies", "networkpolicyattributes", "permissions"}:
            return ["Policies"]
        if resource in {"hosts", "hostgroups", "ipaddresses", "labels", "bacnet"}:
            return ["Hosts"]
        if resource in {"meta", "history"}:
            return ["Operations"]
        return ["DNS records"]

    def get_summary(self):
        verbs = {"GET": "Get", "POST": "Create", "PATCH": "Update", "PUT": "Replace", "DELETE": "Delete"}
        verb = verbs[self.method]
        if self.method == "GET" and self.path.endswith("/"):
            verb = "List"
        tokens = [part for part in self.path.removeprefix("/api/").removeprefix("v1/").strip("/").split("/")
                  if not part.startswith("{") and part != "meta"]
        labels = {
            "bacnet": "BACnet", "ids": "IDs", "hostgroups": "host groups", "ipaddresses": "IP addresses",
            "hostpolicy": "host policy", "networkpolicies": "network policies", "networkpolicyattributes": "network policy attributes",
            "dhcphosts": "DHCP hosts", "zonefiles": "zone file", "ptroverrides": "PTR overrides",
            "netgroupregex": "name rules", "cnames": "CNAME records", "hinfos": "HINFO records", "locs": "LOC records",
            "mxs": "MX records", "naptrs": "NAPTR records", "srvs": "SRV records", "sshfps": "SSHFP records", "txts": "TXT records",
        }
        special = {"token-auth": "Issue a token", "token-logout": "Revoke the current token",
                   "token-is-valid": "Check the current token", "user": "Get user and token details"}
        if tokens[0] in special:
            return special[tokens[0]]
        if tokens[-1] in {"contacts", "owners", "groups", "hosts", "atoms"} and len(tokens) > 1:
            verb = {"POST": "Add", "DELETE": "Remove"}.get(self.method, verb)
        parts = [labels.get(token, token.replace("_", " ")) for token in tokens]
        if tokens[0] == "zones" and len(tokens) > 1:
            parts[:2] = [parts[1] + " zones"]
        if tokens[0] == "health":
            return "Check LDAP connectivity" if tokens[-1] == "ldap" else "Get service heartbeat"
        if tokens[0] == "bacnet":
            parts = ["BACnet IDs"]
        if tokens[0] == "hostpolicy":
            parts[:2] = ["host policy " + parts[1]]
        if tokens[0] == "dhcphosts":
            family = {"ipv4": "IPv4", "ipv6": "IPv6", "ipv6byipv4": "IPv6 by IPv4"}.get(tokens[-1], "")
            return ("List DHCP hosts " + family).strip()
        if verb != "List" and tokens[-1] not in {"contacts", "nameservers", "metrics", "libraries"}:
            singular = {"IP addresses": "IP address", "network policies": "network policy", "communities": "community"}
            parts[-1] = singular.get(parts[-1], parts[-1].removesuffix("s"))
        return f"{verb} " + " / ".join(parts)

    def get_description(self):
        description = super().get_description()
        sections = re.split(r"(?im)^(get|post|patch|put|delete):[ \t]*", description)
        if len(sections) > 1:
            by_method = dict(zip((m.upper() for m in sections[1::2]), sections[2::2]))
            return by_method.get(self.method, "").strip()
        if description.startswith(("A view mixin", "Makes sure patch", "Re-implementation of")):
            return ""
        return description

    def get_operation(self, *args, **kwargs):
        operation = super().get_operation(*args, **kwargs)
        if operation is None:
            return None
        if self.method == "PATCH" and getattr(self.view, "patch_returns_location", False):
            responses = operation["responses"]
            responses.pop("200", None)
            responses["204"] = {
                "description": "Updated. Fetch the resource at the URL in the Location header.",
                "headers": {"Location": {"schema": {"type": "string"}, "description": "Updated resource URL"}},
            }
        if self.method == "DELETE" and (body := getattr(self.view, "delete_body", None)):
            component = self.resolve_serializer(body(), "request")
            operation["requestBody"] = {
                "required": False,
                "content": {"application/json": {"schema": component.ref}},
            }
        if self.path == "/api/v1/hosts/" and self.method == "GET":
            common = ("ip_range", "name", "name__in", "page", "page_size", "ordering", "include_community_hosts")
            rank = {name: i for i, name in enumerate(common)}
            operation["parameters"].sort(key=lambda param: rank.get(param["name"], len(rank)))
        return operation


class KeycloakBearerScheme(OpenApiAuthenticationExtension):
    target_class = "mreg.authentication.KeycloakBearerAuthentication"
    name = "keycloakBearer"
    priority = 1

    def get_security_definition(self, auto_schema: AutoSchema) -> dict[str, str]:
        return {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
