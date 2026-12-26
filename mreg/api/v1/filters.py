import operator
from functools import reduce
from ipaddress import ip_network
import re

from django.db.models import Q
from django_filters import rest_framework as filters
from django_filters.filterset import filterset_factory
from rest_framework import exceptions

from mreg.models.base import History
from mreg.models.host import BACnetID, Host, HostGroup, Ipaddress, PtrOverride
from mreg.models.network import (Label, NetGroupRegexPermission, Network,
                                 NetworkExcludedRange)
from mreg.models.resource_records import (Cname, Hinfo, Loc, Mx, Naptr, Srv,
                                          Sshfp, Txt)
from mreg.models.zone import (ForwardZone, ForwardZoneDelegation, NameServer,
                              ReverseZone, ReverseZoneDelegation)

from mreg.models.network_policy import (NetworkPolicyAttribute, NetworkPolicy, Community)

from netaddr import IPNetwork, AddrFormatError

STRING_OPERATORS = [
    "exact",
    "iexact",
    "regex",
    "contains",
    "icontains",
    "startswith",
    "istartswith",
    "endswith",
    "iendswith",
]
INT_OPERATORS = ["exact", "in", "gt", "lt"]
EXACT_OPERATORS = ["exact"]

HOST_FIELDS = {
    "host": INT_OPERATORS,
    "host__comment": STRING_OPERATORS,
    "host__contacts__email": STRING_OPERATORS,
    "host__name": STRING_OPERATORS,
    "host__ttl": INT_OPERATORS,
}

CREATED_UPDATED = {
    "created_at": INT_OPERATORS,
    "updated_at": INT_OPERATORS,
}


def model_filters(model, fields):
    """Use DRF's boolean and datetime filters for the explicit public lookup allowlist."""
    return filterset_factory(model, filterset=filters.FilterSet, fields=fields)


def lookup_aliases(alias, field, lookups):
    """Preserve explicitly suffixed lookups, including __exact."""
    return {
        f"{alias}__{lookup}": filters.CharFilter(field_name=field, lookup_expr=lookup)
        for lookup in lookups
    }


class CIDRFieldFilter(filters.CharFilter):
    def filter(self, qs, value):
        if not value:
            return qs

        try:
            cidr = IPNetwork(value)
            return qs.filter(**{f"{self.field_name}__net_contains_or_equals": str(cidr)})
        except AddrFormatError:
            raise exceptions.ValidationError(f"Invalid CIDR: {value}")


class CIDRFieldRegexFilter(filters.CharFilter):
    def filter(self, qs, value):
        if not value:
            return qs

        try:
            re.compile(value) # throws exception if invalid
            return qs.filter(**{f"{self.field_name}__regex": str(value)})
        except re.error:
            raise exceptions.ValidationError(f"Invalid regex pattern: {value}")


BACnetIDFilterSet = model_filters(BACnetID, {
    "id": INT_OPERATORS,
    **HOST_FIELDS,
})

CnameFilterSet = model_filters(Cname, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "ttl": INT_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED,
})

ForwardZoneFilterSet = model_filters(ForwardZone, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    **CREATED_UPDATED,
})

ForwardZoneDelegationFilterSet = model_filters(ForwardZoneDelegation, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "nameservers": INT_OPERATORS,
    "comment": STRING_OPERATORS,
    **CREATED_UPDATED,
})

HinfoFilterSet = model_filters(Hinfo, {
    "cpu": STRING_OPERATORS,
    "host": INT_OPERATORS,
    "os": STRING_OPERATORS,
})

class HistoryFilterSet(filters.FilterSet):
    class Meta:
        model = History
        fields = {
            "id": INT_OPERATORS,
            "timestamp": INT_OPERATORS,
            "user": STRING_OPERATORS,
            "resource": STRING_OPERATORS,
            "name": STRING_OPERATORS,
            "model_id": INT_OPERATORS,
            "model": STRING_OPERATORS,
            "action": STRING_OPERATORS,
        }

    # History keys vary by event and cannot be enumerated in Meta.fields.
    def filter_queryset(self, queryset):
        data_filters = {k: v for k, v in self.data.items() if k.startswith("data__")}

        if data_filters:
            queries = []
            for key, value in data_filters.items():
                json_key = key.split("data__")[1]
                if "__in" in json_key:
                    json_key = json_key.split("__in")[0]
                    values = value.split(",")
                    queries.append(Q(**{f"data__{json_key}__in": values}))
                else:
                    queries.append(Q(**{f"data__{json_key}": value}))

            queryset = queryset.filter(reduce(operator.and_, queries))

        return super().filter_queryset(queryset)


class HostFilterSet(filters.FilterSet):
    zone = filters.NumberFilter(field_name="zone_id")
    zone__name = filters.CharFilter(field_name="zone_id__name")
    ip_range = filters.CharFilter(
        method="filter_ip_range",
        help_text="Hosts with an IP address in this IPv4 or IPv6 CIDR.",
    )

    contact = filters.CharFilter(field_name="contacts__email")

    @classmethod
    def get_filters(cls):
        return {
            **super().get_filters(),
            **lookup_aliases("contact", "contacts__email", STRING_OPERATORS),
        }

    class Meta:
        model = Host
        fields = {
            "id": INT_OPERATORS,
            "name": [*STRING_OPERATORS, "in"],
            "contacts": INT_OPERATORS,
            "contacts__email": STRING_OPERATORS,
            "ttl": INT_OPERATORS,
            "comment": STRING_OPERATORS,
            # These are related fields, ie, inverse relationships
            "ipaddresses": INT_OPERATORS,
            "ipaddresses__ipaddress": EXACT_OPERATORS,
            "ipaddresses__macaddress": STRING_OPERATORS,
            "ptr_overrides": INT_OPERATORS,
            "ptr_overrides__ipaddress": EXACT_OPERATORS,
            "hostgroups": INT_OPERATORS,
            "hostgroups__name": STRING_OPERATORS,
            "hostgroups__description": STRING_OPERATORS,
            "bacnetid": INT_OPERATORS,
            "mxs": INT_OPERATORS,
            "mxs__priority": INT_OPERATORS,
            "mxs__mx": STRING_OPERATORS,
            "txts": INT_OPERATORS,
            "txts__txt": STRING_OPERATORS,
            "cnames": INT_OPERATORS,
            "cnames__name": STRING_OPERATORS,
            "cnames__ttl": INT_OPERATORS,
            "naptrs": INT_OPERATORS,
            "naptrs__order": INT_OPERATORS,
            "naptrs__preference": INT_OPERATORS,
            "naptrs__flag": STRING_OPERATORS,
            "naptrs__service": STRING_OPERATORS,
            "naptrs__regex": STRING_OPERATORS,
            "naptrs__replacement": STRING_OPERATORS,
            "srvs": INT_OPERATORS,
            "srvs__name": STRING_OPERATORS,
            "srvs__priority": INT_OPERATORS,
            "srvs__weight": INT_OPERATORS,
            "srvs__port": INT_OPERATORS,
            "srvs__ttl": INT_OPERATORS,
            # Keep the legacy zone_id parameters alongside the zone aliases.
            "zone_id": INT_OPERATORS,
            "zone_id__name": STRING_OPERATORS,
            **CREATED_UPDATED,
        }

    def filter_queryset(self, queryset):
        queryset = super().filter_queryset(queryset)
        for key, value in self.form.cleaned_data.items():
            if value in (None, "", [], ()) or key == "ip_range":
                continue
            field = Host._meta.get_field(self.filters[key].field_name.split("__", 1)[0])
            if field.one_to_many or field.many_to_many:
                return queryset.distinct()
        return queryset

    def filter_ip_range(self, queryset, name, value):
        try:
            network = ip_network(value, strict=False)
        except ValueError:
            raise exceptions.ValidationError({
                "ip_range": f"Invalid CIDR '{value}'. Enter an IPv4 or IPv6 CIDR, e.g. 192.0.2.0/24 or 2001:db8::/64.",
            })
        addresses = Ipaddress.objects.filter(
            ipaddress__range=(str(network.network_address), str(network.broadcast_address)),
        )
        return queryset.filter(pk__in=addresses.values("host_id"))

HostGroupFilterSet = model_filters(HostGroup, {
    "id": INT_OPERATORS,
    "description": STRING_OPERATORS,
    "hosts": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "owners": INT_OPERATORS,
    "parent": INT_OPERATORS,
    **CREATED_UPDATED,
})

IpaddressFilterSet = model_filters(Ipaddress, {
    "id": INT_OPERATORS,
    "ipaddress": STRING_OPERATORS,
    "macaddress": STRING_OPERATORS,
    **HOST_FIELDS,
})

LabelFilterSet = model_filters(Label, {
    "id": INT_OPERATORS,
    "description": STRING_OPERATORS,
    "name": STRING_OPERATORS,
    **CREATED_UPDATED,
})

LocFilterSet = model_filters(Loc, {
    "loc": STRING_OPERATORS,
    **HOST_FIELDS,
})

MxFilterSet = model_filters(Mx, {
    "id": INT_OPERATORS,
    "priority": INT_OPERATORS,
    "mx": STRING_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED
})

NameServerFilterSet = model_filters(NameServer, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "ttl": INT_OPERATORS,
    **CREATED_UPDATED,
})

NaptrFilterSet = model_filters(Naptr, {
    "id": INT_OPERATORS,
    "preference": INT_OPERATORS,
    "order": INT_OPERATORS,
    "flag": STRING_OPERATORS,
    "service": STRING_OPERATORS,
    "regex": STRING_OPERATORS,
    "replacement": STRING_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED,
})


class NetGroupRegexPermissionFilterSet(filters.FilterSet):
    range = CIDRFieldFilter(field_name="range")

    class Meta:
        model = NetGroupRegexPermission
        fields = {
            "id": INT_OPERATORS,
            "group": STRING_OPERATORS,
            "regex": STRING_OPERATORS,
            "labels": INT_OPERATORS,
            **CREATED_UPDATED,
        }


class NetworkFilterSet(filters.FilterSet):
    network = CIDRFieldFilter(field_name="network")
    network__regex = CIDRFieldRegexFilter(field_name="network")

    class Meta:
        model = Network
        fields = {
            "id": INT_OPERATORS,
            "description": STRING_OPERATORS,
            "vlan": INT_OPERATORS,
            "dns_delegated": EXACT_OPERATORS,
            "category": STRING_OPERATORS,
            "location": STRING_OPERATORS,
            "frozen": EXACT_OPERATORS,
            "reserved": INT_OPERATORS,
            "policy": INT_OPERATORS,
            "policy__name": STRING_OPERATORS,
            "policy__description": STRING_OPERATORS,
            **CREATED_UPDATED,
        }

NetworkExcludedRangeFilterSet = model_filters(NetworkExcludedRange, {
    "id": INT_OPERATORS,
    "network": INT_OPERATORS,
    "network__description": STRING_OPERATORS,
    "network__vlan": INT_OPERATORS,
    "network__dns_delegated": EXACT_OPERATORS,
    "network__category": STRING_OPERATORS,
    "network__location": STRING_OPERATORS,
    "network__frozen": EXACT_OPERATORS,
    "network__reserved": INT_OPERATORS,
    "start_ip": STRING_OPERATORS,
    "end_ip": STRING_OPERATORS,
    **CREATED_UPDATED,
})

PtrOverrideFilterSet = model_filters(PtrOverride, {
    "id": INT_OPERATORS,
    "ipaddress": EXACT_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED,
})



class ReverseZoneFilterSet(filters.FilterSet):
    network = CIDRFieldFilter(field_name="network")

    class Meta:
        model = ReverseZone
        fields = {
            "id": INT_OPERATORS,
            "name": STRING_OPERATORS,
            **CREATED_UPDATED,
        }

ReverseZoneDelegationFilterSet = model_filters(ReverseZoneDelegation, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "nameservers": INT_OPERATORS,
    "comment": STRING_OPERATORS,
    "zone": INT_OPERATORS,
    "zone__name": STRING_OPERATORS,
    **CREATED_UPDATED,
})

SrvFilterSet = model_filters(Srv, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "priority": INT_OPERATORS,
    "weight": INT_OPERATORS,
    "port": INT_OPERATORS,
    "ttl": INT_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED,
})

SshfpFilterSet = model_filters(Sshfp, {
    "id": INT_OPERATORS,
    "algorithm": INT_OPERATORS,
    "hash_type": INT_OPERATORS,
    "fingerprint": STRING_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED,
})

TxtFilterSet = model_filters(Txt, {
    "id": INT_OPERATORS,
    "txt": STRING_OPERATORS,
    **HOST_FIELDS,
    **CREATED_UPDATED,
})

NetworkPolicyAttributeFilterSet = model_filters(NetworkPolicyAttribute, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "description": STRING_OPERATORS,
    **CREATED_UPDATED,
})

NetworkPolicyFilterSet = model_filters(NetworkPolicy, {
    "id": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "description": STRING_OPERATORS,
    "attributes": INT_OPERATORS,
    "attributes__name": STRING_OPERATORS,
    "attributes__description": STRING_OPERATORS,
    **CREATED_UPDATED,
})

CommunityFilterSet = model_filters(Community, {
    "id": INT_OPERATORS,
    "network": INT_OPERATORS,
    "name": STRING_OPERATORS,
    "description": STRING_OPERATORS,
    **CREATED_UPDATED,
})
