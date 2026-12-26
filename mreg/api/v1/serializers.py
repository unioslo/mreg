import ipaddress

from django.contrib.auth.models import Group
from django.utils import timezone
from django.db import IntegrityError, transaction
from psycopg.errors import UniqueViolation
from django.conf import settings

from rest_framework import serializers
from rest_framework.exceptions import ErrorDetail, NotFound

from mreg.models.base import NameServer, Label, History
from mreg.models.zone import ForwardZone, ReverseZone, ForwardZoneDelegation, ReverseZoneDelegation
from mreg.models.host import Host, HostGroup, BACnetID, Ipaddress, PtrOverride, HostContact
from mreg.models.resource_records import Cname, Loc, Naptr, Srv, Sshfp, Txt, Hinfo, Mx
from mreg.models.network_policy import NetworkPolicy, NetworkPolicyAttribute, NetworkPolicyAttributeValue, Community, HostCommunityMapping

from mreg.models.network import Network, NetGroupRegexPermission, NetworkExcludedRange

from mreg.utils import (nonify, normalize_mac)
from mreg.validators import (validate_keys, validate_normalizeable_mac_address)
from mreg.api.errors import Conflict, ErrorCode
from mreg.types import IPAllocationMethod


class ValidationMixin:
    """Provides standard validation of data fields"""

    def validate(self, data):
        """Only allow known keys, and convert -1 or empty strings to None"""
        validate_keys(self)
        data = {key: nonify(value) for key, value in data.items()}
        return data


class CommunitySerializer(serializers.ModelSerializer):

    # Members are all the hosts that have this community assigned.
    hosts = serializers.SerializerMethodField(read_only=True)
    global_name = serializers.SerializerMethodField(read_only=True)
    network_cidr = serializers.SerializerMethodField(read_only=True)

    def get_network_cidr(self, obj) -> str:
        return str(obj.network.network)

    def get_hosts(self, obj) -> list[str] | None:
        if not self.context.get("include_community_hosts", True):
            return None
        rosters = self.context.setdefault("community_rosters", {})
        if obj.pk not in rosters:
            # values_list() would bypass the prefetched membership queryset.
            rosters[obj.pk] = [host.name for host in obj.hosts.all()]
        return rosters[obj.pk]

    def get_global_name(self, obj) -> str | None:
        # Only map if the setting is enabled.
        if not getattr(settings, "MREG_MAP_GLOBAL_COMMUNITY_NAMES", False):
            return None

        prefix = getattr(settings, "MREG_GLOBAL_COMMUNITY_TEMPLATE_PATTERN", "community")

        network = obj.network
        if network is None:
            raise ValueError({"error": f"Community {obj} has no network."})
        
        policy = network.policy
        if policy and policy.community_template_pattern:
            prefix = policy.community_template_pattern
        
        positions = self.context.setdefault("community_positions", {})
        if network.pk not in positions:
            ordered = getattr(network, "ordered_communities", None)
            if ordered is None:
                ordered = network.communities.only("pk").order_by("pk")
            positions[network.pk] = {item.pk: i for i, item in enumerate(ordered, 1)}
        index = positions[network.pk].get(obj.pk)
        if index is None:
            raise ValueError({"error": f"Community {obj} not found in network {obj.network}"})

        # Keep existing names stable when a network overrides the site-wide limit.
        site_limit = settings.MREG_MAX_COMMUNITES_PER_NETWORK
        width = len(str(site_limit)) if site_limit else 2
        return f"{prefix}{index:0{width}d}"

    class Meta:
        model = Community
        fields = ['id', 'name', 'description', 'network', 'network_cidr', 'hosts', 'global_name', 'created_at', 'updated_at']
        read_only_fields = ['network'] 


class ForwardZoneMixin(ValidationMixin):
    """Create a zone entry from the hostname."""

    def validate(self, data):
        data = super().validate(data)
        if data.get('name'):
            zone, delegation = ForwardZone.resolve_hostname(data["name"])
            data["zone"] = None if delegation else zone
        return data


class CnameSerializer(ForwardZoneMixin, serializers.ModelSerializer):
    class Meta:
        model = Cname
        fields = '__all__'

    def validate(self, data):
        data = super().validate(data)
        if data.get('name'):
            if not data['zone']:
                raise serializers.ValidationError(
                        "No zone found for {}. Rejecting CNAME.".format(data['name']))
            elif Host.objects.filter(name=data['name']).exists():
                raise serializers.ValidationError(
                    "Name in use by existing host.")

        return data


class SshfpSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Sshfp
        fields = '__all__'


class HinfoSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Hinfo
        fields = '__all__'


class MacAddressSerializerField(serializers.CharField):
    """Normalize the provided MAC address into the common format."""
    def to_representation(self, obj):
        return obj

    def to_internal_value(self, data):
        validate_normalizeable_mac_address(data)
        return normalize_mac(data)


class IpaddressSerializer(ValidationMixin, serializers.ModelSerializer):
    duplicate_error = {"ipaddress": "This IP address is already assigned to this host."}

    def save(self, **kwargs):
        ip = self.validated_data.get("ipaddress") or getattr(self.instance, "ipaddress", None)
        host = self.validated_data.get("host") or getattr(self.instance, "host", None)
        try:
            with transaction.atomic():
                if "ipaddress" in self.validated_data:
                    # Automatic allocation takes this lock before picking a free address.
                    Network.objects.select_for_update().filter(network__net_contains_or_equals=ip).only("pk").first()
                return super().save(**kwargs)
        except IntegrityError as exc:
            if isinstance(exc.__cause__, UniqueViolation) and exc.__cause__.diag.table_name == Ipaddress._meta.db_table:
                if Ipaddress.objects.filter(host=host, ipaddress=ip).exclude(pk=getattr(self.instance, "pk", None)).exists():
                    raise serializers.ValidationError(self.duplicate_error) from exc
            raise

    macaddress = MacAddressSerializerField(required=False, allow_blank=True)

    class Meta:
        model = Ipaddress
        fields = '__all__'
        # Exclude default UniqueTogetherValidator to handle it manually in validate()
        # This is needed because the validator tries to access instance.host before
        # the instance is saved, causing RelatedObjectDoesNotExist errors in DRF 3.15+
        validators = []

    def validate(self, data):
        """
        Make sure a mac address is semi-unique:
        - Unique if the IP is not in a network.
        - Only in use by one IP per network.
        
        Also validates the unique_together constraint on (host, ipaddress).
        """

        def _raise_if_mac_found(qs, mac):
            # There is a theoretical possibility that a mac address can be in use
            # by multiple IP addresses, although normally it would never be more than 1.
            inuse_set = qs.filter(macaddress=mac)
            if inuse_set.exists():
                ips = inuse_set.values_list('ipaddress', flat=True)
                msg = "macaddress already in use by: " + ", ".join(ips)
                raise Conflict(msg)

        data = super().validate(data)
        _validate_ip_not_in_network_excluded_range(data.get('ipaddress'))
        
        # Manually validate unique_together constraint on (host, ipaddress)
        # This replaces the default UniqueTogetherValidator which has issues in DRF 3.15+
        host = data.get("host")
        ipaddress = data.get("ipaddress")
        if self.instance and self.instance.pk:
            host = host or self.instance.host
            ipaddress = ipaddress or self.instance.ipaddress
            mapping = self.instance.hostcommunitymapping_set.select_related("community").first()
            if mapping:
                if host.pk != mapping.host_id:
                    raise Conflict("Remove the community binding before moving the address to another host.")
                if ipaddress != self.instance.ipaddress:
                    network = Network.objects.filter(network__net_contains_or_equals=ipaddress).first()
                    if network is None:
                        raise NotFound("No network found for the new IP address.")
                    if mapping.community.network_id != network.pk:
                        raise Conflict("Remove the community binding before moving the address to another network.")
                if settings.MREG_REQUIRE_MAC_FOR_BINDING_IP_TO_COMMUNITY and not data.get("macaddress", self.instance.macaddress):
                    raise Conflict("A bound address must retain its MAC address.")

        if host and ipaddress:
            # Check if this combination already exists
            qs = Ipaddress.objects.filter(host=host, ipaddress=ipaddress)
            if self.instance:
                qs = qs.exclude(pk=self.instance.pk)
            if qs.exists():
                raise serializers.ValidationError(self.duplicate_error)
        mac = data.get('macaddress')
        if mac is None and self.instance and self.instance.macaddress:
            mac = self.instance.macaddress

        if mac:
            macip = data.get('ipaddress') or self.instance.ipaddress
            # If MAC and IP unchanged, nothing to validate.
            instance = self.instance
            if instance:
                if instance.macaddress == mac and instance.ipaddress == macip:
                    return data

            network = Network.objects.filter(network__net_contains=macip).first()
            if not network:
                # Not in any network. What to do? Currently just make sure it is a unique mac
                # if the mac changed.
                if self.instance and self.instance.macaddress != mac:
                    _raise_if_mac_found(Ipaddress.objects, mac)
                return data

            # Validate the mac address, it should be unique in the network.
            # Exclude the existing ip address object, only look at the other addresses in the network.
            qs = network._used_ipaddresses()
            if self.instance:
                qs = qs.exclude(id=self.instance.id)
            _raise_if_mac_found(qs, mac)
        return data


class LocSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Loc
        fields = '__all__'


class MxSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Mx
        fields = '__all__'


class TxtSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Txt
        fields = '__all__'


class PtrOverrideSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = PtrOverride
        fields = '__all__'

    def validate_ipaddress(self, value):
        _validate_ip_not_in_network_excluded_range(value)
        return value


class HistorySerializer(serializers.ModelSerializer):
    def to_representation(self, instance):
        result = super().to_representation(instance)
        if instance.data_v1 is not None:
            result["data"] = instance.data_v1
        return result

    class Meta:
        model = History
        exclude = ("data_v1",)


class BACnetIDSerializer(serializers.ModelSerializer):
    hostname = serializers.CharField(read_only=True)

    class Meta:
        model = BACnetID
        fields = ('id', 'host', 'hostname',)


class BACnetID_ID_Serializer(serializers.ModelSerializer):
    class Meta:
        model = BACnetID
        fields = ('id',)

class HostContactSerializer(serializers.ModelSerializer):
    """Serializer for host contact email addresses."""
    
    class Meta:
        model = HostContact
        fields = ('id', 'email', 'created_at', 'updated_at')
        read_only_fields = ('id', 'created_at', 'updated_at')


class HostContactMutationSerializer(serializers.Serializer):
    emails = serializers.ListField(
        child=serializers.EmailField(max_length=254, error_messages={"invalid": "Invalid email address."}),
        required=False,
    )

    def validate(self, attrs):
        validate_keys(self)
        return attrs


class HostContactMutationResponseSerializer(serializers.Serializer):
    added = serializers.ListField(child=serializers.EmailField(), required=False)
    already_exists = serializers.ListField(child=serializers.EmailField(), required=False)
    removed = serializers.ListField(child=serializers.EmailField(), required=False)
    not_found = serializers.ListField(child=serializers.EmailField(), required=False)
    error = serializers.CharField(required=False)


class DhcpHostSerializer(serializers.Serializer):
    host__name = serializers.CharField()
    ipaddress = serializers.IPAddressField()
    macaddress = serializers.CharField()
    host__zone__name = serializers.CharField(allow_null=True, required=False)


class DhcpV6HostByV4Serializer(serializers.Serializer):
    host__name = serializers.CharField()
    host__zone__name = serializers.CharField(allow_null=True, required=False)
    ipaddress = serializers.IPAddressField(protocol="IPv6")
    macaddress = serializers.CharField()


class HostCommunityMappingSerializer(serializers.ModelSerializer):
    community = CommunitySerializer(read_only=True)
    ipaddress = serializers.PrimaryKeyRelatedField(read_only=True)
    
    class Meta:
        model = HostCommunityMapping
        fields = ('ipaddress', 'community')

class SrvSerializer(ForwardZoneMixin, serializers.ModelSerializer):
    class Meta:
        model = Srv
        fields = '__all__'


class NaptrSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Naptr
        fields = '__all__'

class HostWriteSerializer(serializers.ModelSerializer):
    """Writable host fields, including the asymmetric contacts input."""
    contact = serializers.CharField(required=False, allow_blank=True, help_text="Legacy space-separated emails.")
    contacts = serializers.ListField(
        child=serializers.EmailField(), required=False,
        help_text="Replaces contacts. An empty list clears them. Takes precedence over contact.",
    )

    class Meta:
        model = Host
        fields = ("name", "comment", "ttl", "contacts", "contact")


class HostAllocationSerializer(serializers.Serializer):
    ipaddress = serializers.CharField(required=False, help_text="Explicit IPv4 or IPv6 address. Omit network.")
    network = serializers.CharField(required=False, help_text="Registered CIDR for automatic allocation.")
    network_community = serializers.IntegerField(required=False, help_text="Community ID for the assigned address.")
    allocation_method = serializers.CharField(required=False, help_text="With network only. Use first (default) or random.")

    def validate(self, attrs):
        if "ipaddress" in attrs and "network" in attrs:
            raise serializers.ValidationError({
                "ipaddress": "Field is mutually exclusive with 'network'",
                "network": "Field is mutually exclusive with 'ipaddress'",
            })
        if "allocation_method" in attrs:
            if "network" not in attrs:
                raise serializers.ValidationError({
                    "allocation_method": "Field is only allowed together with 'network'",
                    "network": ErrorDetail("This field is required when 'allocation_method' is set", code=ErrorCode.REQUIRED),
                })
            try:
                attrs["allocation_method"] = IPAllocationMethod(attrs["allocation_method"].lower())
            except ValueError:
                options = ", ".join(method.value for method in IPAllocationMethod)
                raise serializers.ValidationError({"allocation_method": f"allocation_method must be one of {options}"})
        return attrs


class HostCreateSerializer(HostWriteSerializer, HostAllocationSerializer):
    class Meta(HostWriteSerializer.Meta):
        fields = (*HostWriteSerializer.Meta.fields, "ipaddress", "network", "network_community", "allocation_method")


class CommunityRemovalSerializer(serializers.Serializer):
    ipaddress = serializers.IPAddressField(required=False, help_text="Required when more than one address matches.")


class CommunityMemberSerializer(CommunityRemovalSerializer):
    id = serializers.IntegerField(required=False, help_text="Host ID. Provide an ID, an IP address, or both.")

    def validate(self, attrs):
        if not attrs.get("id") and not attrs.get("ipaddress"):
            raise serializers.ValidationError("Either 'id' or 'ipaddress' is required")
        return attrs


class HostSerializer(ForwardZoneMixin, serializers.ModelSerializer):
    """
    To properly represent a host we include its related objects.
    """
    ipaddresses = IpaddressSerializer(many=True, read_only=True)
    cnames = CnameSerializer(many=True, read_only=True)
    mxs = MxSerializer(many=True, read_only=True)
    txts = TxtSerializer(many=True, read_only=True)
    ptr_overrides = PtrOverrideSerializer(many=True, read_only=True)
    srvs = SrvSerializer(many=True, read_only=True)
    naptrs = NaptrSerializer(many=True, read_only=True)
    sshfps = SshfpSerializer(many=True, read_only=True, source="sshfp_set")

    hostgroups = serializers.SlugRelatedField(
        many=True,
        read_only=True,
        slug_field='name',
    )

    roles = serializers.SlugRelatedField(
        many=True,
        read_only=True,
        slug_field='name',
        source='hostpolicyroles'
    )
    hinfo = HinfoSerializer(read_only=True)
    loc = LocSerializer(read_only=True)
    bacnetid = BACnetID_ID_Serializer(read_only=True)

    # New read-only field that includes the IP mapping information.
    communities = HostCommunityMappingSerializer(
        many=True, read_only=True, source="hostcommunitymapping_set",
        allow_null=True, help_text="Communities to which the host belongs, with IP mapping."
    )
    
    # Contacts: read returns full objects; write is handled manually via initial_data
    contacts = HostContactSerializer(many=True, read_only=True, help_text="Contact email addresses for this host (read-only).")
    contact = serializers.CharField(
        required=False,
        allow_blank=True,
        write_only=True,
        help_text="Space-separated contact emails (deprecated, use contacts instead)."
    )

    class Meta:
        model = Host
        fields = '__all__'
    
    def to_representation(self, instance):
        """Customize serialization output."""
        ret = super().to_representation(instance)
        # Add backward-compatible contact field (space-separated emails)
        emails = instance.get_contact_emails()
        ret['contact'] = ' '.join(emails) if emails else ''
        return ret

    def validate(self, data):
        data = super().validate(data)

        name = data.get('name')
        if name:
            if Cname.objects.filter(name=name).exists():
                raise Conflict("CNAME record exists for {}".format(name))
            if Host.objects.filter(name=name).exists():
                raise Conflict("Host already exists with name {}".format(name))

        return data

    def _contact_emails(self, validated_data):
        legacy = validated_data.pop("contact", None)
        if "contacts" not in self.initial_data:
            return legacy.split() if legacy else None
        if hasattr(self.initial_data, "getlist"):
            raw = self.initial_data.getlist("contacts")
        else:
            raw = self.initial_data["contacts"]
        if isinstance(raw, str):
            raw = [raw]
        if not isinstance(raw, list) or any(not isinstance(item, str) for item in raw):
            raise serializers.ValidationError({"contacts": "Expected a list of email addresses."})
        return raw

    def _add_contacts_to_host(self, host: Host, contacts: list[str]) -> None:
        """
        Add contacts to a host, collecting any validation errors.
        
        Args:
            host: The Host instance to add contacts to
            contacts: List of email addresses to add
            
        Raises:
            serializers.ValidationError: If any email addresses are invalid
        """
        result = host.add_contacts(contacts)
        
        if result['invalid']:
            raise serializers.ValidationError(
                {"contacts": f"Invalid email address(es): {', '.join(result['invalid'])}"}
            )
    
    def create(self, validated_data):
        ipaddr = validated_data.pop('ipaddress', None)
        community = validated_data.pop('communities', None)
        
        contacts = self._contact_emails(validated_data)

        with transaction.atomic():
            host = Host.objects.create(**validated_data)

            if ipaddr:
                try:
                    ipaddress.ip_address(ipaddr)
                except ValueError:
                    raise serializers.ValidationError({"ipaddress": "Invalid IP address."})
                Ipaddress.objects.create(host=host, ipaddress=ipaddr)
            
            # Add contact emails if provided
            if contacts:
                self._add_contacts_to_host(host, contacts)
            
            # Assign community if provided
            if community:
                self._assign_community(host, community)
        
        return host
    
    def update(self, instance, validated_data):
        ipaddr = validated_data.pop('ipaddress', None)
        community = validated_data.pop('communities', None)
        contacts = self._contact_emails(validated_data)

        with transaction.atomic():
            # Update host fields
            for attr, value in validated_data.items():
                # Communities and contacts are handled separately, below
                if attr in ('communities', 'contacts'): 
                    continue
                setattr(instance, attr, value)
            instance.save()
            
            # Update IP addresses if provided
            if ipaddr is not None:
                # We won't touch existing IPs. This is a semantic debate of
                # patch vs put at some point.
                # instance.ipaddresses.all().delete()
                try:
                    ipaddress.ip_address(ipaddr)
                except ValueError:
                    raise serializers.ValidationError({"ipaddress": "Invalid IP address."})
                Ipaddress.objects.create(host=instance, ipaddress=ipaddr)
            
            # Update contact emails if provided (replaces all contacts)
            # Note: instance must be saved before manipulating M2M relationships
            if contacts is not None:
                instance.contacts.clear()
                if contacts:  # Only add if list is not empty
                    self._add_contacts_to_host(instance, contacts)
            
            # Assign or unassign community
            if community is not None:
                if community:
                    self._assign_community(instance, community)
                else:
                    self._unassign_community(instance, community)
        
        return instance
    
    def _assign_community(self, host: Host, community: Community) -> None:
        """
        Assigns the community to the host after validating network compatibility.
        """
        policy = community.policy # type: ignore (reverse relation)
        if not policy:
            raise serializers.ValidationError({"error": "Community must be associated with a NetworkPolicy."})
        
        # Check if any of the host's IPs are within the networks
        compatible = False
        for ip in host.ipaddresses.all(): # type: ignore (reverse relation)
            if Network.objects.filter(network__net_contains=ip.ipaddress, policy=policy).exists():
                compatible = True
                break
        
        if not compatible:
            raise serializers.ValidationError({
                "error": "Host's IP addresses do not match the community's network policy."
            })
        
        host.add_to_community(community)
        host.save()    

    def _unassign_community(self, host: Host, community: Community) -> None:
        """
        Unassigns the community from the host.
        """
        host.remove_from_community(community)
        host.save()

class HostNameSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = Host
        fields = ('name',)




class NameServerSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = NameServer
        fields = '__all__'



class NetworkExcludedRangeSerializer(ValidationMixin, serializers.ModelSerializer):
    class Meta:
        model = NetworkExcludedRange
        fields = '__all__'

    def validate(self, data):
        data = super().validate(data)

        def _get_ip(attr):
            ip = data.get(attr) or getattr(self.instance, attr)
            return ipaddress.ip_address(ip)

        start_ip = _get_ip('start_ip')
        end_ip = _get_ip('end_ip')
        network_obj = data.get('network') or self.instance.network
        if self.instance and network_obj != self.instance.network:
            raise serializers.ValidationError({"network": "Cannot move an exclusion between networks."})
        if start_ip > end_ip:
            raise serializers.ValidationError(
                f"start_ip {start_ip} larger than end_ip {end_ip}")
        for ip in (start_ip, end_ip):
            if ip not in network_obj.network:
                raise serializers.ValidationError(
                    f"IP {ip} is not contained in {network_obj.network}")
        overlaps = network_obj.excluded_ranges.filter(start_ip__lte=str(end_ip), end_ip__gte=str(start_ip))
        if self.instance:
            overlaps = overlaps.exclude(pk=self.instance.pk)
        if existing := overlaps.first():
            raise serializers.ValidationError(f"Request overlaps with existing: {existing}")
        return data




class NetGroupRegexPermissionSerializer(ValidationMixin, serializers.ModelSerializer):
    range = serializers.CharField()

    class Meta:
        model = NetGroupRegexPermission
        fields = (
            'id',
            'created_at',
            'updated_at',
            'group',
            'range',
            'regex',
            'labels',
        )


class BaseZoneSerializer(ValidationMixin, serializers.ModelSerializer):
    nameservers = NameServerSerializer(read_only=True, many=True)

    class Meta:
        fields = '__all__'

    def validate(self, data):
        data = super().validate(data)
        if data.get('serialno'):
            data['serialno_updated_at'] = timezone.now()
        return data

    def create(self):
        return self.Meta.model(**self.validated_data)


class ForwardZoneSerializer(BaseZoneSerializer):

    class Meta(BaseZoneSerializer.Meta):
        model = ForwardZone


class ReverseZoneSerializer(BaseZoneSerializer):
    network = serializers.CharField(read_only=True, required=False)

    class Meta(BaseZoneSerializer.Meta):
        model = ReverseZone


class BaseZoneDelegationSerializer(BaseZoneSerializer):

    class Meta(BaseZoneSerializer.Meta):
        pass

    def validate(self, data):
        data = super().validate(data)
        if data.get('name') and data.get('zone'):
            parentzone = data.get('zone')
            name = data.get('name')
            if not name.endswith(f".{parentzone.name}"):
                raise serializers.ValidationError(
                    f"Delegation {name} is not contained in {parentzone}")
        return data


class ForwardZoneDelegationSerializer(BaseZoneDelegationSerializer):

    class Meta(BaseZoneDelegationSerializer.Meta):
        model = ForwardZoneDelegation


class ReverseZoneDelegationSerializer(BaseZoneDelegationSerializer):

    class Meta(BaseZoneSerializer.Meta):
        model = ReverseZoneDelegation


class ForwardZoneByHostnameSerializer(serializers.Serializer):
    zone = ForwardZoneSerializer(required=False)
    delegation = ForwardZoneDelegationSerializer(required=False)


class GroupSerializer(serializers.ModelSerializer):

    class Meta:
        model = Group
        fields = ('name',)


class HostGroupNameSerializer(serializers.ModelSerializer):

    class Meta:
        model = HostGroup
        fields = ('name', )


class HostGroupSerializer(serializers.ModelSerializer):
    parent = HostGroupNameSerializer(many=True, read_only=True)
    groups = HostGroupNameSerializer(many=True, read_only=True)
    hosts = HostNameSerializer(many=True, read_only=True)
    owners = GroupSerializer(many=True, read_only=True)

    class Meta:
        model = HostGroup
        fields = '__all__'


def _validate_ip_not_in_network_excluded_range(ip):
    if ip is None:
        return
    qs = NetworkExcludedRange.objects.filter(start_ip__lte=ip,
                                                         end_ip__gte=ip)
    if qs.exists():
        raise serializers.ValidationError(
                f"IP {ip} in an excluded range: {qs.first()}")


class LabelSerializer(serializers.ModelSerializer):
    class Meta:
        model = Label
        fields = '__all__'


class NetworkPolicyAttributeValueSerializer(serializers.ModelSerializer):
    name = serializers.CharField(write_only=True)
    value = serializers.BooleanField()

    class Meta:
        model = NetworkPolicyAttributeValue
        fields = ['name', 'value']

    def to_representation(self, instance):
        return {
            'name': instance.attribute.name,
            'value': instance.value
        }

    def create(self, validated_data):
        name = validated_data.pop('name')
        try:
            attribute = NetworkPolicyAttribute.objects.get(name=name)
        except NetworkPolicyAttribute.DoesNotExist:
            raise serializers.ValidationError(
                f"NetworkPolicyAttribute with name '{name}' does not exist."
            )
        policy = self.context.get('policy')
        if not policy:
            raise serializers.ValidationError("Policy context is required.")
        return NetworkPolicyAttributeValue.objects.create(
            attribute=attribute, value=validated_data.get('value', False), policy=policy
        )

    def update(self, instance, validated_data):
        name = validated_data.get('name', instance.attribute.name)
        value = validated_data.get('value', instance.value)

        if name != instance.attribute.name:
            try:
                attribute = NetworkPolicyAttribute.objects.get(name=name)
            except NetworkPolicyAttribute.DoesNotExist:
                raise serializers.ValidationError(
                    f"NetworkPolicyAttribute with name '{name}' does not exist."
                )
            instance.attribute = attribute

        instance.value = value
        instance.save()
        return instance


class NetworkPolicySerializer(serializers.ModelSerializer):
    attributes = NetworkPolicyAttributeValueSerializer(
        many=True,
        source='network_policy_attribute_values',
        required=False
    )
    communities = CommunitySerializer(many=True, read_only=True)

    class Meta:
        model = NetworkPolicy
        fields = ['id', 'name', 'description', 'attributes', 'communities', 'community_template_pattern', 'created_at', 'updated_at']

    def validate_name(self, value):
        value = value.lower()
        if self.instance:
            if NetworkPolicy.objects.exclude(id=self.instance.id).filter(name=value).exists():
                raise serializers.ValidationError(f"NetworkPolicy with the name '{value}' already exists.")
        else:
            if NetworkPolicy.objects.filter(name=value).exists():
                raise serializers.ValidationError(f"NetworkPolicy with the name '{value}' already exists.")
        return value

    def validate_attributes(self, value):
        if not isinstance(value, list):
            raise serializers.ValidationError("Attributes must be a list of dictionaries.")
        
        for element in value:
            if not isinstance(element, dict):
                raise serializers.ValidationError("Each attribute must be a dictionary.")

        attribute_names = [attr['name'] for attr in value]
        existing_attributes = NetworkPolicyAttribute.objects.filter(
            name__in=attribute_names
        ).values_list('name', flat=True)
        missing_attributes = set(attribute_names) - set(existing_attributes)
        if missing_attributes:
            raise serializers.ValidationError(
                f"The following attributes do not exist: {', '.join(missing_attributes)}"
            )
        return value

    @transaction.atomic
    def create(self, validated_data):
        attributes_data = validated_data.pop('network_policy_attribute_values', [])
        network_policy = NetworkPolicy.objects.create(**validated_data)

        # Pass the policy instance to the nested serializer via context
        for attr in attributes_data:
            serializer = NetworkPolicyAttributeValueSerializer(
                data=attr,
                context={'policy': network_policy}
            )
            serializer.is_valid(raise_exception=True)
            serializer.save()

        return network_policy

    @transaction.atomic
    def update(self, instance, validated_data):
        attributes_data = validated_data.pop('network_policy_attribute_values', None)

        # Update the NetworkPolicy fields
        for attr, value in validated_data.items():
            setattr(instance, attr, value)
        instance.save()

        if attributes_data is not None:
            # Clear existing attributes
            NetworkPolicyAttributeValue.objects.filter(policy=instance).delete()
            # Recreate attributes
            for attr in attributes_data:
                serializer = NetworkPolicyAttributeValueSerializer(
                    data=attr,
                    context={'policy': instance}
                )
                serializer.is_valid(raise_exception=True)
                serializer.save()

        return instance

class NetworkPolicyAttributeSerializer(serializers.ModelSerializer):
    class Meta:
        model = NetworkPolicyAttribute
        fields = ['id', 'name', 'description', 'created_at', 'updated_at']


class NetworkSerializer(ValidationMixin, serializers.ModelSerializer):
    network = serializers.CharField()
    excluded_ranges = NetworkExcludedRangeSerializer(many=True, read_only=True)
    
    # Expand the entire policy object
    policy = NetworkPolicySerializer(read_only=True)
    communities = CommunitySerializer(many=True, read_only=True)

    class Meta:
        model = Network
        fields = (
            'id',
            'excluded_ranges',
            'policy',
            'communities',
            'created_at',
            'updated_at',
            'network',
            'description',
            'vlan',
            'dns_delegated',
            'category',
            'location',
            'frozen',
            'reserved',
            'max_communities',
        )


class NetworkPatchSerializer(NetworkSerializer):
    policy = serializers.PrimaryKeyRelatedField(queryset=NetworkPolicy.objects.all(), required=False, allow_null=True)

    def validate_policy(self, policy):
        if policy is not None:
            policy.can_be_used_with_communities_or_raise()
        return policy
