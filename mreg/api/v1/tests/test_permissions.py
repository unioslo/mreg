from enum import Enum
from unittest import mock

from django.conf import settings
from django.contrib.auth.models import Group
from django.test import RequestFactory, SimpleTestCase
from django.core.handlers.wsgi import WSGIRequest
from rest_framework.exceptions import PermissionDenied
from rest_framework.test import APIClient, force_authenticate
from mreg.api.permissions import (
    CRUDPermissionsMixin,
    IsGrantedNetGroupRegexPermission,
    IsGrantedReservedAddressPermission,
    _deny_superuser_only_names,
)
from mreg.models.auth import User
from mreg.models.host import Host, Ipaddress
from mreg.models.network import Network, NetGroupRegexPermission
from mreg.api.v1 import views as v1_views

from .tests import MregAPITestCase


class TestCRUDPermissionsMixin(SimpleTestCase):
    def test_default_operation_permissions_are_denied(self):
        permission = CRUDPermissionsMixin()
        request = mock.Mock()
        view = mock.Mock()
        serializer_or_model = mock.Mock()

        self.assertFalse(permission.has_create_permission(request, view, serializer_or_model))
        self.assertFalse(permission.has_update_permission(request, view, serializer_or_model))
        self.assertFalse(permission.has_destroy_permission(request, view, serializer_or_model))

    def test_missing_request_does_not_trigger_name_restrictions(self):
        self.assertFalse(_deny_superuser_only_names(name="*.example.org", request=None))


def get_mock_user(
    superuser: bool = False,
    admin: bool = False,
    network_admin: bool = False,
    hostgroup_admin: bool = False,
    dns_wildcard_admin: bool = False,
    underscore_admin: bool = False,
    hostpolicy_admin: bool = False,
) -> mock.Mock:
    """Helper function to create a mock user with specific permissions."""
    user = mock.Mock(spec=User)
    
    # Ensure all `is_mreg_*` attributes are set to False by default
    group_attrs = {attr: False for attr in dir(User) if attr.startswith("is_mreg_")}

    def set_attr(name: str):
        group_attrs.update({attr: True for attr in dir(User) if name in attr})

    if superuser:
        set_attr("superuser")
    if admin:
        set_attr("admin")
    if network_admin:
        set_attr("network_admin")
    if hostgroup_admin:
        set_attr("hostgroup_admin")
    if dns_wildcard_admin:
        set_attr("dns_wildcard_admin")
    if underscore_admin:
        set_attr("underscore_admin")
    if hostpolicy_admin:
        set_attr("hostpolicy_admin")

    user.configure_mock(**group_attrs)
    user.group_list = []
    user.username = "mockuser"
    return user


def get_mock_request(user: mock.Mock, mock_user_from_request: mock.Mock, path: str = "/") -> WSGIRequest:
    """Helper function to create a mock request with a given user."""
    request = RequestFactory().post(path)
    request.user = user
    # Make it so every time we call User.from_request, it returns the mock user
    mock_user_from_request.return_value = user
    force_authenticate(request, user=user)
    return request


def create_network_and_permissions(
    *groups: str,
    network: str,
    regex: str = r'.*\.example\.org$',
    description: str = 'Test network'
) -> Network:
    """Create a network and assign permissions to it for the given group(s)."""
    net = Network.objects.create(network=network, description=description)
    for group in groups:
        NetGroupRegexPermission.objects.create(group=group, range=network, regex=regex)
    return net



class TestIsGrantedNetGroupRegexPermission(MregAPITestCase):

    @mock.patch('mreg.api.permissions.User.from_request')
    @mock.patch('mreg.api.permissions.IsGrantedNetGroupRegexPermission.has_obj_perm', return_value=False)
    @mock.patch('mreg.api.permissions.IsGrantedNetGroupRegexPermission._get_hostname_and_ips',
                return_value=('hostname', ['ip']))
    def test_unhandled_view(
        self,
        mock_get_hostname_and_ips,
        mock_has_obj_perm,
        mock_user_from_request,
    ):
        user = get_mock_user()  # Regular user
        user.is_member_of_any.return_value = False
        request = get_mock_request(user, mock_user_from_request)

        # Mock view that is not an instance of any of the checked classes
        view = mock.Mock()

        # Mock object that doesn't have 'host' attribute
        view.get_object = mock.Mock(return_value=None)
        view.__class__.__name__ = "MockView"

        # Mock serializer with data that doesn't have 'host' or 'ipaddress'
        serializer = mock.Mock()
        serializer.validated_data = {}

        permission = IsGrantedNetGroupRegexPermission()

        with self.assertRaises(PermissionDenied):
            permission.has_create_permission(request, view, serializer)

        with self.assertRaises(PermissionDenied):
            permission.has_update_permission(request, view, serializer)

        with self.assertRaises(PermissionDenied):
            permission.has_destroy_permission(request, view, serializer)

    @mock.patch('mreg.api.permissions.User.from_request')
    def test_destroy_permission_reserved_ipaddress_denied(self, mock_user_from_request):
        class DummyObj:
            def __init__(self, name, ipaddress):
                self.name = name
                self.ipaddress = ipaddress

        user = get_mock_user()  # Regular user
        request = get_mock_request(user, mock_user_from_request)

        # Reserve a network containing the dummy IP
        Network.objects.create(network="10.0.0.0/24", description="net")

        view = v1_views.HostDetail()
        view.get_object = mock.Mock(return_value=DummyObj("host.example.org", "10.0.0.0"))

        serializer = mock.Mock()
        serializer.validated_data = {}

        permission = IsGrantedNetGroupRegexPermission()

        self.assertFalse(permission.has_destroy_permission(request, view, serializer))


class NetGroupRegexPermissionTestCase(MregAPITestCase):

    data = {'group': 'testgroup', 'range': '10.0.0.0/24',
            'regex': r'.*\.example\.org$'}
    
    def test_create(self):
        self.assert_post('/permissions/netgroupregex/', self.data)

    def test_get(self):
        self.assert_get('/permissions/netgroupregex/')
        ret1 = self.assert_post('/permissions/netgroupregex/', self.data)
        ret2 = self.assert_get('/permissions/netgroupregex/{}'.format(ret1.json()['id']))
        self.assertEqual(ret1.json(), ret2.json())

    def test_get_ordering(self):
        obj1 = self.data
        obj2 = self.data.copy()
        obj2["group"] = 'testgroup2'

        self.assert_post('/permissions/netgroupregex/', obj1)
        self.assert_post('/permissions/netgroupregex/', obj2)
        ret1 = self.assert_get('/permissions/netgroupregex/?ordering=range,group')
        self.assertEqual(ret1.json()['results'][0]['group'], obj1['group'])
        self.assertEqual(ret1.json()['results'][1]['group'], obj2['group'])

    def test_get_at_different_privilege_levels(self):
        """Verify get at different privilege levels."""
        ret1 = self.assert_post('/permissions/netgroupregex/', self.data)
        self.client = self.get_token_client(superuser=False, adminuser=False)
        ret2 = self.assert_get('/permissions/netgroupregex/{}'.format(ret1.json()['id']))
        self.assertEqual(ret1.json(), ret2.json())
        self.client = APIClient()
        self.assert_get_and_401('/permissions/netgroupregex/{}'.format(ret1.json()['id']))

    def test_list(self):
        ret1 = self.assert_post('/permissions/netgroupregex/', self.data)
        data = self.assert_get('/permissions/netgroupregex/').json()
        self.assertEqual(data['count'], 1)
        self.assertEqual(data['results'][0], ret1.json())

    def test_update(self):
        ret1 = self.assert_post('/permissions/netgroupregex/', self.data)
        self.assert_patch('/permissions/netgroupregex/{}'.format(ret1.json()['id']),
                          {'group': 'testgroup2'})
        ret = self.assert_get('/permissions/netgroupregex/{}'.format(ret1.json()['id']))
        self.assertEqual(ret.json()['group'], 'testgroup2')

    # a non-privileged user shouldn't be able to change labels on permissions
    def test_alter_labels(self):
        # create a permission
        ret1 = self.assert_post('/permissions/netgroupregex/', self.data)
        # create a normal label
        self.assert_post('/api/v1/labels/', {'name': 'normal_label', 'description': 'A normal label'})
        # find the id of the label
        response = self.assert_get('/api/v1/labels/name/normal_label')
        labeldata = response.json()
        # switch to a non-privileged client
        self.client = self.get_token_client(superuser=False, adminuser=False)
        # verify that trying to add the label to the permission fails
        self.assert_patch_and_403('/permissions/netgroupregex/{}'.format(ret1.json()['id']),
                                  {'labels': [labeldata['id']]})

    def test_delete(self):
        ret1 = self.assert_post('/permissions/netgroupregex/', self.data)
        data = self.assert_get('/permissions/netgroupregex/').json()
        self.assertEqual(data['count'], 1)
        self.assert_delete('/permissions/netgroupregex/{}'.format(ret1.json()['id']))
        data = self.assert_get('/permissions/netgroupregex/').json()
        self.assertEqual(data['count'], 0)


class NetGroupRegexPermissionTestCaseAsAdmin(NetGroupRegexPermissionTestCase):

    def setUp(self):
        self.client = self.get_token_client(superuser=False, adminuser=True)


class ReservedAddressPermissionsTestCase(MregAPITestCase):
    """Test IsGrantedReservedAddressPermission for network and broadcast addresses."""

    def setUp(self):
        super().setUp()
        self.regular_user_group = Group.objects.create(name='testgroup')

        # Create test networks and give permissions to users and network admins
        self.network_ipv4 = create_network_and_permissions(
            settings.NETWORK_ADMIN_GROUP,
            self.regular_user_group.name,
            network='10.0.0.0/24', 
            description='Test IPv4 network'
        )
        self.network_ipv6 = create_network_and_permissions(
            settings.NETWORK_ADMIN_GROUP,
            self.regular_user_group.name,
            network='2001:db8::/64',
            description='Test IPv6 network'
        )
        
        # Network addresses
        self.ipv4_network_addr = '10.0.0.0'      # network address
        self.ipv4_broadcast_addr = '10.0.0.255'  # broadcast address
        self.ipv4_regular_addr = '10.0.0.10'     # regular address
        
        # IPv6 only has network address (no broadcast)
        self.ipv6_network_addr = '2001:db8::'    # network address
        self.ipv6_regular_addr = '2001:db8::10'  # regular address
        

        class ReservedAddress(str, Enum):
            IPV4_NETWORK = self.ipv4_network_addr
            IPV4_BROADCAST = self.ipv4_broadcast_addr
            IPV6_NETWORK = self.ipv6_network_addr

            @property
            def dns_name(self):
                """Return a DNS name for the reserved address."""
                return f"{self.name.lower().replace('_', '')}.example.org"

        self.reserved_addresses = [
            ReservedAddress.IPV4_NETWORK, 
            ReservedAddress.IPV4_BROADCAST, 
            ReservedAddress.IPV6_NETWORK,
        ]



    @mock.patch('mreg.api.permissions.User.from_request')
    @mock.patch('mreg.api.permissions.IsGrantedNetGroupRegexPermission.has_obj_perm', return_value=False)
    @mock.patch('mreg.api.permissions.IsGrantedNetGroupRegexPermission._get_hostname_and_ips',
                return_value=('hostname', ['ip']))
    def test_view_with_ip_data(
        self,
        mock_get_hostname_and_ips,
        mock_has_obj_perm,
        mock_user_from_request
    ):
        """Test that IsGrantedReservedAddressPermission raises PermissionDenied for regular users when
        trying to pass data containing a field named 'ipaddresses' using reserved addresses."""
        user = get_mock_user()  # Regular user
        request = get_mock_request(user, mock_user_from_request)

        view = mock.Mock()
        
        serializer = mock.Mock()
        serializer.validated_data = {"ipaddress": self.ipv4_network_addr}

        permission = IsGrantedReservedAddressPermission()

        # We are passing in a reserved IP address, so the permission class should
        # deny the request for a normal user
        with self.assertRaises(PermissionDenied):
            permission.has_create_permission(request, view, serializer)

        with self.assertRaises(PermissionDenied):
            permission.has_update_permission(request, view, serializer)

        # Destroy permissions are routed through `has_permission`, and should pass
        assert permission.has_destroy_permission(request, view, serializer)

    def test_superuser_can_use_reserved_addresses(self):
        """Superusers should be able to use network and broadcast addresses."""
        for addr in self.reserved_addresses:
            data = {'name': addr.dns_name, 'ipaddress': addr.value}
            self.assert_post_and_201('/hosts/', data)


    def test_network_admin_can_use_reserved_addresses(self):
        """Network admins should be able to use reserved addresses."""
        with self.temporary_client_as_network_admin():
            for addr in self.reserved_addresses:
                data = {'name': addr.dns_name, 'ipaddress': addr.value}
                self.assert_post_and_201('/hosts/', data)


    def test_regular_user_cannot_use_reserved_addresses(self):
        """Regular users should not be able to use reserved addresses."""
        with self.temporary_client_as_normal_user(): 
            self.regular_user_group.user_set.add(self.user)      
            for addr in self.reserved_addresses:
                data = {'name': addr.dns_name, 'ipaddress': addr.value}
                self.assert_post_and_403('/hosts/', data)

    def test_regular_user_can_use_normal_addresses(self):
        """Regular users should be able to use normal addresses."""
        with self.temporary_client_as_normal_user():
            # Grant network permissions for regular testing
            self.regular_user_group.user_set.add(self.user)
            
            # Test with regular IPv4 address - should work
            data = {'name': 'test-regular.example.org', 'ipaddress': self.ipv4_regular_addr}
            self.assert_post_and_201('/hosts/', data)
            
            # Test with regular IPv6 address - should work
            data = {'name': 'test-regular-ipv6.example.org', 'ipaddress': self.ipv6_regular_addr}
            self.assert_post_and_201('/hosts/', data)

    @mock.patch('mreg.api.permissions.User.from_request')
    def test_has_update_permission_with_invalid_ip(
        self,
        mock_user_from_request
    ):
        """Test has_update_permission with an invalid IP address."""
        user = get_mock_user()  # Regular user
        request = get_mock_request(user, mock_user_from_request)

        view = mock.Mock()

        serializer = mock.Mock()
        # Set an invalid IP address - should return True and let serializer handle validation
        serializer.validated_data = {"ipaddress": "not-an-ip-address"}

        permission = IsGrantedReservedAddressPermission()

        # Should return True because the permission class lets the serializer validate the IP
        result = permission.has_update_permission(request, view, serializer)
        self.assertTrue(result)

    @mock.patch('mreg.api.permissions.User.from_request')
    def test_has_create_permission_with_invalid_ip(
        self,
        mock_user_from_request
    ):
        """Test has_create_permission with an invalid IP address."""
        user = get_mock_user()  # Regular user
        request = get_mock_request(user, mock_user_from_request)

        view = mock.Mock()

        serializer = mock.Mock()
        # Set an invalid IP address - should return True and let serializer handle validation
        serializer.validated_data = {"ipaddress": "not-an-ip-address"}

        permission = IsGrantedReservedAddressPermission()

        # Should return True because the permission class lets the serializer validate the IP
        result = permission.has_create_permission(request, view, serializer)
        self.assertTrue(result)

    def test_ipaddress_endpoint_reserved_addresses(self):
        """Test reserved address restrictions on /ipaddresses/ endpoint."""
        # Create a host first
        host = Host.objects.create(name='test.example.org')
        Ipaddress.objects.create(host=host, ipaddress=self.ipv4_regular_addr)
        
        for address in self.reserved_addresses:
            data = {'host': host.id, 'ipaddress': address.value}
            # Regular user denied
            with self.temporary_client_as_normal_user():
                self.assert_post_and_403('/ipaddresses/', data)
            # Network admin permitted
            with self.temporary_client_as_network_admin():
                self.assert_post_and_201('/ipaddresses/', data)

    def test_post_ptroverride_reserved_addresses(self):
        """Test reserved address restrictions on POST /ptroverrides/ endpoint."""
        host = Host.objects.create(name='test.example.org')
        Ipaddress.objects.create(host=host, ipaddress=self.ipv4_regular_addr)
        
        for address in self.reserved_addresses:
            data = {'host': host.id, 'ipaddress': address.value}
             # Regular user denied
            with self.temporary_client_as_normal_user():
                self.assert_post_and_403('/ptroverrides/', data)
            # Network admin permitted
            with self.temporary_client_as_network_admin():
                self.assert_post_and_201('/ptroverrides/', data)

    def test_patch_hosts_reserved_addresses(self):
        """Test that updating an IP to a reserved address is restricted."""
        host = Host.objects.create(name='test.example.org')
        Ipaddress.objects.create(host=host, ipaddress=self.ipv4_regular_addr)

        for address in self.reserved_addresses:
            data = {'ipaddresses': address.value}
            # Regular user denied
            with self.temporary_client_as_normal_user():
                self.assert_patch_and_403(f'/hosts/{host.name}', data)
            # Network admin permitted
            with self.temporary_client_as_network_admin():
                self.assert_patch_and_204(f'/hosts/{host.name}', data)

    def test_network_outside_mreg_not_restricted(self):
        """Test that IPs in networks not managed by mreg are not restricted."""
        # Create a host in a network outside MREG
        host = Host.objects.create(name="test-external.example.org")
        Ipaddress.objects.create(host=host, ipaddress="192.168.1.123")

        with self.temporary_client_as_normal_user():
            self.regular_user_group.user_set.add(self.user)

            # Assign permissions for IPv4 and IPv6 networks outside MREG
            NetGroupRegexPermission.objects.create(
                group='testgroup',
                range='192.168.1.0/24',
                regex=r'.*\.example\.org$'
            )
            NetGroupRegexPermission.objects.create(
                group='testgroup',
                range='2002:db9::/64',
                regex=r'.*\.example\.org$'
            )
            
            # Assign what would be reserved addresses in the context of the given networks
            addresses = ["192.168.1.0", "192.168.1.255", "2002:db9::"]
            for addr in addresses:
                data = {'host': host.id, 'ipaddress': addr}
                self.assert_post_and_201("/ipaddresses/", data)

    def test_delete_operations_not_restricted(self):
        """Test that delete operations are not restricted by this permission."""
        host = Host.objects.create(name='test.example.org')
        ip = Ipaddress.objects.create(host=host, ipaddress=self.ipv4_network_addr)
        
        with self.temporary_client_as_normal_user():
            self.regular_user_group.user_set.add(self.user)
            
            # The delete should work (reserved address permission doesn't apply to deletes)
            self.assert_delete_and_204(f'/ipaddresses/{ip.id}')

    def test_small_network_reserved_addresses_ipv4(self):
        """Test reserved addresses in very small ipv4 networks."""
        # In a /30: .0 = network, .1 = first host, .2 = second host, .3 = broadcast
        create_network_and_permissions(
            settings.NETWORK_ADMIN_GROUP,
            self.regular_user_group.name,
            network='192.168.1.0/30',
            description='Small test network',
            regex=r'.*\.example\.org$'
        )

        host_nwaddr = {'name': 'nwaddr.example.org', 'ipaddress': "192.168.1.0"}
        host_bcaddr = {'name': 'bcaddr.example.org', 'ipaddress': "192.168.1.3"}
        
        # Regular user denied
        with self.temporary_client_as_normal_user():
            self.assert_post_and_403('/hosts/', host_nwaddr)
            self.assert_post_and_403('/hosts/', host_bcaddr)

        # Network admin permitted
        with self.temporary_client_as_network_admin():
            self.assert_post_and_201('/hosts/', host_nwaddr)
            self.assert_post_and_201('/hosts/', host_bcaddr)

    def test_single_host_network_ipv4(self):
        """Test /32 networks (IPv4 single host)."""
        create_network_and_permissions(
            settings.NETWORK_ADMIN_GROUP,
            network='192.168.2.1/32',
            description='Single host network'
        )

        data = {'name': 'test.example.org', 'ipaddress': '192.168.2.1'}
        
        # Regular user denied
        with self.temporary_client_as_normal_user():
            self.assert_post_and_403('/hosts/', data)

        # Network admin permitted
        with self.temporary_client_as_network_admin():
            self.assert_post_and_201('/hosts/', data)
    
    def test_single_host_network_ipv6(self):
        """Test /128 networks (IPv6 single host)."""
        create_network_and_permissions(
            settings.NETWORK_ADMIN_GROUP,
            network='2001:db8::1/128',
            description='Single host network'
        )

        data = {'name': 'test.example.org', 'ipaddress': '2001:db8::1'}

        # Regular user denied
        with self.temporary_client_as_normal_user():
            self.assert_post_and_403('/hosts/', data)

        # Network admin permitted
        with self.temporary_client_as_network_admin():
            self.assert_post_and_201('/hosts/', data)

    def test_get_mock_user_all_permissions(self):
        """Test get_mock_user helper with all permission combinations."""
        # Test each admin type individually to cover all branches
        user_superuser = get_mock_user(superuser=True)
        self.assertTrue(user_superuser.is_mreg_superuser)

        user_admin = get_mock_user(admin=True)
        self.assertTrue(user_admin.is_mreg_admin)

        user_network_admin = get_mock_user(network_admin=True)
        self.assertTrue(user_network_admin.is_mreg_network_admin)

        user_hostgroup_admin = get_mock_user(hostgroup_admin=True)
        self.assertTrue(user_hostgroup_admin.is_mreg_hostgroup_admin)

        user_dns_wildcard = get_mock_user(dns_wildcard_admin=True)
        self.assertTrue(user_dns_wildcard.is_mreg_dns_wildcard_admin)

        user_underscore = get_mock_user(underscore_admin=True)
        self.assertTrue(user_underscore.is_mreg_dns_underscore_admin)

        user_policy = get_mock_user(hostpolicy_admin=True)
        self.assertTrue(user_policy.is_mreg_hostpolicy_admin)

class IsSuperGroupMemberTestCase(MregAPITestCase):
    """Test IsSuperGroupMember permission class."""

    def test_unauthenticated_user_denied(self):
        """Test that unauthenticated users are denied access."""
        from mreg.api.permissions import IsSuperGroupMember
        from django.contrib.auth.models import AnonymousUser

        # Create an unauthenticated request
        request = RequestFactory().get('/')
        request.user = AnonymousUser()

        view = mock.Mock()
        permission = IsSuperGroupMember()

        # Should return False for unauthenticated user
        result = permission.has_permission(request, view)
        self.assertFalse(result)
