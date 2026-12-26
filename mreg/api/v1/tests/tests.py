from datetime import timedelta
from contextlib import contextmanager
from enum import Enum
from operator import itemgetter
from unittest import skip

import unittest.mock as mock
import ldap
from unittest_parametrize import ParametrizedTestCase, param, parametrize
from typing import cast

from django.conf import settings
from django.utils import timezone
from django.contrib.auth import get_user_model
from django.contrib.auth.models import Group
from django_auth_ldap.backend import LDAPBackend

from rest_framework.test import APIClient, APITestCase

from mreg.api.errors import ErrorCode
from mreg.models.auth import User, MregAdminGroup
from mreg.models.base import ExpiringToken
from mreg.models.network import Network, NetGroupRegexPermission
from mreg.models.host import Host, Ipaddress, PtrOverride
from mreg.models.zone import ForwardZone, ReverseZone
from mreg.models.resource_records import Txt
from mreg.types import IPAllocationMethod

from mreg.utils import nonify

class ClientTestFormat(Enum):
    JSON = 'json'
    MULTIPART = 'multipart'

class MissingSettings(Exception):
    pass


class MregAPITestCase(APITestCase):

    def setUp(self):
        self.client = self.get_token_client()
        self._ensure_format_is_set()

    def _ensure_format_is_set(self):
        if not hasattr(self, "format"):
            self.format = ClientTestFormat.MULTIPART

    def set_client_format(self, format: ClientTestFormat):
        """Set the client format to a supported ClientFormat."""
        self.format = format

    def set_client_format_json(self):  # pragma: no cover
        """Set the client format to JSON."""
        # Not covered: Used as a helper method for context manager client_format_json().
        self.set_client_format(ClientTestFormat.JSON)

    def set_client_format_multipart(self):  # pragma: no cover
        """Set the client format to multipart."""
        # Not covered: Used as a helper method for context manager client_format_multipart().
        self.set_client_format(ClientTestFormat.MULTIPART)

    @contextmanager
    def temporary_client(self, **kwargs):
        """
        Temporarily switch the client to a different configuration.
        :param kwargs: Arguments to configure the temporary client.
        :yields: None, while the client is temporarily switched.
        Example:
        with self.temporary_client(superuser=True):
            self.assert_get('/hosts/')  
        """
        original_client = self.client
        try:
            self.client = self.get_token_client(**kwargs)
            yield
        finally:
            self.client = original_client

    @contextmanager
    def temporary_client_as_superuser(self):
        """
        Temporarily switch the client to a superuser configuration.
        :yields: None, while the client is temporarily switched.
        """
        if self.user.is_mreg_superuser:
            yield
        else:  # pragma: no cover
            # Not covered: Switching from non-superuser to superuser is tested,
            # but this branch (already a superuser) is the common case in tests
            with self.temporary_client(superuser=True):
                yield

    @contextmanager
    def temporary_client_as_policy_admin(self):
        """
        Temporarily switch the client to a policy admin configuration.
        :yields: None, while the client is temporarily switched.
        """
        if self.user.is_mreg_hostpolicy_admin:
            yield
        else:  # pragma: no cover
            # Not covered: Switching from non-policy-admin to policy-admin is tested,
            # but this branch (already a policy admin) is the common case in tests
            with self.temporary_client(superuser=False, policyadmin=True):
                yield

    @contextmanager
    def temporary_client_as_network_admin(self):
        """
        Temporarily switch the client to a network admin configuration.
        :yields: None, while the client is temporarily switched.
        """
        if self.user.is_mreg_network_admin:
            yield
        else:
            with self.temporary_client(superuser=False, networkadmin=True):
                yield

    @contextmanager
    def temporary_client_as_normal_user(self):
        """
        Temporarily switch the client to a normal user configuration.
        :yields: None, while the client is temporarily switched.
        """
        with self.temporary_client(superuser=False, policyadmin=False, adminuser=False):
            yield

    @contextmanager
    def client_format(self, format: ClientTestFormat):
        """Context manager for setting the client format."""
        original_format = self.format
        self.set_client_format(format)
        yield
        self.set_client_format(original_format)
    
    @contextmanager
    def client_format_json(self):
        """Context manager for setting the client format to JSON."""
        with self.client_format(ClientTestFormat.JSON):
            yield
    
    @contextmanager
    def client_format_multipart(self):
        """Context manager for setting the client format to multipart."""
        with self.client_format(ClientTestFormat.MULTIPART):
            yield

    def get_token_client(self, username=None, superuser=True, adminuser=False, policyadmin=False, networkadmin=False):
        if username is None:
            if superuser:
                username = 'superuser'
            elif adminuser:
                username = 'adminuser'
            elif policyadmin:
                username = 'policyadmin'
            elif networkadmin:
                username = 'networkadmin'
            else:  # pragma: no cover
                # Not covered: Default 'nobody' username is only used when no admin flags are set,
                # which is an edge case not currently exercised in tests
                username = 'nobody'
        usermodel = get_user_model()
        # NOTE: We manually check and create a user, since `get_or_create` would not
        # call `create_user` like one might expect it to (don't ask why).
        if not (user := usermodel.objects.filter(username=username).first()):
            user = usermodel.objects.create_user(username=username, password="test")
        self.user = cast(User, user)
        self.user.groups.clear()
        token, _ = ExpiringToken.objects.get_or_create(user=self.user)
        if superuser:
            self.add_user_to_groups(MregAdminGroup.SUPERUSER.value)
        if adminuser:
            self.add_user_to_groups(MregAdminGroup.ADMINUSER.value)
        if policyadmin:
            self.add_user_to_groups(MregAdminGroup.HOSTPOLICY_ADMIN.value)
        if networkadmin:
            self.add_user_to_groups(MregAdminGroup.NETWORK_ADMIN.value)
        client = APIClient()
        client.credentials(HTTP_AUTHORIZATION='Token ' + token.key)
        return client

    def add_user_to_groups(self, group_setting_name):
        groups = getattr(settings, group_setting_name, None)
        if groups is None:
            raise MissingSettings(f"{group_setting_name} not set")
        if not isinstance(groups, (list, tuple)):
            groups = (groups, )
        for groupname in groups:
            group, _ = Group.objects.get_or_create(name=groupname)
            group.user_set.add(self.user)

    @staticmethod
    def _create_path(path):
        # from request.build_absolute_uri we get protocol to boot.
        if path.startswith('http'):
            return path
        elif path.startswith('/api/'):
            return path
        elif path.startswith('/'):
            return f'/api/v1/{path[1:]}'
        return f'/api/v1/{path}'

    def _assert_delete_and_status(self, path, status_code, client=None):
        if client is None:
            client = self.client
        self._ensure_format_is_set()
        response = client.delete(self._create_path(path), format=self.format.value)
        self.assertEqual(response.status_code, status_code)
        return response

    def _assert_get_and_status(self, path, status_code, client=None):
        if client is None:
            client = self.client
        self._ensure_format_is_set()
        response = client.get(self._create_path(path), format=self.format.value)
        self.assertEqual(response.status_code, status_code)
        return response

    def _assert_patch_and_status(self, path, status_code, data=None, client=None):
        if client is None:
            client = self.client
        self._ensure_format_is_set()
        response = client.patch(self._create_path(path), data, format=self.format.value)
        self.assertEqual(response.status_code, status_code)
        return response

    def _assert_post_and_status(self, path, status_code, data=None, client=None):
        if client is None:
            client = self.client
        self._ensure_format_is_set()
        response = client.post(self._create_path(path), data, format=self.format.value)
        self.assertEqual(response.status_code, status_code)
        return response

    def assert_delete(self, path, **kwargs):
        return self.assert_delete_and_204(path, **kwargs)

    def assert_delete_and_204(self, path, **kwargs):
        return self._assert_delete_and_status(path, 204, **kwargs)

    def assert_delete_and_403(self, path, **kwargs):
        return self._assert_delete_and_status(path, 403, **kwargs)

    def assert_delete_and_404(self, path, **kwargs):
        return self._assert_delete_and_status(path, 404, **kwargs)

    def assert_delete_and_409(self, path, **kwargs):
        return self._assert_delete_and_status(path, 409, **kwargs)

    def assert_get(self, path, **kwargs):
        return self.assert_get_and_200(path, **kwargs)

    def assert_get_and_200(self, path, **kwargs):
        return self._assert_get_and_status(path, 200, **kwargs)

    def assert_get_and_400(self, path, **kwargs):
        return self._assert_get_and_status(path, 400, **kwargs)

    def assert_get_and_401(self, path, **kwargs):
        return self._assert_get_and_status(path, 401, **kwargs)

    def assert_get_and_403(self, path, **kwargs):
        return self._assert_get_and_status(path, 403, **kwargs)

    def assert_get_and_404(self, path, **kwargs):
        return self._assert_get_and_status(path, 404, **kwargs)

    def assert_patch(self, path, *args, **kwargs):
        return self.assert_patch_and_204(path, *args, **kwargs)

    def assert_patch_and_200(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 200, *args, **kwargs)

    def assert_patch_and_204(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 204, *args, **kwargs)

    def assert_patch_and_400(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 400, *args, **kwargs)

    def assert_patch_and_403(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 403, *args, **kwargs)

    def assert_patch_and_404(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 404, *args, **kwargs)

    def assert_patch_and_405(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 405, *args, **kwargs)

    def assert_patch_and_406(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 406, *args, **kwargs)
    
    def assert_patch_and_409(self, path, *args, **kwargs):
        return self._assert_patch_and_status(path, 409, *args, **kwargs)

    def assert_post(self, path, *args, **kwargs):
        return self.assert_post_and_201(path, *args, **kwargs)

    def assert_post_and_200(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 200, *args, **kwargs)

    def assert_post_and_201(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 201, *args, **kwargs)

    def assert_post_and_400(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 400, *args, **kwargs)

    def assert_post_and_401(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 401, *args, **kwargs)

    def assert_post_and_403(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 403, *args, **kwargs)

    def assert_post_and_404(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 404, *args, **kwargs)

    def assert_post_and_406(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 406, *args, **kwargs)

    def assert_post_and_409(self, path, *args, **kwargs):
        return self._assert_post_and_status(path, 409, *args, **kwargs)


def clean_and_save(entity):
    entity.full_clean()
    entity.save()


def create_forward_zone(name='example.org', primary_ns='ns.example.org',
                        email='hostmaster@example.org'):
    return ForwardZone.objects.create(name=name, primary_ns=primary_ns, email=email)


def create_reverse_zone(name='10.10.in-addr.arpa', primary_ns='ns.example.org',
                        email='hostmaster@example.org'):
    return ReverseZone.objects.create(name=name, primary_ns=primary_ns, email=email)


class MregPutNotAllowedTestCase(ParametrizedTestCase, MregAPITestCase):

    @parametrize(('path',), [
        param('/hosts/'),
        param('/networks/'),
        param('/zones/forward/'),
    ])
    def test_put_not_allowed(self, path: str):
        response = self.client.put(self._create_path(path))
        self.assertEqual(response.status_code, 405)

class APITestInternals(MregAPITestCase):
    """Test internal methods."""

    def test_create_path(self):
        """Test that _create_path generates correct paths."""
        target = "/api/v1/target"
        self.assertEqual(self._create_path("/api/v1/target"), target)
        self.assertEqual(self._create_path("/target"), target)
        self.assertEqual(self._create_path("target"), target)

    def test_nonify(self):
        """Test that nonify works."""
        target = 42
        self.assertEqual(nonify(target), target)
        self.assertEqual(nonify(-1), "")

    def test_add_user_to_group(self):
        """Test that add_user_to_group works."""
        with self.assertRaises(MissingSettings):
            self.add_user_to_groups("nosuchgroup")

    def test_temporary_client_context_managers(self):
        """Test that temporary client context managers work correctly."""
        # Test superuser context manager when user is already superuser
        self.client = self.get_token_client(superuser=True)
        with self.temporary_client_as_superuser():
            # Should yield immediately since user is already superuser
            self.assertTrue(self.user.is_mreg_superuser)

        # Test policy admin context manager when user is already policy admin
        self.client = self.get_token_client(superuser=False, policyadmin=True)
        with self.temporary_client_as_policy_admin():
            # Should yield immediately since user is already policy admin
            self.assertTrue(self.user.is_mreg_hostpolicy_admin)

        # Test network admin context manager when user is already network admin
        self.client = self.get_token_client(superuser=False, networkadmin=True)
        with self.temporary_client_as_network_admin():
            # Should yield immediately since user is already network admin
            self.assertTrue(self.user.is_mreg_network_admin)

    def test_client_format_context_managers(self):
        """Test client format context managers."""
        self.set_client_format_json()
        self.assertEqual(self.format, ClientTestFormat.JSON)

        with self.client_format_json():
            self.assertEqual(self.format, ClientTestFormat.JSON)

        with self.client_format_multipart():
            self.assertEqual(self.format, ClientTestFormat.MULTIPART)

        # Format should be restored
        self.assertEqual(self.format, ClientTestFormat.JSON)


class APITokenAuthenticationTestCase(MregAPITestCase):
    def test_sliding_deadline(self):
        now = timezone.now()
        token = ExpiringToken(created=now - timedelta(days=3), last_used=now - timedelta(hours=8))
        with self.settings(REST_FRAMEWORK_TOKEN_EXPIRE_HOURS=8), mock.patch("mreg.models.base.timezone.now", return_value=now):
            self.assertEqual(token.expire_at, now)
            self.assertFalse(token.is_expired)
            token.last_used -= timedelta(microseconds=1)
            self.assertTrue(token.is_expired)
            token.last_used = now
            self.assertFalse(token.is_expired)
            self.assertEqual(token.lifespan_left, timedelta(hours=8))

    """Test various token authentication operations."""

    def test_logout(self) -> None:
        self.assert_get("/hosts/")
        self.assert_post_and_200("/api/token-logout/")
        self.assertTrue(User.objects.filter(pk=self.user.pk).exists())
        self.assertFalse(ExpiringToken.objects.filter(user=self.user).exists())
        self.assert_get_and_401("/hosts/")

    def test_logout_without_authentication(self):
        self.client = APIClient()
        self.assert_post_and_401("/api/token-logout/")

    def test_in_flight_authentication_cannot_resurrect_logged_out_token(self) -> None:
        token = ExpiringToken.objects.get(user=self.user)

        def logout_after_token_is_loaded() -> bool:
            # Interleave logout's deletion after authentication has read the
            # token, but before it writes last_used. The user remains present.
            ExpiringToken.objects.filter(pk=token.pk).delete()
            return False

        with mock.patch.object(ExpiringToken, "is_expired", new_callable=mock.PropertyMock) as expired:
            expired.side_effect = logout_after_token_is_loaded
            self.assert_get_and_401("/api/token-is-valid/")

        self.assertTrue(User.objects.filter(pk=self.user.pk).exists())
        self.assertFalse(ExpiringToken.objects.filter(pk=token.pk).exists())
        self.assert_get_and_401("/api/token-is-valid/")

    def test_force_expire(self):
        self.assert_get("/hosts/")
        token = ExpiringToken.objects.get(user=self.user)
        EXPIRE_HOURS = getattr(settings, 'REST_FRAMEWORK_TOKEN_EXPIRE_HOURS', 8)
        minute_after_expiry = token.last_used + timedelta(hours=EXPIRE_HOURS,
                                                          minutes=1)
        with mock.patch('django.utils.timezone.now') as mock_future:
            mock_future.return_value = minute_after_expiry
            self.assert_get_and_401("/hosts/")

    def test_token_reissue(self):
        """ Authenticating before expiry should issue the same token. """
        old = ExpiringToken.objects.get(user=self.user)
        self.assert_post_and_200("/api/token-auth/",
                                 {"username": self.user,
                                  "password": "test"})
        new = ExpiringToken.objects.get(user=self.user)
        assert old.key == new.key
        self.assertLess(old.last_used, new.last_used)

    def test_token_rotation(self):
        old = ExpiringToken.objects.get(user=self.user)
        EXPIRE_HOURS = getattr(settings, 'REST_FRAMEWORK_TOKEN_EXPIRE_HOURS', 8)
        minute_after_expiry = old.last_used + timedelta(hours=EXPIRE_HOURS,
                                                        minutes=1)
        with mock.patch('django.utils.timezone.now') as mock_future:
            mock_future.return_value = minute_after_expiry
            # Remove old Authorization header, otherwise the expired Token will be rejected with a 401
            self.client.credentials()
            self.assert_post_and_200("/api/token-auth/",
                                     {"username": self.user,
                                      "password": "test"})
            new = ExpiringToken.objects.get(user=self.user)
            assert old.key != new.key

    def test_token_usage(self):
        old = ExpiringToken.objects.get(user=self.user)
        self.assert_get("/api/token-is-valid/")
        self.assert_get("/hosts/")
        new = ExpiringToken.objects.get(user=self.user)
        assert old.created == new.created
        self.assertLess(old.last_used, new.last_used)

    def test_is_active_false(self):
        self.assert_get("/api/token-is-valid/")
        self.assert_get("/hosts/")
        self.user.is_active = False
        self.user.save()
        self.assert_get_and_401("/hosts/")
        self.assert_get_and_401("/api/token-is-valid/")

    def test_is_deleted(self):
        self.assert_get("/hosts/")
        self.assert_get("/api/token-is-valid/")
        self.user.delete()
        self.assert_get_and_401("/hosts/")
        self.assert_get_and_401("/api/token-is-valid/")

    def test_login_with_invalid_credentials(self):
        self.client = APIClient()
        """ Using wrong credentials should result in a 401 unauthorized """
        self.assert_post_and_401("/api/token-auth/", {"username": "someone", "password": "incorrect"})
        """ Incorrect or missing arguments should still return 400 bad request """
        self.assert_post_and_400("/api/token-auth/", {"who": "someone", "why": "because"})
        self.assert_post_and_400("/api/token-auth/", {})

class APIMetaTestCase(MregAPITestCase):
    """Test the meta API endpoint."""

    def test_meta_libraries_admin_200_ok(self):
        response = self.assert_get_and_200("/api/meta/libraries")
        for key in ('djangorestframework', 'django', 'python'):
            with self.subTest(key=key):
                self.assertTrue(key in response.data)

    def test_meta_libraries_user_403_forbidden(self):
        self.client = self.get_token_client(superuser=False)
        self.assert_get_and_403("/api/meta/libraries")

    def test_meta_version_user_ok(self):
        self.client = self.get_token_client(superuser=False)
        response = self.assert_get("/api/meta/version")
        self.assertTrue('version' in response.data)

    def test_meta_user_info_self_200_ok(self):
        self.client = self.get_token_client(superuser=False)
        response = self.assert_get("/api/meta/user")
        self.assertTrue('username' in response.data)
    
    def test_meta_user_info_admin_other_target_200_ok(self):
        response = self.assert_get("/api/meta/user?username=superuser")
        self.assertTrue('username' in response.data)

    def test_meta_user_info_admin_other_target_with_permissions_200_ok(self):        
        groupname = 'permission_group_testing'
        username = 'permission_user_testing'
        user, _ = get_user_model().objects.get_or_create(username=username, password='test')
        group, _ = Group.objects.get_or_create(name=groupname)
        user.groups.add(group)
        permission, _ = NetGroupRegexPermission.objects.get_or_create(
            group=group, range="10.0.0.0/24", regex='.*\\.example\\.org')

        response = self.assert_get(f"/api/meta/user?username={username}")
        self.assertTrue('username' in response.data)
        self.assertTrue('permissions' in response.data)
        self.assertEqual(len(response.data['permissions']), 1)
        self.assertEqual(response.data['permissions'][0]['group'], groupname)
        self.assertEqual(response.data['permissions'][0]['range'], "10.0.0.0/24")
        self.assertEqual(response.data['permissions'][0]['regex'], '.*\\.example\\.org')

        permission.delete()
        group.delete()
        user.delete()
        
    def test_meta_user_info_user_other_target_403_forbidden(self):
        self.client = self.get_token_client(superuser=False)
        self.assert_get_and_403("/api/meta/user?username=superuser")

    def test_meta_user_info_user_not_found_404_not_found(self):
        self.assert_get_and_404("/api/meta/user?username=nonexistent")


class APIHealthHeartbeatTestCase(MregAPITestCase):
    """Test the heartbeat API endpoint"""

    def test_meta_heartbeat_user_200_ok(self) -> None:
        self.client = self.get_token_client(superuser=False)
        response = self.assert_get("/api/meta/health/heartbeat")
        for key in ("uptime", "start_time"):
            with self.subTest(key=key):
                self.assertTrue(key in response.data)


class APIHealthLDAPTestCase(MregAPITestCase):
    """Test the health API endpoint with mocked LDAP backend."""

    def setUp(self):
        super().setUp()

        # Create the mock connection that will be returned by initialize
        self.mock_connection = mock.MagicMock()

        # Create a mock LDAP backend instance
        self.mock_ldap_backend = mock.MagicMock(spec=LDAPBackend)
        # Configure the ldap attribute and its initialize method
        self.mock_ldap_backend.ldap.initialize.return_value = self.mock_connection

        # Patch LDAPBackend in the views module
        self.backend_patcher = mock.patch("mreg.api.views.LDAPBackend", return_value=self.mock_ldap_backend)
        self.mock_backend_class = self.backend_patcher.start()
        self.addCleanup(self.backend_patcher.stop)

    def test_health_ldap_ok(self) -> None:
        """Test successful LDAP health check."""
        self.client = self.get_token_client(superuser=False)
        
        self.assert_get("/api/meta/health/ldap")

        # Verify the connection was properly initialized and cleaned up
        self.mock_ldap_backend.ldap.initialize.assert_called_once_with(settings.AUTH_LDAP_SERVER_URI)
        self.mock_connection.simple_bind_s.assert_called_once_with(
            settings.AUTH_LDAP_BIND_DN, settings.AUTH_LDAP_BIND_PASSWORD
        )
        self.mock_connection.unbind_s.assert_called_once()

    def test_tls_before_bind(self):
        with self.settings(AUTH_LDAP_CONNECTION_OPTIONS={ldap.OPT_REFERRALS: 0}, MREG_LDAP_TIMEOUT_SECONDS=3):
            self.assert_get("/api/meta/health/ldap")
        self.assertEqual(self.mock_connection.timeout, 3)
        self.mock_connection.assert_has_calls([
            mock.call.set_option(ldap.OPT_REFERRALS, 0),
            mock.call.set_option(ldap.OPT_NETWORK_TIMEOUT, 3),
            mock.call.set_option(ldap.OPT_TIMEOUT, 3),
            mock.call.start_tls_s(),
            mock.call.simple_bind_s(settings.AUTH_LDAP_BIND_DN, settings.AUTH_LDAP_BIND_PASSWORD),
            mock.call.unbind_s(),
        ])

    def test_tls_failure_prevents_bind(self):
        self.mock_connection.start_tls_s.side_effect = ldap.LDAPError()
        self._assert_get_and_status("/api/meta/health/ldap", 503)
        self.mock_connection.simple_bind_s.assert_not_called()
        self.mock_connection.unbind_s.assert_called_once()

    def test_no_cleartext_password_bind(self):
        with self.settings(AUTH_LDAP_START_TLS=False, AUTH_LDAP_BIND_PASSWORD="example"):
            self._assert_get_and_status("/api/meta/health/ldap", 503)
        self.mock_connection.simple_bind_s.assert_not_called()

    def test_ldaps_has_no_second_handshake(self):
        with self.settings(AUTH_LDAP_SERVER_URI="ldaps://ldap.example.org"):
            self.assert_get("/api/meta/health/ldap")
        self.mock_connection.start_tls_s.assert_not_called()
        self.mock_connection.simple_bind_s.assert_called_once()

    def test_health_ldap_503_unavailable_ldap_error(self) -> None:
        """Test LDAP health check when connection fails with LDAPError."""
        self.client = self.get_token_client(superuser=False)
        self.mock_connection.simple_bind_s.side_effect = ldap.LDAPError("LDAP connection error")

        self._assert_get_and_status("/api/meta/health/ldap", 503)

        # Verify cleanup was attempted even after error
        self.mock_connection.unbind_s.assert_called_once()

    def test_health_ldap_503_unavailable_unknown_error(self) -> None:
        """Test LDAP health check when connection fails with unexpected error."""
        self.client = self.get_token_client(superuser=False)
        self.mock_connection.simple_bind_s.side_effect = Exception("LDAP is down")

        self._assert_get_and_status("/api/meta/health/ldap", 503)

        # Verify cleanup was attempted even after error
        self.mock_connection.unbind_s.assert_called_once()

    def test_health_ldap_cleanup_handles_unbind_error(self) -> None:
        """Test LDAP health check properly handles errors during unbind."""
        self.client = self.get_token_client(superuser=False)
        self.mock_connection.unbind_s.side_effect = ldap.LDAPError("Unbind failed")

        self.assert_get("/api/meta/health/ldap")

        # Verify both bind and unbind were attempted
        self.mock_connection.simple_bind_s.assert_called_once()
        self.mock_connection.unbind_s.assert_called_once()


class APIAutoupdateZonesTestCase(MregAPITestCase):
    """This class tests the autoupdate of zones' updated_at whenever
       various models are added/deleted/renamed/changed etc."""

    def setUp(self):
        """Add the a couple of zones and hosts for used in testing."""
        super().setUp()
        self.host1 = {"name": "host1.example.org",
                      "ipaddress": "10.10.0.1",
                      "contacts": ["mail@example.org"]}
        self.delegation = {"name": "delegated.example.org",
                           "nameservers": "ns.example.org"}
        self.subzone = {"name": "sub.example.org",
                        "email": "hostmaster@example.org",
                        "primary_ns": "ns.example.org"}
        self.zone_exampleorg = create_forward_zone()
        self.zone_examplecom = create_forward_zone(name='example.com')
        self.zone_1010 = create_reverse_zone()

    def test_add_host(self):
        old_org_updated_at = self.zone_exampleorg.updated_at
        old_1010_updated_at = self.zone_1010.updated_at
        self.assert_post_and_201('/hosts/', self.host1)
        self.zone_exampleorg.refresh_from_db()
        self.zone_1010.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)
        self.assertTrue(self.zone_1010.updated)
        self.assertGreater(self.zone_exampleorg.updated_at, old_org_updated_at)
        self.assertGreater(self.zone_1010.updated_at, old_1010_updated_at)

    def test_rename_host(self):
        self.assert_post('/hosts/', self.host1)
        self.zone_exampleorg.refresh_from_db()
        self.zone_examplecom.refresh_from_db()
        self.zone_1010.refresh_from_db()
        old_org_updated_at = self.zone_exampleorg.updated_at
        old_com_updated_at = self.zone_examplecom.updated_at
        old_1010_updated_at = self.zone_1010.updated_at
        ret = self.assert_patch_and_204('/hosts/host1.example.org',
                                        {"name": "host1.example.com"})
        self.assert_get(ret['Location'])
        self.zone_exampleorg.refresh_from_db()
        self.zone_examplecom.refresh_from_db()
        self.zone_1010.refresh_from_db()
        self.assertTrue(self.zone_examplecom.updated)
        self.assertTrue(self.zone_exampleorg.updated)
        self.assertTrue(self.zone_1010.updated)
        self.assertGreater(self.zone_examplecom.updated_at, old_com_updated_at)
        self.assertGreater(self.zone_exampleorg.updated_at, old_org_updated_at)
        self.assertGreater(self.zone_1010.updated_at, old_1010_updated_at)

    def test_change_soa(self):
        self.zone_exampleorg.updated = False
        self.zone_exampleorg.save()
        self.assert_patch_and_204('/zones/forward/example.org', {'default_ttl': 1000})
        self.zone_exampleorg.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)

    def test_changed_nameservers(self):
        self.zone_exampleorg.updated = False
        self.zone_exampleorg.save()
        self.assert_patch_and_204('/zones/forward/example.org/nameservers',
                                  {'primary_ns': 'ns2.example.org'})
        self.zone_exampleorg.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)

    def test_added_subzone(self):
        self.zone_exampleorg.updated = False
        self.zone_exampleorg.save()
        self.assert_post_and_201("/zones/forward/", self.subzone)
        self.zone_exampleorg.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)

    def test_removed_subzone(self):
        self.assert_post_and_201("/zones/forward/", self.subzone)
        self.zone_exampleorg.updated = False
        self.zone_exampleorg.save()
        self.assert_delete_and_204("/zones/forward/sub.example.org")
        self.zone_exampleorg.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)

    def test_add_delegation(self):
        self.zone_exampleorg.updated = False
        self.zone_exampleorg.save()
        self.assert_post_and_201("/zones/forward/example.org/delegations/", self.delegation)
        self.zone_exampleorg.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)

    def test_remove_delegation(self):
        self.assert_post_and_201("/zones/forward/example.org/delegations/", self.delegation)
        self.zone_exampleorg.updated = False
        self.zone_exampleorg.save()
        self.assert_delete_and_204("/zones/forward/example.org/delegations/delegated.example.org")
        self.zone_exampleorg.refresh_from_db()
        self.assertTrue(self.zone_exampleorg.updated)


class APIAutoupdateHostZoneTestCase(MregAPITestCase):
    """This class tests that a Host's zone attribute is correct and updated
       when renaming etc.
       """

    def setUp(self):
        """Add the a couple of zones and hosts for used in testing."""
        super().setUp()
        self.zone_org = create_forward_zone(name='example.org')
        self.zone_long = create_forward_zone(name='longexample.org')
        self.zone_sub = create_forward_zone(name='sub.example.org')
        self.zone_com = create_forward_zone(name='example.com')
        self.zone_1010 = create_reverse_zone(name='10.10.in-addr.arpa')

        self.org_host1 = {"name": "host1.example.org",
                          "ipaddress": "10.10.0.1",
                          "contacts": ["mail@example.org"]}
        self.org_host2 = {"name": "example.org",
                          "ipaddress": "10.10.0.2",
                          "contacts": ["mail@example.org"]}
        self.sub_host1 = {"name": "host1.sub.example.org",
                          "ipaddress": "10.20.0.1",
                          "contacts": ["mail@example.org"]}
        self.sub_host2 = {"name": "sub.example.org",
                          "ipaddress": "10.20.0.1",
                          "contacts": ["mail@example.org"]}
        self.long_host1 = {"name": "host1.longexample.org",
                           "ipaddress": "10.30.0.1",
                           "contacts": ["mail@example.org"]}
        self.long_host2 = {"name": "longexample.org",
                           "ipaddress": "10.30.0.2",
                           "contacts": ["mail@example.org"]}

    def test_add_host_known_zone(self):
        def _add(host):
            self.assert_post_and_201('/hosts/', host)

        def _check_zone_id(hostname, zone):
            res = self.assert_get(f'/hosts/{hostname}')
            self.assertEqual(res.json()['zone'], zone.id)

        _add(self.org_host1)
        _add(self.org_host2)
        _add(self.sub_host1)
        _add(self.sub_host2)
        _add(self.long_host1)
        _add(self.long_host2)

        _check_zone_id(self.org_host1['name'], self.zone_org)
        _check_zone_id(self.org_host2['name'], self.zone_org)
        _check_zone_id(self.sub_host1['name'], self.zone_sub)
        _check_zone_id(self.sub_host2['name'], self.zone_sub)
        _check_zone_id(self.long_host1['name'], self.zone_long)
        _check_zone_id(self.long_host2['name'], self.zone_long)

    def test_add_to_nonexistent(self):
        data = {"name": "host1.example.net",
                "ipaddress": "10.10.0.10",
                "contacts": ["mail@example.org"]}
        self.assert_post_and_201("/hosts/", data)
        res = self.assert_get(f"/hosts/{data['name']}")
        self.assertEqual(res.json()['zone'], None)

    def test_rename_host_to_valid_zone(self):
        self.assert_post_and_201('/hosts/', self.org_host1)
        self.assert_patch_and_204('/hosts/host1.example.org',
                                  {"name": "host1.example.com"})
        res = self.assert_get("/hosts/host1.example.com")
        self.assertEqual(res.json()['zone'], self.zone_com.id)

    def test_rename_host_to_unknown_zone(self):
        self.assert_post_and_201('/hosts/', self.org_host1)
        self.assert_patch_and_204('/hosts/host1.example.org',
                                  {"name": "host1.example.net"})
        res = self.assert_get("/hosts/host1.example.net")
        self.assertEqual(res.json()['zone'], None)


class APIHostsTestCase(MregAPITestCase):
    """This class defines the test suite for api/hosts"""

    def setUp(self):
        """Define the test client and other test variables."""
        super().setUp()
        self.host_one = Host(name='host1.example.org')
        self.host_two = Host(name='host2.example.org')
        self.patch_data = {'name': 'new-name1.example.com', 'contacts': ['updated@mail.com']}
        self.patch_data_name = {'name': 'host2.example.org', 'contacts': ['updated@mail.com']}
        self.post_data = {'name': 'new-name2.example.org', "ipaddress": '127.0.0.2',
                          'contacts': ['hostmaster@example.org']}
        self.post_data_name = {'name': 'host1.example.org', "ipaddress": '127.0.0.2',
                               'contacts': ['hostmaster@example.org']}
        self.zone_sample = create_forward_zone()
        clean_and_save(self.host_one)
        clean_and_save(self.host_two)

    def _one_hit_and_host_one(self, query: str):        
        """Check that we only have one hit and it is host_one"""
        response = self.assert_get(f"/hosts/?{query}")
        hits = response.json()['results']
        self.assertEqual(len(hits), 1)
        self.assertEqual(hits[0]['name'], self.host_one.name)

    def test_hosts_get_200_ok(self):
        """"Getting an existing entry should return 200"""
        self.assert_get('/hosts/%s' % self.host_one.name)    

    def test_host_get_200_ok_by_id(self):
        """Getting an existing entry by id should return 200"""
        self._one_hit_and_host_one(f"id={self.host_one.id}")

    def test_host_get_200_ok_by_id_gt_and_lt(self):
        """Getting an existing entry by id should return 200"""
        id = self.host_one.id
        (id_after, id_before) = (id + 1, id - 1)
        self._one_hit_and_host_one(f"id__gt={id_before}&id__lt={id_after}")

    def test_host_get_200_ok_by_id_in(self):
        """Getting an existing entry by id should return 200"""
        self._one_hit_and_host_one(f"id__in={self.host_one.id}")

    def test_host_get_200_ok_by_contact(self):
        """Getting an existing entry by contact email should return 200"""
        # Add a contact to host_one first
        self.host_one._add_contact('mail1@example.org')
        self._one_hit_and_host_one("contacts__email=mail1@example.org")

    def test_host_get_200_ok_by_name(self):
        """Getting an existing entry by name should return 200"""
        self._one_hit_and_host_one(f"name={self.host_one.name}")

    def test_hosts_get_case_insensitive_200_ok(self):
        """"Getting an existing entry should return 200"""
        self.assert_get('/hosts/%s' % self.host_one.name.upper())

    def test_hosts_list_200_ok(self):
        """List all hosts should return 200"""
        response = self.assert_get('/hosts/')
        data = response.json()
        self.assertEqual(data['count'], 2)
        self.assertEqual(len(data['results']), 2)

    def test_hosts_get_404_not_found(self):
        """"Getting a non-existing entry should return 404"""
        self.assert_get_and_404('/hosts/nonexistent.example.org')

    def test_hosts_post_201_created(self):
        """"Posting a new host should return 201 and location"""
        response = self.assert_post_and_201('/hosts/', self.post_data)
        self.assertEqual(response['Location'], '/api/v1/hosts/%s' % self.post_data['name'])

    def test_hosts_post_case_insenstive_201_created(self):
        """"Posting a new host should return 201 and location"""
        data = self.post_data
        data['name'] = data['name'].upper()
        response = self.assert_post_and_201('/hosts/', data)
        self.assertEqual(response['Location'], '/api/v1/hosts/%s' % self.post_data['name'].lower())

    def prepare_allocator_data(self, allocation_method):
        network = '10.0.0.0/24'
        Network.objects.create(network=network)
        data = self.post_data.copy()
        data['allocation_method'] = allocation_method
        data['network'] = network
        del data['ipaddress']
        return data

    def assert_successful_allocation(self, allocation_method):
        data = self.prepare_allocator_data(allocation_method)
        response = self.assert_post_and_201('/hosts/', data)
        self.assertEqual(response['Location'], f'/api/v1/hosts/{self.post_data["name"]}')
        # TODO: Implement validation for IP address allocation
        Network.objects.get(network=data['network']).delete()

    def test_hosts_post_with_allocation_first_201_created(self):
        """Posting a new host with an allocator of 'first' should return 201"""
        self.assert_successful_allocation(IPAllocationMethod.FIRST.value)        

    def test_hosts_post_with_allocation_random_201_created(self):
        """Posting a new host with an allocator of 'random' should return 201"""
        self.assert_successful_allocation(IPAllocationMethod.RANDOM.value)

    def test_hosts_post_with_allocation_broken_400_bad_request(self):
        """Posting a new host with an invalid allocator should return 400"""
        data = self.prepare_allocator_data("broken")
        self.assert_post_and_400('/hosts/', data)
        Network.objects.get(network=data['network']).delete()

    def test_hosts_post_backward_compat_single_contact(self):
        """"Posting with deprecated single 'contact' field should work (backward compatibility)"""
        data = {'name': 'legacy-host.example.org', 'contact': 'legacy@example.com'}
        response = self.assert_post_and_201('/hosts/', data)
        # Verify the contact was added to the contacts list
        host_data = self.assert_get(response['Location']).json()
        self.assertEqual(len(host_data['contacts']), 1)
        self.assertEqual(host_data['contacts'][0]['email'], 'legacy@example.com')
        self.assertEqual(host_data['contact'], 'legacy@example.com')
    
    def test_hosts_patch_backward_compat_single_contact(self):
        """"Patching with deprecated single 'contact' field should work (backward compatibility)"""
        data = {'contact': 'updated-legacy@example.com'}
        self.assert_patch_and_204('/hosts/%s' % self.host_one.name, data)
        # Verify the contact was updated
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        self.assertEqual(len(host_data['contacts']), 1)
        self.assertEqual(host_data['contacts'][0]['email'], 'updated-legacy@example.com')

    def test_hosts_post_with_contacts(self):
        """"Posting with contacts list should work"""
        data = {'name': 'multi-contact-host.example.org', 
                'contacts': ['admin1@example.com', 'admin2@example.com']}
        response = self.assert_post_and_201('/hosts/', data)
        # Verify the contacts were added
        host_data = self.assert_get(response['Location']).json()
        self.assertEqual(len(host_data['contacts']), 2)
        emails = {contact['email'] for contact in host_data['contacts']}
        self.assertEqual(emails, {'admin1@example.com', 'admin2@example.com'})
        self.assertEqual(host_data['contact'], 'admin1@example.com admin2@example.com')
        # Verify each contact has full structure with id, email, timestamps
        for contact in host_data['contacts']:
            self.assertIn('id', contact)
            self.assertIn('email', contact)
            self.assertIn('created_at', contact)
            self.assertIn('updated_at', contact)
    
    def test_hosts_patch_with_contacts(self):
        """"Patching with contacts list should replace all contacts"""
        # First add some contacts
        self.host_one._add_contact('old1@example.com')
        self.host_one._add_contact('old2@example.com')
        
        # Update with new contacts
        data = {'contacts': ['new1@example.com', 'new2@example.com', 'new3@example.com']}
        self.assert_patch_and_204('/hosts/%s' % self.host_one.name, data)
        
        # Verify the contacts were replaced
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        self.assertEqual(len(host_data['contacts']), 3)
        emails = {contact['email'] for contact in host_data['contacts']}
        self.assertEqual(emails, {'new1@example.com', 'new2@example.com', 'new3@example.com'})
    
    def test_hosts_get_contacts_read_format(self):
        """"Getting a host should return contacts with full object structure"""
        # Add contacts to host
        self.host_one._add_contact('contact1@example.com')
        self.host_one._add_contact('contact2@example.com')
        
        # Get the host
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        
        # Verify contacts field exists and has proper structure
        self.assertIn('contacts', host_data)
        self.assertEqual(len(host_data['contacts']), 2)
        
        # Each contact should be a full object with id, email, timestamps
        for contact in host_data['contacts']:
            self.assertIsInstance(contact, dict)
            self.assertIn('id', contact)
            self.assertIn('email', contact)
            self.assertIn('created_at', contact)
            self.assertIn('updated_at', contact)
            self.assertIsInstance(contact['id'], int)
            self.assertIsInstance(contact['email'], str)
    
    def test_hosts_post_empty_contacts(self):
        """"Posting with empty contacts list should work"""
        data = {'name': 'no-contact-host.example.org', 'contacts': []}
        # Use JSON format since multipart can't represent empty arrays
        original_format = self.format
        self.format = ClientTestFormat.JSON
        response = self.assert_post_and_201('/hosts/', data)
        self.format = original_format
        host_data = self.assert_get(response['Location']).json()
        self.assertEqual(len(host_data['contacts']), 0)
    
    def test_hosts_patch_clear_contacts(self):
        """"Patching with empty contacts should clear all contacts"""
        # First add some contacts
        self.host_one._add_contact('remove-me@example.com')
        
        # Clear contacts - use JSON format since multipart can't represent empty arrays
        data = {'contacts': []}
        original_format = self.format
        self.format = ClientTestFormat.JSON
        self.assert_patch_and_204('/hosts/%s' % self.host_one.name, data)
        self.format = original_format
        
        # Verify contacts were cleared
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        self.assertEqual(len(host_data['contacts']), 0)
    
    def test_hosts_filter_by_contact(self):
        """"Filtering by deprecated contact field should work (backward compatibility)"""
        # Create hosts with contacts
        self.host_one._add_contact('filter-test@example.com')
        self.host_two._add_contact('other@example.com')
        
        # Filter using deprecated contact parameter
        response = self.assert_get('/hosts/?contact=filter-test@example.com')
        data = response.json()
        self.assertEqual(data['count'], 1)
        self.assertEqual(data['results'][0]['name'], self.host_one.name)
    
    def test_hosts_filter_by_contacts_email(self):
        """"Filtering by new contacts__email field should work"""
        # Create hosts with contacts
        self.host_one._add_contact('new-filter@example.com')
        self.host_two._add_contact('other@example.com')
        
        # Filter using new contacts__email parameter
        response = self.assert_get('/hosts/?contacts__email=new-filter@example.com')
        data = response.json()
        self.assertEqual(data['count'], 1)
        self.assertEqual(data['results'][0]['name'], self.host_one.name)
    
    def test_hosts_filter_by_contact_icontains(self):
        """"Filtering by contact with icontains should work"""
        # Create hosts with contacts
        self.host_one._add_contact('admin-team@example.com')
        self.host_two._add_contact('support-team@example.com')
        
        # Filter using deprecated contact__icontains parameter
        response = self.assert_get('/hosts/?contact__icontains=admin')
        data = response.json()
        self.assertEqual(data['count'], 1)
        self.assertEqual(data['results'][0]['name'], self.host_one.name)
    
    def test_hosts_get_deprecated_contact_field(self):
        """"Reading a host should return deprecated contact field with space-separated emails"""
        # Add multiple contacts
        self.host_one._add_contact('admin1@example.com')
        self.host_one._add_contact('admin2@example.com')
        
        # Get the host
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        
        # Verify deprecated contact field exists and contains space-separated emails
        self.assertIn('contact', host_data)
        emails = host_data['contact'].split()
        self.assertEqual(len(emails), 2)
        self.assertIn('admin1@example.com', emails)
        self.assertIn('admin2@example.com', emails)
    
    def test_hosts_post_with_space_separated_contact(self):
        """"Posting with deprecated contact field containing space-separated emails should work"""
        data = {'name': 'space-sep-host.example.org', 'contact': 'admin1@example.com admin2@example.com'}
        original_format = self.format
        self.format = ClientTestFormat.JSON
        response = self.assert_post_and_201('/hosts/', data)
        self.format = original_format
        
        # Verify both contacts were added
        host_data = self.assert_get(response['Location']).json()
        self.assertEqual(len(host_data['contacts']), 2)
        emails = {contact['email'] for contact in host_data['contacts']}
        self.assertEqual(emails, {'admin1@example.com', 'admin2@example.com'})

    def test_hosts_contacts_action_list(self):
        """"GET /hosts/{name}/contacts/ should list all contacts"""
        # Add contacts
        self.host_one._add_contact('contact1@example.com')
        self.host_one._add_contact('contact2@example.com')
        
        # List contacts using custom action
        response = self.assert_get('/hosts/%s/contacts/' % self.host_one.name)
        data = response.json()
        
        self.assertEqual(len(data), 2)
        emails = {contact['email'] for contact in data}
        self.assertEqual(emails, {'contact1@example.com', 'contact2@example.com'})
        
        # Verify structure
        for contact in data:
            self.assertIn('id', contact)
            self.assertIn('email', contact)
            self.assertIn('created_at', contact)
            self.assertIn('updated_at', contact)
    
    def test_hosts_contacts_action_add(self):
        """"POST /hosts/{name}/contacts/ should add contacts atomically"""
        # Start with one contact
        self.host_one._add_contact('existing@example.com')
        
        # Add new contacts using custom action
        original_format = self.format
        self.format = ClientTestFormat.JSON
        data = {'emails': ['new1@example.com', 'new2@example.com']}
        response = self.assert_post_and_200('/hosts/%s/contacts/' % self.host_one.name, data)
        self.format = original_format
        
        # Verify response
        result = response.json()
        self.assertEqual(len(result['added']), 2)
        self.assertEqual(len(result['already_exists']), 0)
        self.assertIn('new1@example.com', result['added'])
        self.assertIn('new2@example.com', result['added'])
        
        from mreg.models.base import History
        entry = History.objects.get(model_id=self.host_one.pk, model="HostContact", action="add")
        self.assertEqual(entry.data["emails"], data["emails"])

        # Verify contacts were added (existing should still be there)
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        self.assertEqual(len(host_data['contacts']), 3)
        emails = {contact['email'] for contact in host_data['contacts']}
        self.assertEqual(emails, {'existing@example.com', 'new1@example.com', 'new2@example.com'})
    
    def test_hosts_contacts_action_add_duplicate(self):
        """"POST /hosts/{name}/contacts/ with existing email should report already_exists"""
        # Add initial contact
        self.host_one._add_contact('duplicate@example.com')
        
        # Try to add duplicate
        original_format = self.format
        self.format = ClientTestFormat.JSON
        data = {'emails': ['duplicate@example.com', 'new@example.com']}
        response = self.assert_post_and_200('/hosts/%s/contacts/' % self.host_one.name, data)
        self.format = original_format
        
        # Verify response
        result = response.json()
        self.assertEqual(len(result['added']), 1)
        self.assertEqual(len(result['already_exists']), 1)
        self.assertIn('new@example.com', result['added'])
        self.assertIn('duplicate@example.com', result['already_exists'])
    
    def test_hosts_contacts_action_delete(self):
        """"DELETE /hosts/{name}/contacts/ should remove contacts atomically"""
        # Add contacts
        self.host_one._add_contact('keep@example.com')
        self.host_one._add_contact('remove1@example.com')
        self.host_one._add_contact('remove2@example.com')
        
        # Remove contacts using custom action
        original_format = self.format
        self.format = ClientTestFormat.JSON
        data = {'emails': ['remove1@example.com', 'remove2@example.com']}
        path = self._create_path('/hosts/%s/contacts/' % self.host_one.name)
        response = self.client.delete(path, 
                                     data=data,
                                     content_type='application/json')
        self.format = original_format
        
        # Verify response
        result = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(result['removed']), 2)
        self.assertEqual(len(result['not_found']), 0)
        self.assertIn('remove1@example.com', result['removed'])
        self.assertIn('remove2@example.com', result['removed'])
        
        # Verify only keep@example.com remains
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        self.assertEqual(len(host_data['contacts']), 1)
        self.assertEqual(host_data['contacts'][0]['email'], 'keep@example.com')
    
    def test_hosts_contacts_action_delete_not_found(self):
        """"DELETE /hosts/{name}/contacts/ with non-existent email should report not_found"""
        # Add one contact
        self.host_one._add_contact('exists@example.com')
        
        # Try to remove existing and non-existing
        original_format = self.format
        self.format = ClientTestFormat.JSON
        data = {'emails': ['exists@example.com', 'nonexistent@example.com']}
        path = self._create_path('/hosts/%s/contacts/' % self.host_one.name)
        response = self.client.delete(path,
                                     data=data,
                                     content_type='application/json')
        self.format = original_format
        
        # Verify response
        result = response.json()
        self.assertEqual(response.status_code, 200)
        self.assertEqual(len(result['removed']), 1)
        self.assertEqual(len(result['not_found']), 1)
        self.assertIn('exists@example.com', result['removed'])
        self.assertIn('nonexistent@example.com', result['not_found'])
    
    def test_hosts_contacts_action_add_no_emails(self):
        """"POST /hosts/{name}/contacts/ without emails should return 400"""
        original_format = self.format
        self.format = ClientTestFormat.JSON
        response = self.assert_post_and_400('/hosts/%s/contacts/' % self.host_one.name, {})
        self.format = original_format
        self.assertIn('errors', response.json())
    
    def test_hosts_contacts_action_delete_no_emails(self):
        """"DELETE /hosts/{name}/contacts/ without emails should clear all contacts"""
        # Add some contacts first
        self.host_one._add_contact('contact1@example.com')
        self.host_one._add_contact('contact2@example.com')
        self.host_one._add_contact('contact3@example.com')
        
        original_format = self.format
        self.format = ClientTestFormat.JSON
        path = self._create_path('/hosts/%s/contacts/' % self.host_one.name)
        response = self.client.delete(path,
                                     data={},
                                     content_type='application/json')
        self.format = original_format
        
        # Verify response
        self.assertEqual(response.status_code, 200)
        result = response.json()
        self.assertIn('removed', result)
        self.assertEqual(len(result['removed']), 3)
        self.assertIn('contact1@example.com', result['removed'])
        self.assertIn('contact2@example.com', result['removed'])
        self.assertIn('contact3@example.com', result['removed'])
        
        # Verify all contacts were cleared
        host_data = self.assert_get('/hosts/%s' % self.host_one.name).json()
        self.assertEqual(len(host_data['contacts']), 0)
    
    def test_hosts_contacts_action_add_400_invalid_email(self):
        """"POST /hosts/{name}/contacts/ with invalid email should return 400"""
        with self.client_format_json():
            data = {'emails': ['invalid email']}
            response = self.assert_post_and_400('/hosts/%s/contacts/' % self.host_one.name, data)
            result = response.json()
            self.assertIn('Invalid email', result['errors'][0]['detail'])

    def test_hosts_contacts_action_add_400_invalid_email_mixed(self):
        """"POST /hosts/{name}/contacts/ with mixed valid/invalid emails should return 400"""
        with self.client_format_json():
            data = {'emails': ['valid@example.com', 'invalid email', 'also@bad']}
            response = self.assert_post_and_400('/hosts/%s/contacts/' % self.host_one.name, data)
            result = response.json()
            self.assertIn('Invalid email', result['errors'][0]['detail'])

        self.assertNotIn("valid@example.com", self.host_one.get_contact_emails())

    def test_contact_patch_distinguishes_omitted_and_explicit_contacts(self):
        host = self.host_one
        host.add_contacts(["keep@example.org"])
        url = f"/api/v1/hosts/{host.name}"
        self.assertEqual(self.client.patch(url, {"comment": "kept"}, format="multipart").status_code, 204)
        self.assertIn("keep@example.org", host.get_contact_emails())
        data = {"contact": "deprecated@example.org", "contacts": ["new@example.org"]}
        self.assertEqual(self.client.patch(url, data, format="json").status_code, 204)
        for invalid in ({"emails": None}, {"email": ["new@example.org"]}):
            self.assertEqual(self.client.delete(url + "/contacts/", invalid, format="json").status_code, 400)
        self.assertEqual(host.get_contact_emails(), ["new@example.org"])

    def test_hosts_post_400_invalid_ip(self):
        """"Posting a new host with an invalid IP should return 400"""
        post_data = {'name': 'failing.example.org', 'ipaddress': '300.400.500.600',
                     'contacts': ['fail@example.org']}
        self.assert_post_and_400('/hosts/', post_data)
        self.assert_get_and_404('/hosts/failing.example.org')

    def test_hosts_post_400_ipaddress_and_network_mutually_exclusive(self):
        """Posting with both 'ipaddress' and 'network' should return 400 with a
        per-field error for each of the two mutually exclusive fields."""
        post_data = {'name': 'excl.example.org', 'ipaddress': '10.0.0.5',
                     'network': '10.0.0.0/24'}
        response = self.assert_post_and_400('/hosts/', post_data)
        errors = response.json()['errors']
        by_attr = {e['attr']: e for e in errors}
        self.assertEqual(set(by_attr), {'ipaddress', 'network'})
        self.assertEqual(by_attr['ipaddress']['code'], ErrorCode.INVALID)
        self.assertEqual(by_attr['ipaddress']['detail'],
                         "Field is mutually exclusive with 'network'")
        self.assertEqual(by_attr['network']['detail'],
                         "Field is mutually exclusive with 'ipaddress'")
        self.assert_get_and_404('/hosts/excl.example.org')

    def test_hosts_post_400_allocation_method_without_network(self):
        """Posting with 'allocation_method' but no 'network' should return 400 with
        an error on 'allocation_method' and a 'required' error on the missing 'network'."""
        post_data = {'name': 'alloc.example.org', 'allocation_method': 'first'}
        response = self.assert_post_and_400('/hosts/', post_data)
        by_attr = {e['attr']: e for e in response.json()['errors']}
        self.assertEqual(set(by_attr), {'allocation_method', 'network'})
        self.assertEqual(by_attr['allocation_method']['code'], ErrorCode.INVALID)
        self.assertEqual(by_attr['network']['code'], ErrorCode.REQUIRED)
        self.assert_get_and_404('/hosts/alloc.example.org')

    def test_hosts_post_409_conflict_name(self):
        """"Posting a new host with a name already in use should return 409"""
        self.assert_post_and_409('/hosts/', self.post_data_name)

    def test_hosts_post_409_conflict_cname(self):
        """"Posting a new host with a CNAME already in use should return 409"""
        post_data_cname = {'name': 'new-name2.example.org',
                           'host': self.host_two.id}
        self.assert_post('/cnames/', post_data_cname)
        self.assert_post_and_409('/hosts/', self.post_data)

    def test_hosts_patch_204_no_content(self):
        """Patching an existing and valid entry should return 204 and Location"""
        response = self.assert_patch_and_204('/hosts/%s' % self.host_one.name, self.patch_data)
        self.assertEqual(response['Location'], '/api/v1/hosts/%s' % self.patch_data['name'])

    def test_hosts_patch_without_name_204_no_content(self):
        """Patching an existing entry without having name in patch should
        return 204"""
        self.assert_patch_and_204('/hosts/%s' % self.host_one.name, {"ttl": 5000})

    def test_hosts_patch_400_bad_request(self):
        """Patching with invalid data should return 400"""
        self.assert_patch_and_400('/hosts/%s' % self.host_one.name, data={'this': 'is', 'so': 'wrong'})

    def test_hosts_patch_400_bad_ttl(self):
        """Patching with invalid ttl should return 400"""
        def _test_ttl(ttl):
            self.assert_patch_and_400('/hosts/%s' % self.host_one.name, data={'ttl': ttl})
        _test_ttl(100)
        _test_ttl(100000)

    def test_hosts_patch_404_not_found(self):
        """Patching a non-existing entry should return 404"""
        self.assert_patch_and_404('/hosts/feil-navn/', self.patch_data)

    def test_hosts_patch_409_conflict_name(self):
        """Patching an entry with a name that already exists should return 409"""
        self.assert_patch_and_409('/hosts/%s' % self.host_one.name, {'name': self.host_two.name})

    def test_hosts_patch_409_conflict_cname(self):
        """Patching an entry with a name that conflicts with a CNAME should return 409"""
        post_data_cname = {'name': 'new-name2.example.org',
                           'host': self.host_two.id}
        self.assert_post('/cnames/', post_data_cname)
        self.assert_patch_and_409('/hosts/%s' % self.host_one.name,
                                  {'name': 'new-name2.example.org'})

    def test_hosts_patch_400_invalid_contact_string(self):
        """Invalid contact as string should fail"""
        self.assert_patch_and_400('/hosts/%s' % self.host_one.name,
                                  {'contacts': "I'm the contact"})
   
    def test_hosts_patch_400_invalid_contact_list(self):
        """Invalid email contact as list should fail."""
        self.assert_patch_and_400('/hosts/%s' % self.host_one.name,
                                  {'contacts': ["I'm the contact"]})
    
    def test_hosts_patch_400_invalid_contact_list_multiple(self):
        """Mixing valid and invalid contacts in list should fail."""
        self.assert_patch_and_400('/hosts/%s' % self.host_one.name,
                                  {'contacts': ["valid@email.com", "I'm the contact"]})


class APIHostsTestCaseAsAdminuser(APIHostsTestCase):
    """Same tests as in APIHostsTestCase, only test as admin and not super"""

    def setUp(self):
        super().setUp()
        self.client = self.get_token_client(superuser=False, adminuser=True)


class APIHostsAutoTxtRecords(MregAPITestCase):

    data = {'name': 'host.example.org', 'contacts': ['mail@example.org']}
    settings.TXT_AUTO_RECORDS = {'example.org': ('test1', 'test2')}

    def test_no_zone_no_txts_added(self):
        self.assertFalse(Txt.objects.exists())
        self.assert_post_and_201('/hosts/', self.data)
        self.assertFalse(Txt.objects.exists())

    def test_zone_txts_added(self):
        self.assertFalse(Txt.objects.exists())
        ForwardZone.objects.create(name='example.org',
                                   primary_ns='ns1.example.org',
                                   email='hostmaster@example.org')
        self.assert_post_and_201('/hosts/', self.data)
        response = self.assert_get('/hosts/%s' % self.data['name']).json()
        txts = tuple(map(itemgetter('txt'), response['txts']))
        self.assertEqual(txts, list(settings.TXT_AUTO_RECORDS.values())[0])


class APIHostsIdna(MregAPITestCase):

    data_v4 = {'name': 'æøå.example.org', "ipaddress": '10.10.0.1'}
    data_v4_long = {
        'name': 'endørtilhøjreibaggrundenførerudtilforstuenenandendørtilvenstre.example.org',
        "ipaddress": '10.10.0.2'
    }
    data_v4_codepoint = {
        'name': 'Endørtilhøjreibaggrundenførerudtilforstuen.example.org',
        "ipaddress": '10.10.0.2'
    }

    def _add_data(self, data):
        self.assert_post_and_201('/hosts/', data)

    def test_long_idna(self):
        """Test creating a host with a too long IDNA."""
        self.assert_post_and_400('/hosts/', self.data_v4_long)

    def test_codepoint_idna(self):
        """Test creating a host with a codepoint issue using IDNA."""
        self.assert_post_and_400('/hosts/', self.data_v4_codepoint)

    def test_hosts_idna_forward(self):
        """Test that a hostname outside ASCII 128 is handled properly"""
        zone = create_forward_zone()
        self._add_data(self.data_v4)
        response = self.assert_get(f'/zonefiles/{zone.name}')
        self.assertTrue('xn--5cab8c                     IN A      10.10.0.1' in response.data)

    def test_hosts_idna_reverse_v4(self):
        zone = create_reverse_zone()
        self._add_data(self.data_v4)
        response = self.assert_get(f'/zonefiles/{zone.name}')
        self.assertTrue('xn--5cab8c.example.org.' in response.data)

    def test_hosts_idna_reverse_v6(self):
        zone = create_reverse_zone('0.0.0.0.8.b.d.0.1.0.0.2.ip6.arpa')
        data = {'name': 'æøå.example.org', "ipaddress": '2001:db8::1'}
        self._add_data(data)
        response = self.assert_get(f'/zonefiles/{zone.name}')
        self.assertTrue('xn--5cab8c.example.org.' in response.data)


class HinfoTestCase(MregAPITestCase):
    """Test Hinfo"""

    def setUp(self):
        super().setUp()
        self.zone = create_forward_zone()
        self.host_data = {'name': 'host.example.org',
                          'contact': 'mail@example.org'}
        self.assert_post_and_201('/hosts/', self.host_data)
        self.host = Host.objects.get(name=self.host_data['name'])

    def test_post_201_ok(self):
        data = {'host': self.host.id, 'cpu': 'cpuname', 'os': 'superos'}
        self.assert_post_and_201('/hinfos/', data)

    def test_list(self):
        self.test_post_201_ok()
        ret = self.assert_get('/hinfos/')
        self.assertEqual(ret.data['count'], 1)

    def test_post_must_have_both_fields_400_bad_request(self):
        ret = self.assert_post_and_400('/hinfos/', {'host': self.host.id, 'cpu': 'cpuname'})
        self.assertEqual(
            ret.json(), 
            {
                'errors': [
                    {
                        'attr': 'os',
                        'code': 'required',
                        'detail': 'This field is required.'
                    }
                ],
                'type': 'validation_error'
            }
        )
        self.assert_post_and_400('/hinfos/', {'host': self.host.id, 'os': 'superos'})

    def test_patch_204_ok(self):
        data = {'host': self.host.id, 'cpu': 'cpuname', 'os': 'superos'}
        self.assert_post_and_201('/hinfos/', data)
        self.assert_patch_and_204(f'/hinfos/{self.host.id}', {'cpu': 'new name'})
        self.host.refresh_from_db()
        self.assertEqual(self.host.hinfo.pk, self.host.id)

    def test_hinfo_is_once_per_host(self):
        """Only one hinfo can be added to a host"""
        data = {'host': self.host.id, 'cpu': 'cpuname', 'os': 'superos'}
        self.assert_post_and_201('/hinfos/', data)
        self.assert_post_and_400('/hinfos/', data)


class LocTTestCase(MregAPITestCase):
    """Test Loc"""

    def setUp(self):
        super().setUp()
        self.zone = create_forward_zone()
        self.host_data = {'name': 'host.example.org',
                          'contact': 'mail@example.org'}
        self.assert_post_and_201('/hosts/', self.host_data)
        self.host = Host.objects.get(name=self.host_data['name'])
        self.post_data = {'host': self.host.id, 'loc': '52 14 05 N 00 08 50 E 10m'}

    def test_post_201_ok(self):
        self.assert_post_and_201('/locs/', self.post_data)

    def test_list(self):
        self.test_post_201_ok()
        ret = self.assert_get('/locs/')
        self.assertEqual(ret.data['count'], 1)

    def test_hinfo_is_once_per_host(self):
        """Only one hinfo can be added to a host"""
        self.assert_post_and_201('/locs/', self.post_data)
        self.assert_post_and_400('/locs/', self.post_data)

    def test_loc_removed_on_host_delete(self):
        self.test_post_201_ok()
        self.host.delete()
        ret = self.assert_get('/locs/')
        self.assertEqual(ret.data['count'], 0)


class APIMxTestcase(MregAPITestCase):
    """Test MX records."""

    def setUp(self):
        super().setUp()
        self.zone = create_forward_zone()
        self.host_data = {'name': 'host.example.org',
                          'contact': 'mail@example.org'}
        self.assert_post_and_201('/hosts/', self.host_data)
        self.host = Host.objects.get(name=self.host_data['name'])

    def test_mx_post(self):
        data = {'host': self.host.id,
                'priority': 10,
                'mx': 'smtp.example.org'}
        self.assert_post_and_201("/mxs/", data)

    def test_mx_post_reject_invalid(self):
        # priority is an 16 bit uint, e.g. 0..65535.
        data = {'host': self.host.id,
                'priority': -1,
                'mx': 'smtp.example.org'}
        self.assert_post_and_400("/mxs/", data)
        data = {'host': self.host.id,
                'priority': 1000000,
                'mx': 'smtp.example.org'}
        self.assert_post_and_400("/mxs/", data)
        data = {'host': self.host.id,
                'priority': 1000,
                'mx': 'invalidhostname'}
        self.assert_post_and_400("/mxs/", data)

    def test_mx_list(self):
        self.test_mx_post()
        ret = self.assert_get("/mxs/")
        self.assertEqual(ret.data['count'], 1)

    def test_mx_delete(self):
        self.test_mx_post()
        mxs = self.assert_get("/mxs/").json()['results']
        self.assert_delete_and_204("/mxs/{}".format(mxs[0]['id']))
        mxs = self.assert_get("/mxs/").json()
        self.assertEqual(len(mxs['results']), 0)

    def test_mx_zone_autoupdate_add(self):
        self.zone.updated = False
        self.zone.save()
        self.test_mx_post()
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)

    def test_mx_zone_autoupdate_delete(self):
        self.test_mx_post()
        self.zone.updated = False
        self.zone.save()
        mxs = self.assert_get("/mxs/").data['results']
        self.assert_delete_and_204("/mxs/{}".format(mxs[0]['id']))
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)


class APINaptrTestCase(MregAPITestCase):

    def setUp(self):
        super().setUp()
        self.zone = create_forward_zone()
        self.host_data = {'name': 'host.example.org',
                          'contact': 'mail@example.org'}
        self.assert_post_and_201('/hosts/', self.host_data)
        self.host = Host.objects.get(name=self.host_data['name'])

    def test_naptr_post(self):
        data = {'host': self.host.id,
                'preference': 10,
                'order': 20,
                'flag': 'a',
                'service': 'SERVICE',
                'regex': r'1(.*@example.org)',
                'replacement': 'replacement.example.org'
                }
        self.assert_post_and_201("/naptrs/", data)

    def test_naptr_list(self):
        self.test_naptr_post()
        ret = self.assert_get("/naptrs/")
        self.assertEqual(ret.data['count'], 1)

    def test_naptr_delete(self):
        self.test_naptr_post()
        naptrs = self.assert_get("/naptrs/").json()['results']
        self.assert_delete_and_204("/naptrs/{}".format(naptrs[0]['id']))
        naptrs = self.assert_get("/naptrs/").json()
        self.assertEqual(len(naptrs['results']), 0)

    def test_naptr_zone_autoupdate_add(self):
        self.zone.updated = False
        self.zone.save()
        self.test_naptr_post()
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)

    def test_naptr_zone_autoupdate_delete(self):
        self.test_naptr_post()
        self.zone.updated = False
        self.zone.save()
        naptrs = self.assert_get("/naptrs/").data['results']
        self.assert_delete("/naptrs/{}".format(naptrs[0]['id']))
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)


class APIPtrOverrideTestcase(MregAPITestCase):
    """Test PtrOverride records."""

    def setUp(self):
        super().setUp()
        self.host_data = {'name': 'ns1.example.org',
                          'contact': 'mail@example.org'}
        self.assert_post('/hosts/', self.host_data)
        self.host = Host.objects.get(name=self.host_data['name'])

        self.ptr_override_data = {'host': self.host.id,
                                  'ipaddress': '10.0.0.2'}

        self.ptr_override_ipv6_data = {'host': self.host.id,
                                       'ipaddress': '2001:db8::beef'}

        self.assert_post('/ptroverrides/', self.ptr_override_data)
        self.ptr_override = PtrOverride.objects.get(ipaddress=self.ptr_override_data['ipaddress'])
        self.assert_post('/ptroverrides/', self.ptr_override_ipv6_data)
        self.ptr_ipv6_override = PtrOverride.objects.get(ipaddress=self.ptr_override_ipv6_data['ipaddress'])

        self.ptr_override_patch_data = {'host': self.host.id,
                                        'ipaddress': '10.0.0.3'}

        self.ptr_override_ipv6_patch_data = {'host': self.host.id,
                                             'ipaddress': '2001:db8::feed'}

        self.zone = ReverseZone.objects.create(name="0.10.in-addr.arpa",
                                               primary_ns="ns1.example.org",
                                               email="hostmaster@example.org")
        self.ipv6_zone = ReverseZone.objects.create(name="8.b.d.0.1.0.0.2.ip6.arpa",
                                                    primary_ns="ns1.example.org",
                                                    email="hostmaster@example.org")

    def test_ptr_override_post_201(self):
        ptr_override_data = {'host': self.host.id,
                             'ipaddress': '10.0.0.4'}
        self.assert_post("/ptroverrides/", ptr_override_data)

    def test_ptr_override_ipv6_post_201(self):
        ptr_override_ipv6_data = {'host': self.host.id,
                                  'ipaddress': '2001:db8::3'}
        self.assert_post("/ptroverrides/", ptr_override_ipv6_data)

    def test_ptr_override_delete_204(self):
        ptr_override_data = {'host': self.host.id,
                             'ipaddress': '10.0.0.4'}
        self.assert_post("/ptroverrides/", ptr_override_data)
        ptroverrides = self.assert_get("/ptroverrides/").json()['results']
        old_count = len(ptroverrides)
        self.assert_delete("/ptroverrides/{}".format(ptroverrides[-1]['id']))
        ptroverrides = self.assert_get("/ptroverrides/").json()['results']
        new_count = len(ptroverrides)
        self.assertLess(new_count, old_count)

    def test_ptr_override_ipv6_delete_204(self):
        ptr_override_ipv6_data = {'host': self.host.id,
                                  'ipaddress': '2001:db8::3'}
        self.assert_post("/ptroverrides/", ptr_override_ipv6_data)
        ptroverrides = self.assert_get("/ptroverrides/").json()['results']
        old_count = len(ptroverrides)
        self.assert_delete("/ptroverrides/{}".format(ptroverrides[-1]['id']))
        ptroverrides = self.assert_get("/ptroverrides/").json()['results']
        new_count = len(ptroverrides)
        self.assertLess(new_count, old_count)

    def test_ptr_override_patch_204(self):
        self.assert_patch("/ptroverrides/%s" % self.ptr_override.id, self.ptr_override_patch_data)

    def test_ptr_override_ipv6_patch_204(self):
        self.assert_patch("/ptroverrides/%s" % self.ptr_ipv6_override.id, self.ptr_override_ipv6_patch_data)

    @skip("This test crashes the database and is skipped "
          "until the underlying problem has been fixed")
    def test_ptr_override_reject_invalid_ipv4_400(self):  # pragma: no cover (skipped test)
        ptr_override_data = {'host': self.host.id,
                             'ipaddress': '10.0.0.400'}
        self.assert_post_and_400("/ptroverrides/", ptr_override_data)

    def test_ptr_override_reject_invalid_ipv6_400(self):
        ptr_override_ipv6_data = {'host': self.host.id,
                                  'ipaddress': '2001:db8::3zzz'}
        self.assert_post_and_400("/ptroverrides/", ptr_override_ipv6_data)

    def test_ptr_override_reject_nonexisting_host_400(self):
        ptr_override_bad_data = {'host': -1, 'ipaddress': '10.0.0.7'}
        self.assert_post_and_400("/ptroverrides/", ptr_override_bad_data)

    def test_ptr_override_zone_autoupdate_add(self):
        self.zone.updated = False
        self.zone.save()
        self.test_ptr_override_post_201()
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)

    def test_ptr_override_zone_autoupdate_delete(self):
        self.test_ptr_override_post_201()
        self.zone.updated = False
        self.zone.save()
        ptroverrides = self.assert_get("/ptroverrides/").data['results']
        self.assert_delete("/ptroverrides/{}".format(ptroverrides[0]['id']))
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)

    def test_ptr_override_ipv6_zone_autoupdate_add(self):
        self.ipv6_zone.updated = False
        self.ipv6_zone.save()
        self.test_ptr_override_ipv6_post_201()
        self.ipv6_zone.refresh_from_db()
        self.assertTrue(self.ipv6_zone.updated)

    def test_ptr_override_ipv6_zone_autoupdate_delete(self):
        self.test_ptr_override_ipv6_post_201()
        self.ipv6_zone.updated = False
        self.ipv6_zone.save()
        ptroverrides = self.assert_get("/ptroverrides/").data['results']
        self.assert_delete("/ptroverrides/{}".format(ptroverrides[-1]['id']))
        self.ipv6_zone.refresh_from_db()
        self.assertTrue(self.ipv6_zone.updated)

    def test_ptr_override_reject_taken_ip_400(self):
        new_host_data = {'name': 'ns2.example.org',
                         'contact': 'mail@example.org'}
        self.assert_post('/hosts/', new_host_data)
        new_host = Host.objects.get(name=new_host_data['name'])
        ptr_override_data = {'host': new_host.id,
                             'ipaddress': self.ptr_override_data['ipaddress']}
        self.assert_post_and_400("/ptroverrides/", ptr_override_data)

    def test_ptr_override_reject_taken_ipv6_400(self):
        new_host_data = {'name': 'ns2.example.org',
                         'contact': 'mail@example.org'}
        self.assert_post('/hosts/', new_host_data)
        new_host = Host.objects.get(name=new_host_data['name'])
        ptr_override_ipv6_data = {'host': new_host.id,
                                  'ipaddress': self.ptr_override_ipv6_data['ipaddress']}
        self.assert_post_and_400("/ptroverrides/", ptr_override_ipv6_data)

    def test_ptr_override_list(self):
        ret = self.assert_get("/ptroverrides/")
        self.assertEqual(ret.data['count'], 2)

    def _test_ptr_override_create_new_host(self, hostname1, hostname2, ipaddress):
        # Adding a new host with already existing IP should
        # create a PtrOverride for it
        old_count = PtrOverride.objects.count()
        self.assert_post('/hosts/', {'name': hostname1,
                                     'ipaddress': ipaddress})
        self.assertEqual(PtrOverride.objects.count(), old_count)
        self.assert_post('/hosts/', {'name': hostname2,
                                     'ipaddress': ipaddress})
        ret = self.assert_get("/ptroverrides/")
        self.assertGreater(ret.data['count'], old_count)
        # Now check that the last PtrOverride
        # points to the first host holding the IP
        ptr_override = ret.data['results'][-1]
        self.assertEqual(ptr_override['ipaddress'], ipaddress)
        ret = self.assert_get(f'/hosts/?name={hostname1}')
        host_id = ret.data['results'][0]['id']
        self.assertEqual(ptr_override['host'], host_id)

    def test_ptr_override_create_new_host(self):
        # Adding a new host with an already existing IP should
        # create a PtrOverride for it
        self._test_ptr_override_create_new_host('host1.example.org', 'host2.example.org', '10.0.0.5')

    def test_ptr_override_ipv6_create_new_host(self):
        # Adding a new host with an already existing IPv6 should
        # create a PtrOverride for it
        self._test_ptr_override_create_new_host('host1.example.org', 'host2.example.org', '2001:db8::7')

    def _test_ptr_override_patch_ipaddress(self, hostname1, hostname2, ip1, ip2):
        """Patching an Ipaddress with an already existing IP should
           create a PtrOverride for the existing host
        """

        def _assert_count(hostname, count):
            self.assertEqual(PtrOverride.objects.filter(host__name=hostname).count(), count)

        self.assert_post('/hosts/', {'name': hostname1,
                                     'ipaddress': ip1})
        self.assert_post('/hosts/', {'name': hostname2,
                                     'ipaddress': ip2})
        _assert_count(hostname2, 0)
        ipinfo = self.assert_get(f"/ipaddresses/?host__name={hostname1}").json()["results"][0]
        self.assert_patch(f"/ipaddresses/{ipinfo['id']}", {'ipaddress': ip2})
        _assert_count(hostname2, 1)

    def test_ptr_override_patch_ip(self):
        # Patching an Ipaddress with an already existing IP should
        # create a PtrOverride for the existing host
        self._test_ptr_override_patch_ipaddress('host1.example.org', 'host2.example.org',
                                                '10.0.0.5', '10.0.0.6')
        self._test_ptr_override_patch_ipaddress('host3.example.org', 'host4.example.org',
                                                '2001:db8::5', '2001:db8::6')

    def test_ptr_override_delete_with_host(self):
        # Deleting a host with assigned PtrOverrides should
        # delete the PtrOverrides too
        ret = self.assert_get("/ptroverrides/")
        self.assertEqual(ret.data['count'], 2)
        self.assert_delete("/hosts/{}".format(self.host.name))
        ret = self.assert_get("/ptroverrides/")
        self.assertEqual(ret.data['count'], 0)


class APISshfpTestcase(MregAPITestCase):
    """Test SSHFP records."""

    def setUp(self):
        super().setUp()
        self.zone = create_forward_zone()
        self.host_data = {'name': 'ns1.example.org',
                          'contact': 'mail@example.org'}
        self.assert_post('/hosts/', self.host_data)
        self.host = Host.objects.get(name=self.host_data['name'])

    def test_sshfp_post(self):
        data = {'host': self.host.id,
                'algorithm': 1,
                'hash_type': 1,
                'fingerprint': '0123456789abcdef'}
        self.assert_post("/sshfps/", data)

    def test_sshfp_post_reject_invalid(self):
        # Invalid fingerprint, algorithm, hash_type
        data = {'host': self.host.id,
                'algorithm': 1,
                'hash_type': 1,
                'fingerprint': 'beefistasty'}
        self.assert_post_and_400("/sshfps/", data)
        data = {'host': self.host.id,
                'algorithm': 0,
                'hash_type': 1,
                'fingerprint': '0123456789abcdef'}
        self.assert_post_and_400("/sshfps/", data)
        data = {'host': self.host.id,
                'algorithm': 1,
                'hash_type': 3,
                'fingerprint': '0123456789abcdef'}
        self.assert_post_and_400("/sshfps/", data)

    def test_sshfp_list(self):
        self.test_sshfp_post()
        ret = self.assert_get("/sshfps/")
        self.assertEqual(ret.data['count'], 1)

    def test_sshfp_delete(self):
        self.test_sshfp_post()
        sshfps = self.assert_get("/sshfps/").json()['results']
        self.assert_delete("/sshfps/{}".format(sshfps[0]['id']))
        sshfps = self.assert_get("/sshfps/").json()
        self.assertEqual(len(sshfps['results']), 0)

    def test_sshfp_zone_autoupdate_add(self):
        self.zone.updated = False
        self.zone.save()
        self.test_sshfp_post()
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)

    def test_sshfp_zone_autoupdate_delete(self):
        self.test_sshfp_post()
        self.zone.updated = False
        self.zone.save()
        sshfps = self.assert_get("/sshfps/").data['results']
        self.assert_delete("/sshfps/{}".format(sshfps[0]['id']))
        self.zone.refresh_from_db()
        self.assertTrue(self.zone.updated)


class APIIPaddressesTestCase(MregAPITestCase):
    """This class defines the test suite for api/ipaddresses"""

    def setUp(self):
        """Define the test client and other test variables."""
        super().setUp()
        self.host_one = Host.objects.create(name='host1.example.org')
        self.host_two = Host.objects.create(name='host2.example.org')

        self.ipaddress_one = Ipaddress.objects.create(host=self.host_one,
                                                      ipaddress='192.168.111.111')

        self.ipaddress_two = Ipaddress.objects.create(host=self.host_two,
                                                      ipaddress='192.168.111.112')

        self.ipv6address_one = Ipaddress.objects.create(host=self.host_one,
                                                        ipaddress='2001:db8::beef')

        self.ipv6address_two = Ipaddress.objects.create(host=self.host_two,
                                                        ipaddress='2001:db8::feed')

        self.post_data_full = {'host': self.host_one.id,
                               'ipaddress': '192.168.203.197'}
        self.post_data_full_conflict = {'host': self.host_one.id,
                                        'ipaddress': self.ipaddress_one.ipaddress}
        self.post_data_full_duplicate_ip = {'host': self.host_two.id,
                                            'ipaddress': self.ipaddress_one.ipaddress}
        self.patch_data_ip = {'ipaddress': '192.168.203.198'}
        self.patch_bad_ip = {'ipaddress': '192.168.300.1'}

    def test_ipaddress_get_200_ok(self):
        """"Getting an existing entry should return 200"""
        self.assert_get('/ipaddresses/%s' % self.ipaddress_one.id)

    def test_ipv6address_get_200_ok(self):
        """"Getting an existing entry should return 200"""
        self.assert_get('/ipaddresses/%s' % self.ipv6address_one.id)

    def test_ipaddress_list_200_ok(self):
        """List all ipaddress should return 200"""
        data = self.assert_get('/ipaddresses/').json()
        self.assertEqual(data['count'], 4)
        self.assertEqual(len(data['results']), 4)

    def test_ipaddress_get_404_not_found(self):
        """"Getting a non-existing entry should return 404"""
        self.assert_get_and_404('/ipaddresses/193.101.168.2')

    def test_ipv6address_get_404_not_found(self):
        """"Getting a non-existing entry should return 404"""
        self.assert_get_and_404('/ipaddresses/2001:db8::8')

    def test_ipaddress_post_201_created(self):
        """"Posting a new ip should return 201"""
        self.assert_post('/ipaddresses/', self.post_data_full)

    def test_ipv6address_post_201_created(self):
        """"Posting a new IPv6 should return 201"""
        post_ipv6_data_full = {'host': self.host_one.id,
                               'ipaddress': '2001:db8::8'}
        self.assert_post('/ipaddresses/', post_ipv6_data_full)

    def test_ipaddress_post_400_conflict_ip(self):
        """"Posting an existing ip for a host should return 400"""
        self.assert_post_and_400('/ipaddresses/', self.post_data_full_conflict)

    def test_ipv6address_post_400_conflict_ip(self):
        """"Posting an existing IPv6 for a host should return 400"""
        post_ipv6_data_full_conflict = {'host': self.host_one.id,
                                        'ipaddress': self.ipv6address_one.ipaddress}
        self.assert_post_and_400('/ipaddresses/', post_ipv6_data_full_conflict)

    def test_ipaddress_post_201_two_hosts_share_ip(self):
        """"Posting a new ipaddress with an ip already in use should return 201"""
        self.assert_post('/ipaddresses/', self.post_data_full_duplicate_ip)

    def test_ipv6address_post_201_two_hosts_share_ip(self):
        """"Posting a new ipaddress with an IPv6 already in use should return 201"""
        post_ipv6_data_full_duplicate_ip = {'host': self.host_two.id,
                                            'ipaddress': self.ipv6address_one.ipaddress}
        self.assert_post('/ipaddresses/', post_ipv6_data_full_duplicate_ip)

    def test_ipaddress_patch_204_ok(self):
        """Patching an existing and valid entry should return 204"""
        self.assert_patch('/ipaddresses/%s' % self.ipaddress_one.id, self.patch_data_ip)

    def test_ipv6address_patch_204_ok(self):
        """Patching an existing and valid entry should return 204"""
        patch_data_ipv6 = {'ipaddress': '2001:db8::9'}
        self.assert_patch('/ipaddresses/%s' % self.ipv6address_one.id, patch_data_ipv6)

    def test_ipaddress_patch_204_own_ip(self):
        """Patching an entry with its own ip should return 204"""
        self.assert_patch('/ipaddresses/%s' % self.ipaddress_one.id,
                          {'ipaddress': str(self.ipaddress_one.ipaddress)})

    def test_ipv6address_patch_204_own_ip(self):
        """Patching an entry with its own IPv6 should return 204"""
        self.assert_patch('/ipaddresses/%s' % self.ipv6address_one.id,
                          {'ipaddress': str(self.ipv6address_one.ipaddress)})

    def test_ipaddress_patch_400_bad_request(self):
        """Patching with invalid data should return 400"""
        self.assert_patch_and_400('/ipaddresses/%s' % self.ipaddress_one.id,
                                  {'this': 'is', 'so': 'wrong'})

    def test_ipv6address_patch_400_bad_request(self):
        """Patching with invalid data should return 400"""
        self.assert_patch_and_400('/ipaddresses/%s' % self.ipv6address_one.id,
                                  {'this': 'is', 'so': 'wrong'})

    def test_ipaddress_patch_400_bad_ip(self):
        """Patching with invalid data should return 400"""
        self.assert_patch_and_400('/ipaddresses/%s' % self.ipaddress_one.id, self.patch_bad_ip)

    def test_ipv6address_patch_400_bad_ip(self):
        """Patching with invalid data should return 400"""
        patch_bad_ipv6 = {'ipaddress': '2001:db8::zzzz'}
        self.assert_patch_and_400('/ipaddresses/%s' % self.ipv6address_one.id, patch_bad_ipv6)

    def test_ipaddress_patch_404_not_found(self):
        """Patching a non-existing entry should return 404"""
        self.assert_patch_and_404('/ipaddresses/1234567890', self.patch_data_ip)


class APIMACaddressTestCase(MregAPITestCase):
    """This class defines the test suite for api/ipaddresses with macadresses"""

    def setUp(self):
        """Define the test client and other test variables."""
        super().setUp()
        self.host_one = Host.objects.create(name='host1.example.org')
        self.ipaddress_one = Ipaddress.objects.create(host=self.host_one,
                                                      ipaddress='10.0.0.10',
                                                      macaddress='aa:bb:cc:00:00:10')

    def test_mac_post_ip_with_mac_201_ok(self):
        """Post a new IP with MAC should return 201 ok."""
        post_data_full = {'host': self.host_one.id,
                          'ipaddress': '10.0.0.12',
                          'macaddress': 'aa:bb:cc:00:00:12'}
        self.assert_post('/ipaddresses/', post_data_full)

    def test_mac_patch_ip_with_existing_mac_204_ok(self):
        """Patching an IP with an existing MAC address should succeed."""
        self.assert_patch("/ipaddresses/%s" % self.ipaddress_one.id,
                          {'host': self.host_one.id,
                           'ipaddress': '10.0.0.14'})

    def test_mac_post_conflict_ip_and_mac_400_bad_request(self):
        """"Posting an existing IP address should return 4xx."""
        post_data_full_conflict = {'host': self.host_one.id,
                                   'ipaddress': self.ipaddress_one.ipaddress,
                                   'macaddress': self.ipaddress_one.macaddress}
        self.assert_post_and_400('/ipaddresses/', post_data_full_conflict)

    def test_mac_patch_mac_204_ok(self):
        """Patch an IP with a new mac should return 204 ok."""
        patch_mac = {'macaddress': 'aa:bb:cc:00:00:ff'}
        self.assert_patch('/ipaddresses/%s' % self.ipaddress_one.id,
                          patch_mac)

    def test_mac_remove_mac_204_ok(self):
        """Patch an IP to remove MAC should return 204 ok."""
        self.assert_patch('/ipaddresses/%s' % self.ipaddress_one.id,
                          {'macaddress': ''})
        # Assert that the MAC was actually removed, ref #421.
        res = self.assert_get("/api/v1/hosts/?ipaddresses__ipaddress=%s"
                              % self.ipaddress_one.ipaddress)
        self.assertEqual(res.json()['results'][0]['ipaddresses'][0]['macaddress'], "")

    def test_mac_patch_mac_in_use_409_conflict(self):
        """Patch an IP with a MAC in use should return 409 conflict."""
        host_two = Host.objects.create(name='host2.example.org')
        ipaddress_two = Ipaddress.objects.create(host=host_two,
                                                 ipaddress='10.0.0.11',
                                                 macaddress='aa:bb:cc:00:00:11')
        patch_mac_in_use = {'macaddress': ipaddress_two.macaddress}
        self.assert_patch_and_409('/ipaddresses/%s' % self.ipaddress_one.id,
                                  patch_mac_in_use)
        # Also if they're on the same network
        Network.objects.create(network='10.0.0.0/24')
        self.assert_patch_and_409('/ipaddresses/%s' % self.ipaddress_one.id,
                                  patch_mac_in_use)
        """Patch an IP with a MAC in use should be ok if they're on different networks"""
        Network.objects.create(network='20.0.0.0/24')
        ip2 = Ipaddress.objects.create(host=host_two,
                                       ipaddress='20.0.0.20',
                                       macaddress='aa:bb:cc:00:00:20')
        self.assert_patch_and_204('/ipaddresses/%s' % ip2.id,
                                  {'macaddress': self.ipaddress_one.macaddress})

    def test_mac_patch_formats_204_ok(self):
        """ Patch an IP with MAC address in various formats. """
        def _assert(mac):
            self.assert_patch('/ipaddresses/%s' % self.ipaddress_one.id,
                              {'macaddress': mac})
        _assert('AA:BB:CC:00:11:22')
        _assert('AA-BB-CC-00-11-22')
        _assert('aabb.cc00.1122')
        _assert('aa:bb:cc:00:11:22')

    def test_mac_patch_invalid_mac_400_bad_request(self):
        """ Patch an IP with invalid MAC should return 400 bad request."""
        def _assert(mac):
            self.assert_patch_and_400('/ipaddresses/%s' % self.ipaddress_one.id,
                                      {'macaddress': mac})
        _assert('00:00:00:00:00:XX')
        _assert('00:00:00:00:00')
        _assert('aa_bb_cc_dd_ee_ff')

    def test_mac_patch_to_ip_to_network_with_mac_in_use(self):
        """Test that it is not allowed to patch an Ipaddress with a new ipaddress
           to a network where the mac address is already in use."""
        Network.objects.create(network='10.0.0.0/24')
        ip_two = Ipaddress.objects.create(host=self.host_one,
                                          ipaddress='10.1.0.10',
                                          macaddress=self.ipaddress_one.macaddress)
        self.assert_patch_and_409(f'/ipaddresses/{ip_two.id}', {'ipaddress': '10.0.0.255'})

    def test_mac_patch_ip_and_mac_204_ok(self):
        """Patch an IP with a new IP and MAC should return 204 ok."""
        patch_ip_and_mac = {'ipaddress': '10.0.0.13',
                            'macaddress': 'aa:bb:cc:00:00:ff'}
        self.assert_patch('/ipaddresses/%s' % self.ipaddress_one.id,
                          patch_ip_and_mac)

    def test_mac_with_network(self):
        self.network_one = Network.objects.create(network='10.0.0.0/24')
        # Verify that a mac address can't be associated with more than one ip address
        # on the same network
        host_two = Host.objects.create(name='host2.example.org')
        ip_two = Ipaddress.objects.create(host=host_two, ipaddress='10.0.0.5')
        self.assert_patch_and_409('/ipaddresses/%s' % ip_two.id,
                                  {'macaddress': self.ipaddress_one.macaddress})

        self.test_mac_post_ip_with_mac_201_ok()
        self.test_mac_patch_ip_and_mac_204_ok()
        self.test_mac_patch_ip_with_existing_mac_204_ok()
        self.test_mac_patch_mac_204_ok()

    def test_get_dhcphost_v4(self):
        self.test_mac_with_network()
        dhcpall = self.assert_get('/dhcphosts/ipv4/')
        dhcpv4 = self.assert_get(f'/dhcphosts/{self.network_one.network}')
        self.assertEqual(len(dhcpv4.json()), 2)
        self.assertEqual(Ipaddress.objects.exclude(macaddress='').count(), 2)
        self.assertEqual(dhcpall.json(), dhcpv4.json())
        self.assertEqual(sorted(dhcpall.json()[0].keys()),
                         ['host__name', 'host__zone__name', 'ipaddress', 'macaddress'])

    def test_get_dhcphost_v6(self):
        Ipaddress.objects.create(host=self.host_one,
                                 ipaddress='2001:db8::1',
                                 macaddress='aa:bb:cc:00:00:10')
        dhcpall = self.assert_get('/dhcphosts/ipv6/')
        dhcprange = self.assert_get('/dhcphosts/2001:db8::/64')
        self.assertEqual(len(dhcpall.json()), 1)
        self.assertEqual(dhcprange.json(), dhcpall.json())

    def test_get_dhcphost_ipv6byipv4(self):
        # Create an ipaddress without, but will test that we get the
        # ipv4-address' mac.
        Ipaddress.objects.create(host=self.host_one,
                                 ipaddress='2001:db8::1')
        dhcpall = self.assert_get('/dhcphosts/ipv6byipv4/')
        dhcprange = self.assert_get('/dhcphosts/ipv6byipv4/10.0.0.0/24')
        self.assertEqual(dhcprange.json(), dhcpall.json())
        self.assertEqual(len(dhcpall.json()), 1)
        data = dhcpall.json()[0]
        self.assertEqual(list(data.keys()),
                         ['host__name', 'host__zone__name', 'ipaddress', 'macaddress'])
        self.assertEqual(data['macaddress'], self.ipaddress_one.macaddress)
        self.assertEqual(data['host__name'], self.host_one.name)

    def test_get_dhcphost_invalid_network(self):
        self.assert_get_and_400('/dhcphosts/300.10.10.0/24')

    def test_mac_with_network_vlan(self):
        Network.objects.create(network='10.0.0.0/24', vlan=10)
        Network.objects.create(network='10.0.1.0/24', vlan=10)
        Network.objects.create(network='2001:db8:1::/64', vlan=10)
        self.test_mac_post_ip_with_mac_201_ok()
        self.test_mac_patch_ip_and_mac_204_ok()
        self.test_mac_patch_mac_204_ok()
        # Make sure it is allowed to add a mac to both IPv4 and IPv6
        # addresses on the same vlan
        self.assert_post('/ipaddresses/',
                         {'host': self.host_one.id,
                          'ipaddress': '10.0.1.10',
                          'macaddress': '11:22:33:44:55:66'})
        self.assert_post('/ipaddresses/',
                         {'host': self.host_one.id,
                          'ipaddress': '2001:db8:1::10',
                          'macaddress': '11:22:33:44:55:66'})
        # Verify that using the same mac address on two different networks
        # with the same vlan number is allowed. (This used to be disallowed)
        self.assert_post('/ipaddresses/',
                         {'host': self.host_one.id,
                          'ipaddress': '10.0.0.54',
                          'macaddress': '11:22:33:44:55:66'})


class APICnamesTestCase(MregAPITestCase):
    """This class defines the test suite for api/cnames """
    def setUp(self):
        super().setUp()
        self.zone_one = create_forward_zone()
        self.zone_two = create_forward_zone(name='example.net')

        self.post_host_one = {'name': 'host1.example.org',
                              'contact': 'mail@example.org'}
        self.client.post('/api/v1/hosts/', self.post_host_one)
        self.host_one = self.client.get('/api/v1/hosts/%s' % self.post_host_one['name']).data
        self.post_host_two = {'name': 'host2.example.org',
                              'contact': 'mail@example.org'}
        self.client.post('/api/v1/hosts/', self.post_host_two)
        self.host_two = self.client.get('/api/v1/hosts/%s' % self.post_host_two['name']).data

        self.post_data = {'name': 'host-alias.example.org',
                          'host': self.host_one['id'],
                          'ttl': 5000}

    def test_cname_post_201_ok(self):
        """ Posting a cname should return 201 OK"""
        self.assert_post('/cnames/', self.post_data)

    def test_cname_get_200_ok(self):
        """GET on an existing cname should return 200 OK."""
        self.test_cname_post_201_ok()
        self.assert_get('/cnames/%s' % self.post_data['name'])

    def test_cname_list_200_ok(self):
        """GET without name should return a list and 200 OK."""
        self.test_cname_post_201_ok()
        response = self.assert_get('/cnames/')
        self.assertEqual(response.data['count'], 1)
        self.assertEqual(len(response.data['results']), 1)

    def test_cname_empty_list_200_ok(self):
        """GET without name should return a list and 200 OK."""
        response = self.assert_get('/cnames/')
        self.assertEqual(response.data['count'], 0)
        self.assertEqual(response.data['results'], [])

    def test_cname_post_hostname_in_use_400_bad_request(self):
        self.assert_post_and_400('/cnames/', {'host': self.host_one['id'],
                                              'name': self.host_two['name']})

    def test_cname_post_nonexistent_host_400_bad_request(self):
        """Adding a cname with a unknown host will return 400 bad request."""
        self.assert_post_and_400('/cnames/', {'host': 1,
                                              'name': 'alias.example.org'})

    def test_cname_post_name_not_in_a_zone_400_bad_requst(self):
        """Add a cname with a name without an existing zone if forbidden"""
        self.assert_post_and_400('/cnames/', {'host': self.host_one['id'],
                                              'name': 'host.example.com'})

    def test_cname_patch_204_ok(self):
        """ Patching a cname should return 204 OK"""
        self.test_cname_post_201_ok()
        self.assert_patch('/cnames/%s' % self.post_data['name'],
                          {'ttl': '500',
                           'name': 'new-alias.example.org'})
