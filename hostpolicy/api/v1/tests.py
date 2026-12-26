from urllib.parse import urljoin

from django.contrib.auth.models import Group

from hostpolicy.models import HostPolicyAtom, HostPolicyRole
from mreg.api.v1.tests.tests import MregAPITestCase
from mreg.models.base import Label
from mreg.models.host import Host, Ipaddress
from mreg.models.network import NetGroupRegexPermission


class HostPolicyUniqueNameSpace(MregAPITestCase):

    def test_unique_namespace(self):
        data = {'name': 'test', 'description': 'test'}
        self.assert_post('/api/v1/hostpolicy/atoms/', data)
        self.assert_post_and_400('/api/v1/hostpolicy/roles/', data)

class HostPolicyBasicTestCase(MregAPITestCase):

    def test_get_unauthenticated_401_unauthenticated(self):
        """Unauthenticated users should get 401 on all endpoints"""
        self.client.logout()
        self.assert_get_and_401('/api/v1/hostpolicy/roles/')
        self.assert_get_and_401('/api/v1/hostpolicy/atoms/')



class HostPolicyRoleTestCase(MregAPITestCase):
    """This class defines the test suite for api/hostpolicyroles"""

    basepath = '/api/v1/hostpolicy/roles/'

    def basejoin(self, url):
        return urljoin(self.basepath, url)

    def setUp(self):
        """Define the test client and other test variables."""
        super().setUp()
        self.object_one, _ = HostPolicyRole.objects.get_or_create(name='testpolicy1')
        self.object_two, _ = HostPolicyRole.objects.get_or_create(name='testpolicy2')

    def test_get_200_ok(self):
        """"Getting an existing entry should return 200"""
        self.assert_get(self.basejoin(self.object_one.name))

    def test_list_200_ok(self):
        """List all should return 200"""
        response = self.assert_get(self.basepath)
        data = response.json()
        self.assertEqual(data['count'], 2)
        self.assertEqual(len(data['results']), 2)

    def test_case_insensitive(self):
        """Case insensitive lookups should work"""
        self.assert_get(self.basejoin(self.object_one.name.upper()))

    def test_get_404_not_found(self):
        """"Getting a non-existing entry should return 404"""
        self.assert_get_and_404(self.basejoin('nonexisting'))

    def test_post_201_created(self):
        """"Posting a new should return 201 and location"""
        post_data = {'name': 'newname',
                     'description': 'my description'}
        response = self.assert_post(self.basepath, post_data)
        self.assert_get(response['Location'])
        self.assertEqual(response['Location'], self.basejoin(post_data['name']))

    def test_rename_204_ok(self):
        """Rename should return 204 ok"""
        response = self.assert_patch(self.basejoin(self.object_one.name),
                                     {'name': 'newname'})
        self.assertEqual(response['Location'], self.basejoin('newname'))

    def test_delete_204_ok(self):
        """Delete should return 204 ok"""
        self.assert_delete(self.basejoin(self.object_one.name))

    def test_patch_description_204_ok(self):
        """Patch descriptions should return 204 ok"""
        path = self.basejoin(self.object_one.name)
        self.assert_patch(path,
                          {'description': 'new d€scription'})
        data = self.assert_get(path).json()
        self.assertEqual(data['description'], 'new d€scription')

    def test_create_twice_same_name_409_conflict(self):
        post_data = {'name': 'test', 'description': 'desc'}
        self.assert_post(self.basepath, post_data)
        post_data = {'name': 'TEST', 'description': 'desc'}
        response = self.assert_post_and_409(self.basepath, post_data)
        
        error = response.json()
        self.assertEqual(error["type"], "client_error")
        self.assertIn("name 'test' already in use", error["errors"][0]["detail"])

    def test_rename_to_name_in_use_400_bad_request(self):
        """Rename to a name in use should return 400"""
        self.assert_patch_and_400(self.basejoin(self.object_one.name),
                                  {'name': self.object_two.name})

    def test_filter_200_ok(self):
        """Filtering should return 200"""
        response = self.assert_get(f"{self.basepath}?name={self.object_one.name}")
        self.assertEqual(response.json()['count'], 1)
        self.assertEqual(response.json()['results'][0]['name'], self.object_one.name)

        response = self.assert_get(f"{self.basepath}?id={self.object_one.id}")
        self.assertEqual(response.json()['count'], 1)
        self.assertEqual(response.json()['results'][0]['name'], self.object_one.name)

class HostPolicyAtomTestCase(HostPolicyRoleTestCase):
    """This class defines the test suite for api/hostpolicyroles"""

    basepath = '/api/v1/hostpolicy/atoms/'

    def setUp(self):
        """Define the test client and other test variables."""
        super().setUp()
        self.object_one, _ = HostPolicyAtom.objects.get_or_create(name='testatom1')
        self.object_two, _ = HostPolicyAtom.objects.get_or_create(name='testatom2')

    def test_create_with_date(self):
        post_data = {"name": "orange", "description": "Round and orange", "create_date": "2018-07-07"}
        self.assert_post('/api/v1/hostpolicy/atoms/', post_data)

    def test_get_atoms_200_ok(self):
        """Getting an existing entry should return 200"""
        self.assert_get('/api/v1/hostpolicy/atoms/testatom1')
        ret1 = self.assert_get('/api/v1/hostpolicy/atoms/?name=testatom1')
        self.assertEqual(ret1.json()['count'], 1)
        self.assertEqual(ret1.json()['results'][0]['name'], 'testatom1')

        ret2 = self.assert_get('/api/v1/hostpolicy/atoms/')
        self.assertEqual(ret2.json()['count'], 2)

    def test_get_atoms_filtered_200_ok(self):
        """Test filtering on atoms"""
        ret2 = self.assert_get('/api/v1/hostpolicy/atoms/?name=testatom2')
        self.assertEqual(ret2.json()['count'], 1)

        ret2 = self.assert_get('/api/v1/hostpolicy/atoms/?name=dontexist')
        self.assertEqual(ret2.json()['count'], 0)

        ret2 = self.assert_get('/api/v1/hostpolicy/atoms/?name__contains=testatom2')
        self.assertEqual(ret2.json()['count'], 1)

        ret2 = self.assert_get('/api/v1/hostpolicy/atoms/?name__regex=.*testatom2.*')
        self.assertEqual(ret2.json()['count'], 1)

        ret2 = self.assert_get(f'/api/v1/hostpolicy/atoms/?id={self.object_two.id}')
        self.assertEqual(ret2.json()['count'], 1)
        self.assertEqual(ret2.json()['results'][0]['name'], self.object_two.name)



class HostPolicyAdminRights(MregAPITestCase):
    """Test that all of the API for HostPolicy are available for the admin group
       HOSTPOLICYADMIN_GROUP and not only super users."""

    def setUp(self):
        """Create a client with groupadmin and not superuser access"""
        super().setUp()
        self.client = self.get_token_client(superuser=False)
        self.add_user_to_groups('HOSTPOLICYADMIN_GROUP')


class HostPolicyAdminUser(HostPolicyAtomTestCase,
                          HostPolicyRoleTestCase,
                          HostPolicyAdminRights):
    """Test atoms and roles as an admin user"""

    pass


class HostPolicyRoleAtoms(MregAPITestCase):
    """Tests of  atoms in roles """
    basepath = '/api/v1/hostpolicy/roles/'
    m2m_field = 'atoms'
    membercls = HostPolicyAtom
    member_display_name = "Atom"

    def baseurl(self, middle: str) -> str:
        return f"{self.basepath}{middle}/{self.m2m_field}/"

    def setUp(self):
        """Define the test client and other test variables."""
        super().setUp()
        self.role_one, _ = HostPolicyRole.objects.get_or_create(name='testrole1')
        self.target_one, _ = self.membercls.objects.get_or_create(name='member1')
        self.m2m_url = self.baseurl(self.role_one.name)

    def test_list_200_ok(self):
        response = self.assert_get(self.m2m_url)
        self.assertEqual(response.json()['results'], [])

    def test_add_to_m2m_field_201_ok(self):
        response = self.assert_post(self.m2m_url,
                                    {'name': self.target_one.name})
        self.assert_get(response['Location'])

    def test_add_twice_to_m2m_field_409_conflict(self):
        self.assert_post(self.m2m_url,
                         {'name': self.target_one.name})
        self.assert_post_and_409(self.m2m_url,
                                 {'name': self.target_one.name})

    def test_add_with_missing_name_400_forbidden(self):
        self.assert_post_and_400(self.m2m_url,
                                 {'name2': 'something'})

    def test_list_with_content_200_ok(self):
        self.test_add_to_m2m_field_201_ok()
        response = self.assert_get(self.m2m_url)
        self.assertEqual(response.json()['results'][0]['name'], self.target_one.name)

    def test_add_to_m2m_field_with_unknown_name_404_not_found(self):
        self.assert_post_and_404(self.m2m_url,
                                 {'name': 'cheese'})

    def test_remove_m2m_member_204_ok(self):
        ret = self.assert_post(self.m2m_url,
                               {'name': self.target_one.name})
        self.assert_delete(ret['Location'])
        # Make sure the m2m member itself is not deleted, just removed from m2m-relation.
        self.target_one.refresh_from_db()
        self.assertEqual(getattr(self.role_one, self.m2m_field).count(), 0)

    def test_remove_nonexistent_member_404_not_found(self):
        """Trying to remove a Host or Atom that does not exist raises a clear 404 error."""
        member_name = 'nonexistent_atom'
        response = self.assert_delete_and_404(self.m2m_url + member_name)
        detail = response.json()['errors'][0]['detail']
        self.assertIn(member_name, detail)
        self.assertEqual(detail, f"{self.member_display_name} '{member_name}' does not exist.")

    def test_remove_non_member_404_not_found(self):
        """Trying to remove a Host or Atom that is not a member of a role raises a clear 404 error."""
        response = self.assert_delete_and_404(self.m2m_url + self.target_one.name)
        detail = response.json()['errors'][0]['detail']
        self.assertIn(self.target_one.name, detail)
        self.assertIn(self.role_one.name, detail)
        self.assertEqual(detail, f"'{self.target_one.name}' is not a member of '{self.role_one.name}'.")


class HostPolicyRoleAtomsAsAdmin(HostPolicyRoleAtoms,
                                 HostPolicyAdminRights):
    pass


class HostPolicyRoleHosts(HostPolicyRoleAtoms):
    m2m_field = 'hosts'
    membercls = Host
    member_display_name = "Host"


class HostPolicyRoleHostsAsAdmin(HostPolicyRoleHosts,
                                 HostPolicyAdminRights):
    pass


class HostPolicyNoRights(MregAPITestCase):
    """Test that a user with no special rights can not create or alter host policies"""

    basepath = '/api/v1/hostpolicy/roles/'

    def setUp(self):
        self.client = self.get_token_client(superuser=False)
        self.role = HostPolicyRole.objects.create(name='role1')

    def test_can_not_create_or_delete_atom_or_role(self):
        post_data = {'name': 'test1'}
        self.assert_post_and_403('/hostpolicy/atoms/', post_data)
        HostPolicyAtom.objects.create(name='test1')
        self.assert_delete_and_403('/hostpolicy/atoms/test1')
        self.assert_post_and_403('/hostpolicy/roles/', post_data)
        HostPolicyRole.objects.create(name='test2')
        self.assert_delete_and_403('/hostpolicy/roles/test2')

    def test_can_not_alter_m2m_relations(self):
        def _test_m2m_relation(member, m2m_relation):
            path = self.basepath + self.role.name + f"/{m2m_relation}/"
            self.assert_post_and_403(path, {'name': member.name})
            getattr(self.role, m2m_relation).add(member)
            path += member.name
            self.assert_delete_and_403(path)

        _test_m2m_relation(HostPolicyAtom.objects.create(name='atom1'), 'atoms')
        _test_m2m_relation(Host.objects.create(name='host1.example.org'), 'hosts')

    def test_client_must_be_logged_in(self):
        HostPolicyRole.objects.create(name='test1')
        self.assert_get('/hostpolicy/roles/')
        self.assert_get('/hostpolicy/roles/test1')
        self.client.logout()
        self.assert_get_and_401('/hostpolicy/roles/')
        self.assert_get_and_401('/hostpolicy/roles/test1')

    def test_all_of_it_but_with_netgroupregex_permission(self):
        group = Group.objects.create(name='dummygroup')
        group.user_set.add(self.user)
        perm = NetGroupRegexPermission.objects.create(
            group='dummygroup', range='0.0.0.0/0', regex=r'.*\.example\.org')
        label = Label.objects.create(name="Safelabel")
        perm.labels.add(label)
        self.role.labels.add(label)
        self.test_can_not_create_or_delete_atom_or_role()
        self.test_can_not_alter_m2m_relations()
        self.test_client_must_be_logged_in()


class HostPolicyWithNetGroupRegexPermission(MregAPITestCase):
    """Test that a user with no admin rights BUT a matching network/group/regex permission
        can attach relevant roles to hosts"""

    basepath = '/api/v1/hostpolicy/roles/'

    def setUp(self):
        self.client = self.get_token_client(superuser=False)
        # Match the reviewed fixture role regardless of the test database sequence.
        self.role = HostPolicyRole.objects.create(id=1, name="role1")
        self.safelabel = Label.objects.create(name="Safelabel")
        self.role.labels.add(self.safelabel)
        group = Group.objects.create(name='dummygroup')
        group.user_set.add(self.user)
        self.perm = NetGroupRegexPermission.objects.create(
            group='dummygroup', range='11.22.33.0/24', regex=r'.*\.example\.org')
        self.perm.labels.add(self.safelabel)
        self.host = Host.objects.create(name='host1.example.org')
        Ipaddress.objects.create(host=self.host, ipaddress='11.22.33.44')

    def test_add_host_to_role_and_remove_it(self):
        post_data = {'name': self.host.name}
        url = self.basepath + self.role.name + '/hosts/'
        self.assert_post(url, post_data)
        # trying to add it again should result in a 409 conflict
        self.assert_post_and_409(url, post_data)
        # remove the host from the role
        url = self.basepath + self.role.name + '/hosts/' + self.host.name
        self.assert_delete(url)
        # trying to remove it again should result in a 404 not found
        self.assert_delete_and_404(url)

    def test_add_host_if_label_doesnt_match(self):
        label2 = Label.objects.create(name="Unsafelabel")
        self.role.labels.add(label2)
        self.role.labels.remove(self.safelabel)
        post_data = {'name': self.host.name}
        url = self.basepath + self.role.name + '/hosts/'
        self.assert_post_and_403(url, post_data)
        self.role.labels.clear()
        self.assert_post_and_403(url, post_data)

    def test_add_host_if_there_are_no_labels(self):
        # If the role has no label, the user shouldn't be permitted to add the host to it
        self.role.labels.remove(self.safelabel)
        post_data = {'name': self.host.name}
        url = self.basepath + self.role.name + '/hosts/'
        self.assert_post_and_403(url, post_data)
        # Also try this if the permission doesn't have any labels either
        self.perm.labels.remove(self.safelabel)
        self.assert_post_and_403(url, post_data)
        # The grant has no labels, even when the role includes its former label.
        # Keep the live role distinct from the still-published single-label binding.
        self.role.labels.add(self.safelabel, Label.objects.create(name="extra"))
        self.assert_post_and_403(url, post_data)

    def test_add_host_if_user_not_in_group(self):
        self.user.groups.clear()
        post_data = {'name': self.host.name}
        url = self.basepath + self.role.name + '/hosts/'
        self.assert_post_and_403(url, post_data)

    def test_with_host_that_doesnt_match_perm(self):
        host2 = Host.objects.create(name='host2.otherdomain.org')
        Ipaddress.objects.create(host=host2, ipaddress='55.66.77.88')
        post_data = {'name': host2.name}
        url = self.basepath + self.role.name + '/hosts/'
        self.assert_post_and_403(url, post_data)
