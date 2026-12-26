from django.contrib import admin
from django.test import TestCase
from django.urls import reverse
from rest_framework.authtoken.models import TokenProxy

from mreg.models.auth import User
from mreg.models.base import ExpiringToken


class TokenAdminTests(TestCase):
    def test_confirm_revoke_without_disclosing_keys(self):
        staff = User.objects.create_superuser(username="staff")
        account = User.objects.create_user(username="target")
        token = ExpiringToken.objects.create(user=account)
        self.client.force_login(staff)
        self.assertFalse(admin.site.is_registered(TokenProxy))
        self.assertFalse(admin.site.is_registered(ExpiringToken))
        path = reverse("admin:mreg_user_changelist")
        listing = self.client.get(path)
        self.assertContains(listing, "Token expiry")
        self.assertContains(listing, "Active")
        self.assertNotContains(listing, token.key)
        single = self.client.get(reverse("admin:mreg_user_delete", args=[account.pk]))
        bulk = self.client.post(path, {"action": "delete_selected", "_selected_action": account.pk})
        for preview in (single, bulk):
            self.assertContains(preview, "Local API token")
            self.assertNotContains(preview, token.key)
        data = {"action": "revoke_tokens", "_selected_action": account.pk}
        confirm = self.client.post(path, data)
        self.assertContains(confirm, "target")
        self.assertNotContains(confirm, token.key)
        self.assertTrue(ExpiringToken.objects.exists())
        self.assertRedirects(self.client.post(path, dict(data, confirm="yes")), path)
        self.assertFalse(ExpiringToken.objects.exists())

    def test_revocation_requires_token_delete_permission(self):
        from django.test import RequestFactory

        request = RequestFactory().get("/")
        request.user = User.objects.create_user(username="limited", is_staff=True)
        self.assertNotIn("revoke_tokens", admin.site.get_model_admin(User).get_actions(request))
