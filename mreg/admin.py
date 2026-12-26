from django.contrib import admin
from django.contrib.auth.admin import UserAdmin
from django.template.response import TemplateResponse
from rest_framework.authtoken.models import Token, TokenProxy

from mreg.models.auth import User
from mreg.models.base import ExpiringToken

admin.site.site_header = "MREG administration"
admin.site.site_title = "MREG"
admin.site.unregister(TokenProxy)


def _token(user):
    return getattr(getattr(user, "auth_token", None), "expiringtoken", None)


@admin.register(User)
class MregUserAdmin(UserAdmin):
    list_display = ("username", "token_status", "token_expiry", "token_last_used", "is_staff", "email", "first_name", "last_name")

    class Media:
        css = {"all": ("mreg/user-admin.css",)}

    list_select_related = ("auth_token__expiringtoken",)
    actions = ("revoke_tokens",)

    @admin.display(description="Last token use", ordering="auth_token__expiringtoken__last_used")
    def token_last_used(self, user):
        return getattr(_token(user), "last_used", None)

    @admin.display(description="Token expiry")
    def token_expiry(self, user):
        return getattr(_token(user), "expire_at", None)

    @admin.display(description="Token status")
    def token_status(self, user):
        token = _token(user)
        if token is None:
            return "No token"
        return "Expired" if token.is_expired else "Active"

    def get_deleted_objects(self, objs, request):
        items, counts, permissions, protected = super().get_deleted_objects(objs, request)
        # The admin formats unregistered related objects as "<model>: <str(obj)>".
        # DRF's base Token string is the credential, including for expired tokens.
        keys = set(Token.objects.filter(user__in=objs).values_list("pk", flat=True))

        def redact(labels):
            for index, label in enumerate(labels):
                if isinstance(label, list):
                    redact(label)
                elif str(label).rpartition(": ")[2] in keys:
                    labels[index] = "Local API token"

        redact(items)
        redact(protected)
        return items, counts, permissions, protected

    def has_revoke_permission(self, request):
        return request.user.has_perm("mreg.delete_expiringtoken")

    @admin.action(permissions=["revoke"], description="Revoke local tokens for selected users")
    def revoke_tokens(self, request, queryset):
        if request.POST.get("confirm"):
            _, counts = ExpiringToken.objects.filter(user__in=queryset).delete()
            self.message_user(request, f"Local tokens revoked: {counts.get(ExpiringToken._meta.label, 0)}")
            return None
        return TemplateResponse(request, "admin/revoke_tokens.html", {
            **self.admin_site.each_context(request),
            "title": "Revoke local tokens?",
            "users": queryset,
        })
