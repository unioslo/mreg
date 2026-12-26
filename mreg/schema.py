"""Authentication extensions for the generated OpenAPI document."""

from drf_spectacular.extensions import OpenApiAuthenticationExtension
from drf_spectacular.openapi import AutoSchema


class MregAutoSchema(AutoSchema):
    """Describe MREG's common write responses without changing operation IDs."""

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
        return operation


class KeycloakBearerScheme(OpenApiAuthenticationExtension):
    target_class = "mreg.authentication.KeycloakBearerAuthentication"
    name = "keycloakBearer"
    priority = 1

    def get_security_definition(self, auto_schema: AutoSchema) -> dict[str, str]:
        return {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"}
