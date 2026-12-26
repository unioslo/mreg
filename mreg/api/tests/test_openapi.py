from unittest.mock import patch

from django.test import SimpleTestCase, override_settings

from drf_spectacular.generators import SchemaGenerator
from rest_framework.views import APIView

from mreg.authentication import ExpiringTokenAuthentication, KeycloakBearerAuthentication


class OpenAPISchemaTest(SimpleTestCase):
    @classmethod
    def setUpClass(cls):
        super().setUpClass()
        cls.schema = SchemaGenerator().get_schema(request=None, public=True)

    def test_public_endpoints_do_not_require_authentication(self):
        paths = self.schema["paths"]

        self.assertEqual(paths["/api/token-auth/"]["post"].get("security", []), [])
        self.assertEqual(paths["/api/meta/metrics"]["get"].get("security", []), [])

    def test_user_info_documents_username_query_parameter(self):
        operation = self.schema["paths"]["/api/meta/user"]["get"]
        username = next(
            parameter
            for parameter in operation.get("parameters", [])
            if parameter["name"] == "username"
        )

        self.assertEqual(username["in"], "query")
        self.assertFalse(username.get("required", False))
        self.assertEqual(username["schema"], {"type": "string"})

    def test_host_list_documents_ip_range_and_name_in_filters(self):
        operation = self.schema["paths"]["/api/v1/hosts/"]["get"]
        parameters = {parameter["name"]: parameter for parameter in operation["parameters"]}
        self.assertNotIn("network", parameters)
        self.assertEqual(parameters["ip_range"]["schema"], {"type": "string"})
        self.assertIn("CIDR", parameters["ip_range"]["description"])
        self.assertIn("registered network", operation["description"])
        self.assertEqual(parameters["name__in"]["schema"]["type"], "array")
        self.assertEqual(parameters["name__in"]["schema"]["items"]["type"], "string")
        self.assertFalse(parameters["name__in"]["explode"])
        self.assertIn("page", parameters)
        self.assertIn("page_size", parameters)

    def test_host_filter_examples_only_appear_on_get(self):
        hosts = self.schema["paths"]["/api/v1/hosts/"]
        for name in ("ip_range", "name__in"):
            example = f"GET /api/v1/hosts/?{name}="
            self.assertIn(example, hosts["get"]["description"])
            self.assertNotIn(example, hosts["post"]["description"])

    @override_settings(MREG_OIDC_ENABLED=True)
    def test_keycloak_and_local_tokens_are_documented_as_alternatives(self) -> None:
        with patch.object(APIView, "authentication_classes", (ExpiringTokenAuthentication, KeycloakBearerAuthentication)):
            schema = SchemaGenerator().get_schema(request=None, public=True)
        self.assertEqual(
            schema["components"]["securitySchemes"]["keycloakBearer"],
            {"type": "http", "scheme": "bearer", "bearerFormat": "JWT"},
        )
        operation = schema["paths"]["/api/meta/user"]["get"]
        self.assertIn({"keycloakBearer": []}, operation["security"])
        self.assertIn({"tokenAuth": []}, operation["security"])
        logout = schema["paths"]["/api/token-logout/"]["post"]
        self.assertEqual(logout["security"], [{"tokenAuth": []}])
        self.assertEqual(schema["paths"]["/api/token-auth/"]["post"].get("security", []), [])

    def test_default_schema_has_no_keycloak_scheme(self) -> None:
        self.assertNotIn("keycloakBearer", self.schema["components"]["securitySchemes"])

    def test_method_and_status_contracts(self):
        paths = self.schema["paths"]
        for path, methods in paths.items():
            policy = path in {
                "/api/v1/networkpolicies/{id}", "/api/v1/networkpolicyattributes/{id}",
                "/api/v1/networks/{network}/communities/{cpk}",
            }
            self.assertEqual("put" in methods, policy, path)
            if "patch" in methods:
                responses = methods["patch"]["responses"]
                if policy:
                    self.assertIn("200", responses)
                else:
                    self.assertNotIn("200", responses)
                    self.assertIn("Location", responses["204"]["headers"])
                    self.assertNotIn("content", responses["204"])
        for path in ("/api/v1/bacnet/ids/{id}", "/api/v1/hostgroups/{name}/hosts/{host}"):
            self.assertEqual(set(paths[path]), {"get", "delete"})

    def test_write_inputs(self):
        paths = self.schema["paths"]
        schemas = self.schema["components"]["schemas"]

        def fields(path, method):
            body = paths["/api/v1/" + path][method]["requestBody"]
            ref = body["content"]["application/json"]["schema"]["$ref"]
            return set(schemas[ref.split("/")[-1]]["properties"])

        create = fields("hosts/", "post")
        update = fields("hosts/{name}", "patch")
        self.assertIn("contacts", update)
        self.assertEqual(create - update, {"network", "network_community", "ipaddress", "allocation_method"})
        self.assertEqual(fields("hosts/{name}/contacts/", "delete"), {"emails"})
        path = "networks/{network}/communities/{cpk}/hosts/"
        self.assertEqual(fields(path, "post"), {"id", "ipaddress"})
        self.assertEqual(fields(path + "{hostpk}", "delete"), {"ipaddress"})

    def test_navigation_and_examples(self):
        paths = self.schema["paths"]
        listing = paths["/api/v1/hosts/"]["get"]
        self.assertEqual(listing["tags"], ["Hosts"])
        self.assertEqual(listing["summary"], "List hosts")
        self.assertEqual(listing["parameters"][0]["name"], "ip_range")
        self.assertGreater(len(listing["parameters"]), 200)
        for actions in paths.values():
            for operation in actions.values():
                self.assertTrue(operation["summary"])
                self.assertNotIn("A view mixin", operation.get("description", ""))

    def test_documentation_uses_local_assets(self):
        for path in ("/docs/", "/docs/redoc/"):
            response = self.client.get(path)
            self.assertContains(response, "/static/mreg/docs.css")
            self.assertNotContains(response, "fonts.googleapis.com")
