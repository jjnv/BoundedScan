import unittest
from unittest.mock import patch

from fastapi import HTTPException, Response
from fastapi.testclient import TestClient

from app.auth import AuthContext, set_session_cookie
from app.config import Settings, settings
from app.main import app
from app.store import store
from app.v1 import delete_credential_profile
from app.v1_schemas import CredentialProfile, User, UserRole


class ReleaseReadinessTests(unittest.TestCase):
    def setUp(self) -> None:
        settings.auth_enabled = False
        settings.demo_mode = False
        store.reset()

    def tearDown(self) -> None:
        settings.auth_enabled = False
        settings.demo_mode = False
        settings.cookie_secure = False
        store.reset()

    def test_metadata_exposes_release_and_demo_state(self) -> None:
        settings.demo_mode = True

        response = TestClient(app).get("/api/v1/meta")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json(),
            {"name": "BoundedScan", "version": "0.1.0", "demo_enabled": True},
        )

    def test_runtime_validation_rejects_example_secrets(self) -> None:
        unsafe = Settings(
            _env_file=None,
            auth_enabled=True,
            demo_mode=False,
            bootstrap_admin_password="change-me-before-use",
            master_key="replace-with-a-random-secret-before-use",
            database_url="postgresql+psycopg://boundedscan:change-me@postgres/boundedscan",
            broker_url="amqp://boundedscan:change-me@rabbitmq//",
        )

        with self.assertRaisesRegex(RuntimeError, "Unsafe runtime configuration"):
            unsafe.validate_runtime()

    def test_runtime_validation_allows_demo_and_safe_configuration(self) -> None:
        Settings(_env_file=None, auth_enabled=True, demo_mode=True).validate_runtime()
        Settings(
            _env_file=None,
            auth_enabled=True,
            demo_mode=False,
            bootstrap_admin_password="a-long-unique-administrator-password",
            master_key="a-long-random-master-key",
            database_url="postgresql+psycopg://boundedscan:unique-db-password@postgres/boundedscan",
            broker_url="amqp://boundedscan:unique-broker-password@rabbitmq//",
        ).validate_runtime()

    def test_default_ollama_model_is_the_public_bootstrap_model(self) -> None:
        configured = Settings(_env_file=None)

        self.assertEqual(configured.ollama_model, "llama3.2:3b")

    def test_secure_cookie_setting_is_applied(self) -> None:
        response = Response()
        with patch.object(settings, "cookie_secure", True):
            set_session_cookie(response, "session-token")

        self.assertIn("Secure", response.headers["set-cookie"])
        self.assertIn("HttpOnly", response.headers["set-cookie"])
        self.assertIn("SameSite=lax", response.headers["set-cookie"])

    def test_credential_can_be_revoked_and_is_audited(self) -> None:
        client = TestClient(app)
        scope = client.post(
            "/api/v1/scopes",
            json={
                "name": "Authorized lab",
                "owner": "security@example.com",
                "approved_by": "ciso@example.com",
                "approval_ref": "LAB-CREDENTIAL-1",
                "targets": [{"kind": "domain", "value": "example.com"}],
            },
        )
        self.assertEqual(scope.status_code, 201)
        created = client.post(
            "/api/v1/credentials",
            json={
                "name": "Lab session",
                "allowed_host": "example.com",
                "kind": "header",
                "header_name": "Authorization",
                "secret_value": "Bearer test-only-token",
            },
        )
        self.assertEqual(created.status_code, 201)

        deleted = client.delete(f"/api/v1/credentials/{created.json()['id']}")

        self.assertEqual(deleted.status_code, 204)
        self.assertEqual(client.get("/api/v1/credentials").json(), [])
        self.assertTrue(any(event.action == "credential.revoked" for event in store.audit_events))

    def test_operator_cannot_revoke_another_users_credential(self) -> None:
        owner = User(email="owner@example.com", display_name="Owner", role=UserRole.operator, password_hash="hash")
        other = User(email="other@example.com", display_name="Other", role=UserRole.operator, password_hash="hash")
        profile = CredentialProfile(
            name="Owned profile",
            allowed_host="example.com",
            kind="cookie",
            encrypted_secret="encrypted",
            created_by=owner.id,
        )
        store.credential_profiles[profile.id] = profile

        with self.assertRaises(HTTPException) as raised:
            delete_credential_profile(profile.id, AuthContext(user=other, session=None))

        self.assertEqual(raised.exception.status_code, 403)
        self.assertIsNotNone(store.credential_profiles.get(profile.id))


if __name__ == "__main__":
    unittest.main()
