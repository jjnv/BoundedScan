import unittest
from unittest.mock import patch

from fastapi.testclient import TestClient

from app.auth import bootstrap_admin
from app.campaigns import Endpoint, RawFinding, initialize_campaign_stages, normalize_findings, probe_targets
from app.config import settings
from app.main import app
from app.scanner import HttpObservation
from app.schemas import Scope
from app.store import store
from app.tooling import SafeToolRunner, ToolResult
from app.v1_schemas import Campaign, CampaignProfile, CampaignState, StageState


class V1PlatformTests(unittest.TestCase):
    def setUp(self) -> None:
        settings.auth_enabled = False
        settings.demo_mode = False
        store.reset()

    def tearDown(self) -> None:
        settings.auth_enabled = False
        settings.demo_mode = False
        store.reset()

    def test_v1_paginates_persisted_scopes(self) -> None:
        client = TestClient(app)
        response = client.post(
            "/api/v1/scopes",
            json={
                "name": "Staging",
                "owner": "security@example.com",
                "approved_by": "ciso@example.com",
                "approval_ref": "GRC-1",
                "targets": [{"kind": "domain", "value": "example.com"}],
            },
        )

        self.assertEqual(response.status_code, 201)
        listing = client.get("/api/v1/scopes?page=1&page_size=10")
        self.assertEqual(listing.status_code, 200)
        self.assertEqual(listing.json()["total"], 1)
        self.assertEqual(listing.json()["items"][0]["name"], "Staging")

    def test_openapi_marks_legacy_aliases_as_deprecated(self) -> None:
        specification = TestClient(app).get("/openapi.json").json()

        self.assertTrue(specification["paths"]["/scopes"]["post"]["deprecated"])
        self.assertFalse(specification["paths"]["/api/v1/scopes"]["post"].get("deprecated", False))

    def test_authentication_and_csrf_protect_mutations(self) -> None:
        settings.auth_enabled = True
        settings.bootstrap_admin_password = "a-strong-bootstrap-password"
        bootstrap_admin()
        client = TestClient(app)

        login = client.post(
            "/api/v1/auth/login",
            json={"email": settings.bootstrap_admin_email, "password": settings.bootstrap_admin_password},
        )
        self.assertEqual(login.status_code, 200)
        csrf = login.json()["csrf_token"]
        payload = {
            "name": "Authorized",
            "owner": "security@example.com",
            "approved_by": "ciso@example.com",
            "approval_ref": "GRC-2",
            "targets": [{"kind": "domain", "value": "example.com"}],
        }

        preflight = client.options(
            "/api/v1/scopes",
            headers={
                "Origin": "http://localhost:5173",
                "Access-Control-Request-Method": "POST",
                "Access-Control-Request-Headers": "content-type,x-csrf-token",
            },
        )
        self.assertEqual(preflight.status_code, 200)
        self.assertEqual(client.post("/api/v1/scopes", json=payload).status_code, 403)
        self.assertEqual(client.post("/api/v1/scopes", json=payload, headers={"X-CSRF-Token": csrf}).status_code, 201)

    def test_campaign_plan_blocks_aggressive_production_profile(self) -> None:
        client = TestClient(app)
        scope_response = client.post(
            "/api/v1/scopes",
            json={
                "name": "Production",
                "owner": "security@example.com",
                "approved_by": "ciso@example.com",
                "approval_ref": "GRC-3",
                "targets": [{"kind": "domain", "value": "example.com"}],
            },
        )
        scope_id = scope_response.json()["id"]

        plan = client.post(
            "/api/v1/campaigns/plan",
            json={
                "name": "Blocked campaign",
                "scope_id": scope_id,
                "targets": ["example.com"],
                "profile": "pentest_lab_aggressive",
                "environment": "production",
            },
        )

        self.assertEqual(plan.status_code, 200)
        self.assertFalse(plan.json()["executable"])
        self.assertTrue(any("producción" in warning for warning in plan.json()["warnings"]))

    def test_demo_seed_uses_exact_internal_origins(self) -> None:
        settings.demo_mode = True
        response = TestClient(app).post("/api/v1/demo/reset")

        self.assertEqual(response.status_code, 200)
        self.assertEqual(
            response.json()["targets"],
            ["http://demo-web:8080", "http://juice-shop:3000"],
        )

    def test_demo_seed_supports_loopback_fixture(self) -> None:
        settings.demo_mode = True
        with patch.object(settings, "demo_targets", "http://127.0.0.1:8082"):
            response = TestClient(app).post("/api/v1/demo/reset")

        scope = store.scopes[next(iter(store.scopes))]
        self.assertEqual(response.json()["targets"], ["http://127.0.0.1:8082"])
        self.assertEqual(scope.targets[0].kind, "cidr")
        self.assertEqual(scope.targets[0].value, "127.0.0.1/32")

    def test_rerun_resets_live_counters_without_deleting_history(self) -> None:
        scope = Scope(
            name="Lab",
            owner="security@example.com",
            approved_by="ciso@example.com",
            approval_ref="LAB-RERUN-1",
            targets=[{"kind": "domain", "value": "demo-web"}],
        )
        store.scopes[scope.id] = scope
        campaign = Campaign(
            name="Rerun",
            scope_id=scope.id,
            targets=["http://demo-web:8080"],
            profile=CampaignProfile.web_deep_non_destructive,
            environment="lab",
            state=CampaignState.completed,
            progress=100,
            endpoints_discovered=2,
            findings_created=35,
        )
        store.campaigns[campaign.id] = campaign
        initialize_campaign_stages(campaign)
        for stage in store.campaign_stages.values():
            stage.state = StageState.completed
            stage.item_count = 7
            stage.message = "Previous run"
            store.campaign_stages[stage.id] = stage

        with patch("app.v1.dispatch_campaign", return_value="task-1"):
            response = TestClient(app).post(f"/api/v1/campaigns/{campaign.id}/run")

        self.assertEqual(response.status_code, 202)
        queued = store.campaigns[campaign.id]
        self.assertEqual(queued.state, CampaignState.queued)
        self.assertEqual((queued.progress, queued.endpoints_discovered, queued.findings_created), (0, 0, 0))
        stages = [stage for stage in store.campaign_stages.values() if stage.campaign_id == campaign.id]
        self.assertTrue(all(stage.state == StageState.pending and stage.item_count == 0 for stage in stages))

    def test_findings_are_deduplicated_and_occurrences_are_preserved(self) -> None:
        scope = Scope(
            name="Lab",
            owner="security@example.com",
            approved_by="ciso@example.com",
            approval_ref="LAB-1",
            targets=[{"kind": "domain", "value": "demo-web"}],
        )
        store.scopes[scope.id] = scope
        campaign = Campaign(
            name="Demo",
            scope_id=scope.id,
            targets=["demo-web"],
            profile=CampaignProfile.web_deep_non_destructive,
            environment="lab",
        )
        store.campaigns[campaign.id] = campaign
        endpoint = Endpoint(url="http://demo-web:8080", host="demo-web", port=8080, scheme="http", status_code=200)
        raw = RawFinding(
            rule_id="web.debug",
            title="Debug route",
            description="Debug route reachable",
            endpoint="http://demo-web:8080/debug",
            host="demo-web",
            severity="medium",
            evidence="HEAD /debug status=200",
            recommendation="Disable debug route",
        )

        first_created, _ = normalize_findings(campaign, [endpoint], [raw])
        second_created, _ = normalize_findings(campaign, [endpoint], [raw])

        findings = store.findings.values()
        self.assertEqual(first_created, 1)
        self.assertEqual(second_created, 0)
        self.assertEqual(len(findings), 1)
        self.assertEqual(findings[0].occurrence_count, 2)
        self.assertEqual(len(store.finding_occurrences.values()), 2)

    def test_explicit_url_only_probes_its_authorized_scheme_and_port(self) -> None:
        campaign = Campaign(
            name="Exact origin",
            scope_id=Scope(
                name="Loopback",
                owner="security@example.com",
                approved_by="ciso@example.com",
                approval_ref="LAB-PORT-1",
                targets=[{"kind": "cidr", "value": "127.0.0.1/32"}],
            ).id,
            targets=["http://127.0.0.1:8080"],
            profile=CampaignProfile.web_deep_non_destructive,
            environment="lab",
        )
        unavailable = ToolResult("httpx", False, 127, "", "not installed")
        observation = HttpObservation(
            target="127.0.0.1",
            port=8080,
            scheme="http",
            status_code=200,
            headers={"server": "fixture"},
        )

        with (
            patch("app.campaigns.probe_endpoints", return_value=([], unavailable)),
            patch("app.campaigns.probe_http", return_value=observation) as direct_probe,
            patch("app.campaigns.run_scan") as broad_scan,
        ):
            endpoints, _ = probe_targets(campaign, ["127.0.0.1"], SafeToolRunner())

        direct_probe.assert_called_once_with("127.0.0.1", 8080, "http")
        broad_scan.assert_not_called()
        self.assertEqual([(item.scheme, item.port) for item in endpoints], [("http", 8080)])


if __name__ == "__main__":
    unittest.main()
