from __future__ import annotations

import importlib.util
from pathlib import Path

from fastapi.testclient import TestClient


DEMO_APP_PATH = Path(__file__).resolve().parents[3] / "services" / "demo-web" / "app.py"
ROOT = DEMO_APP_PATH.parents[2]
SPEC = importlib.util.spec_from_file_location("boundedscan_demo_web", DEMO_APP_PATH)
assert SPEC is not None and SPEC.loader is not None
demo_web = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(demo_web)
client = TestClient(demo_web.app)


def setup_function() -> None:
    demo_web.DEMO_PROFILE["email"] = "analyst@boundedscan-lab.local"


def test_home_labels_the_fixture_and_links_vulnerabilities() -> None:
    response = client.get("/")

    assert response.status_code == 200
    assert "Laboratorio deliberadamente vulnerable" in response.text
    assert 'href="/search?q=BOUNDEDSCAN_XSS_MARKER"' in response.text
    assert 'href="/profile"' in response.text
    assert 'href="/invoices"' in response.text


def test_search_reflects_html_in_the_isolated_xss_fixture() -> None:
    marker = '<img src=x onerror="alert(1)">'

    response = client.get("/search", params={"q": marker})

    assert response.status_code == 200
    assert marker in response.text
    assert response.headers["X-Demo-Vulnerability"] == "reflected-xss"


def test_profile_update_accepts_cross_origin_post_without_csrf_token() -> None:
    profile = client.get("/profile")
    form_tag = profile.text.lower().split("<form", 1)[1].split(">", 1)[0]
    assert 'name="csrf' not in form_tag
    assert "csrf_token" not in form_tag

    response = client.post(
        "/profile/email",
        content="email=changed%40example.test",
        headers={"Content-Type": "application/x-www-form-urlencoded", "Origin": "http://attacker.invalid"},
    )

    assert response.status_code == 200
    assert demo_web.DEMO_PROFILE["email"] == "changed@example.test"
    assert response.headers["X-Demo-Vulnerability"] == "csrf"


def test_invoice_is_exposed_without_authentication_or_ownership_check() -> None:
    response = client.get("/api/invoices/1001")

    assert response.status_code == 200
    assert response.json()["customer_email"] == "alpha@example.test"
    assert response.headers["X-Demo-Vulnerability"] == "idor"


def test_demo_detection_templates_are_allowlisted_and_read_only() -> None:
    policy = (ROOT / "packages" / "scanner-adapters" / "template-policy.yml").read_text(encoding="utf-8")
    templates = {
        "boundedscan-reflected-xss-demo": "reflected-xss-demo.yaml",
        "boundedscan-csrf-form-demo": "csrf-form-demo.yaml",
        "boundedscan-idor-demo": "idor-demo.yaml",
    }

    for template_id, filename in templates.items():
        template = (ROOT / "packages" / "scanner-adapters" / "nuclei-templates" / filename).read_text(encoding="utf-8")
        assert f"  - {template_id}" in policy
        assert "  - method: GET" in template
        assert "method: POST" not in template
