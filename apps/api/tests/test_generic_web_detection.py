from __future__ import annotations

from urllib.parse import parse_qs, urlsplit
from uuid import uuid4
from unittest.mock import patch

from app.campaigns import (
    NetworkBudget,
    _csrf_form_findings,
    _idor_findings,
    _object_reference,
    _xss_canary_findings,
    differential_credentials_error,
)
from app.v1_schemas import Campaign, CredentialProfile


def campaign(**overrides) -> Campaign:
    values = {
        "name": "Generic web checks",
        "scope_id": uuid4(),
        "targets": ["https://app.example.test"],
        "environment": "staging",
    }
    values.update(overrides)
    return Campaign(**values)


def test_xss_detector_uses_an_inert_html_canary_and_detects_raw_reflection() -> None:
    target = campaign()

    def reflected(url, *_args, **_kwargs):
        marker = parse_qs(urlsplit(url).query)["q"][0]
        return 200, {"content-type": "text/html"}, f"<html>{marker}</html>".encode()

    with (
        patch("app.campaigns.campaign_is_cancelled", return_value=False),
        patch("app.campaigns.safe_http_request", side_effect=reflected),
    ):
        findings = _xss_canary_findings(target, ["https://app.example.test/search?q=hello"], NetworkBudget(20, 20))

    assert [item.rule_id for item in findings] == ["web.xss.reflected_html_canary"]
    assert "raw_html_canary_reflected=true" in findings[0].evidence
    assert "javascript" not in findings[0].evidence.lower()


def test_csrf_detector_only_analyzes_state_changing_forms_and_never_submits() -> None:
    body = b'<form method="post" action="/profile/email"><input name="email"></form>'
    samples = {
        "https://app.example.test/profile": (
            200,
            {"content-type": "text/html", "set-cookie": "session=fake"},
            body,
        )
    }

    findings = _csrf_form_findings(campaign(), samples)

    assert [item.rule_id for item in findings] == ["web.csrf.missing_form_token"]
    assert "method=POST" in findings[0].evidence
    assert "token_field_observed=false" in findings[0].evidence


def test_csrf_detector_ignores_form_with_recognized_token() -> None:
    body = b'<form method="post" action="/profile"><input name="csrf_token"></form>'
    samples = {"https://app.example.test/profile": (200, {"content-type": "text/html"}, body)}

    assert _csrf_form_findings(campaign(), samples) == []


def test_idor_candidate_is_low_confidence_without_two_identities() -> None:
    url = "https://app.example.test/api/invoices/1001"
    samples = {url: (200, {"content-type": "application/json"}, b'{"id":1001}')}

    findings = _idor_findings(campaign(), samples, NetworkBudget(20, 20))

    assert _object_reference(url) == "path-segment:3"
    assert [item.rule_id for item in findings] == ["web.idor.object_reference_candidate"]
    assert findings[0].confidence == 0.35


def test_idor_detector_compares_two_distinct_credentials_without_changing_object_id() -> None:
    primary_id = uuid4()
    comparison_id = uuid4()
    target = campaign(
        credential_profile_id=primary_id,
        comparison_credential_profile_id=comparison_id,
    )
    profile = CredentialProfile(
        name="Identity",
        allowed_host="app.example.test",
        kind="header",
        header_name="Authorization",
        encrypted_secret="test-only",
    )
    url = "https://app.example.test/api/invoices/1001"
    body = b'{"id":1001,"owner":"alpha"}'
    samples = {url: (200, {"content-type": "application/json"}, body)}

    with (
        patch("app.campaigns._credential_profile", return_value=profile),
        patch("app.campaigns.safe_http_request", return_value=(200, {"content-type": "application/json"}, body)) as request,
    ):
        findings = _idor_findings(target, samples, NetworkBudget(20, 20))

    assert [item.rule_id for item in findings] == ["web.idor.cross_identity_same_object"]
    assert request.call_args.args[0] == url
    assert request.call_args.kwargs["credential_profile_id"] == comparison_id


def test_comparison_credential_must_differ_from_primary() -> None:
    profile_id = uuid4()
    target = campaign(credential_profile_id=profile_id, comparison_credential_profile_id=profile_id)

    assert differential_credentials_error(target) == "primary and comparison credentials must be different"
