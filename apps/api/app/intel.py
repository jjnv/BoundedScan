from __future__ import annotations

import json
import re
from datetime import timedelta
from pathlib import Path
from urllib.parse import urlencode
from urllib.request import Request, urlopen

from app.config import settings
from app.risk import calculate_risk
from app.store import store
from app.timeutils import utcnow
from app.v1_schemas import IntelligenceRecord


NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
EPSS_URL = "https://api.first.org/data/v1/epss"
CISA_KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
CVE_PATTERN = re.compile(r"CVE-\d{4}-\d{4,7}", re.IGNORECASE)


def _get_json(url: str, timeout: int = 15) -> dict:
    request = Request(url, headers={"User-Agent": "BoundedScan/1.0 defensive-intelligence"})
    with urlopen(request, timeout=timeout) as response:
        value = json.loads(response.read().decode("utf-8"))
    return value if isinstance(value, dict) else {}


def _fixture_records() -> dict[str, dict]:
    fixture = Path(__file__).resolve().parents[3] / "data" / "intel-fixtures.json"
    if not fixture.exists():
        return {}
    data = json.loads(fixture.read_text(encoding="utf-8"))
    return data if isinstance(data, dict) else {}


def cves_in_findings() -> set[str]:
    cves: set[str] = set()
    for finding in store.findings.values():
        text = f"{finding.rule_id} {finding.title} {finding.description}"
        cves.update(match.upper() for match in CVE_PATTERN.findall(text))
    return cves


def fetch_cve(cve: str, kev_ids: set[str]) -> IntelligenceRecord:
    fixture = _fixture_records().get(cve)
    if fixture:
        payload = fixture
    elif settings.intel_offline:
        payload = {"cve": cve, "offline": True, "cvss": None, "epss": 0.0, "kev": False}
    else:
        nvd = _get_json(f"{NVD_URL}?{urlencode({'cveId': cve})}")
        epss = _get_json(f"{EPSS_URL}?{urlencode({'cve': cve})}")
        vulnerabilities = nvd.get("vulnerabilities") or []
        cve_data = vulnerabilities[0].get("cve", {}) if vulnerabilities else {}
        metrics = cve_data.get("metrics", {})
        metric_groups = metrics.get("cvssMetricV31") or metrics.get("cvssMetricV30") or []
        cvss = metric_groups[0].get("cvssData", {}).get("baseScore") if metric_groups else None
        epss_data = epss.get("data") or []
        payload = {
            "cve": cve,
            "cvss": cvss,
            "epss": float(epss_data[0].get("epss", 0)) if epss_data else 0.0,
            "epss_percentile": float(epss_data[0].get("percentile", 0)) if epss_data else 0.0,
            "kev": cve in kev_ids or bool(cve_data.get("cisaExploitAdd")),
            "description": next((item.get("value") for item in cve_data.get("descriptions", []) if item.get("lang") == "en"), ""),
            "published": cve_data.get("published"),
            "last_modified": cve_data.get("lastModified"),
        }
    return IntelligenceRecord(
        id=cve,
        source="NVD+FIRST+KEV" if not payload.get("offline") else "offline",
        payload=payload,
        expires_at=utcnow() + timedelta(hours=24),
    )


def sync_intelligence() -> dict[str, int | str]:
    cves = cves_in_findings()
    if not cves:
        return {"cves": 0, "findings_updated": 0, "status": "no CVEs in findings"}
    kev_ids: set[str] = set()
    if not settings.intel_offline:
        try:
            kev = _get_json(CISA_KEV_URL)
            kev_ids = {item.get("cveID", "").upper() for item in kev.get("vulnerabilities", [])}
        except Exception:
            kev_ids = set()
    records: dict[str, IntelligenceRecord] = {}
    for cve in sorted(cves):
        try:
            record = fetch_cve(cve, kev_ids)
        except Exception as exc:
            record = IntelligenceRecord(id=cve, source="error", payload={"cve": cve, "error": str(exc)[:300]})
        records[cve] = record
        store.intelligence_cache[cve] = record

    updated = 0
    for finding in store.findings.values():
        matches = CVE_PATTERN.findall(f"{finding.rule_id} {finding.title} {finding.description}")
        if not matches:
            continue
        record = records.get(matches[0].upper())
        if record is None or record.source == "error":
            continue
        cvss = record.payload.get("cvss")
        if cvss is not None:
            finding.risk_inputs.cvss = float(cvss)
        finding.risk_inputs.epss = float(record.payload.get("epss") or 0)
        finding.risk_inputs.kev_listed = bool(record.payload.get("kev"))
        finding.risk = calculate_risk(finding.risk_inputs)
        store.findings[finding.id] = finding
        updated += 1
    return {"cves": len(records), "findings_updated": updated, "status": "ok"}
