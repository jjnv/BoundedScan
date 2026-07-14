from __future__ import annotations

import csv
import io
import json
from pathlib import Path
from uuid import UUID
from xml.sax.saxutils import escape

from jinja2 import Environment, select_autoescape
from reportlab.lib import colors
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import getSampleStyleSheet
from reportlab.lib.units import mm
from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

from app.config import settings
from app.store import store
from app.v1_schemas import Report, ReportCreate


REPORT_TEMPLATE = """
<!doctype html>
<html lang="es">
<head><meta charset="utf-8"><title>BoundedScan - {{ campaign.name }}</title>
<style>
body{font-family:Arial,sans-serif;color:#17201e;margin:40px;line-height:1.45}h1{margin-bottom:4px}small{color:#65736f}
.summary{display:grid;grid-template-columns:repeat(4,1fr);gap:12px;margin:24px 0}.metric{border:1px solid #dce2df;padding:12px}
table{width:100%;border-collapse:collapse;font-size:12px}th,td{border-bottom:1px solid #e5e9e7;padding:8px;text-align:left;vertical-align:top}
.critical,.high{color:#a33027}.medium{color:#8a5b13}.low{color:#35704e}
</style></head>
<body><h1>BoundedScan</h1><small>Informe {{ audience }} · {{ campaign.name }}</small>
<div class="summary"><div class="metric"><strong>{{ campaign.targets|length }}</strong><br>Targets</div>
<div class="metric"><strong>{{ campaign.endpoints_discovered }}</strong><br>Endpoints</div>
<div class="metric"><strong>{{ findings|length }}</strong><br>Findings</div>
<div class="metric"><strong>{{ campaign.profile.value }}</strong><br>Perfil</div></div>
<h2>Alcance</h2><p>{{ campaign.targets|join(', ') }}</p>
<h2>Metodología</h2><p>Discovery autorizado, probing HTTP/TLS, crawl same-origin, plantillas aprobadas, deduplicación y scoring contextual.</p>
<h2>Hallazgos</h2><table><thead><tr><th>Riesgo</th><th>Hallazgo</th><th>Endpoint</th><th>Evidencia redacted</th><th>Remediación</th></tr></thead><tbody>
{% for finding in findings %}<tr><td class="{{ finding.risk.band }}">{{ finding.risk.band }} · {{ finding.risk.score }}</td><td>{{ finding.title }}</td><td>{{ finding.endpoint or '-' }}</td><td>{{ finding.evidence.observed_value }}</td><td>{{ finding.description }}</td></tr>{% endfor %}
</tbody></table></body></html>
"""


def campaign_findings(campaign_id: UUID):
    return [finding for finding in store.findings.values() if finding.campaign_id == campaign_id]


def generate_report(payload: ReportCreate, created_by: UUID | None) -> Report:
    campaign = store.campaigns.get(payload.campaign_id)
    if campaign is None:
        raise ValueError("campaign not found")
    findings = campaign_findings(campaign.id)
    report_dir = Path(settings.report_dir).resolve()
    report_dir.mkdir(parents=True, exist_ok=True)
    report = Report(
        campaign_id=campaign.id,
        format=payload.format,
        audience=payload.audience,
        path="",
        created_by=created_by,
    )
    path = report_dir / f"{report.id}.{payload.format.value}"
    if payload.format.value == "json":
        data = {
            "campaign": campaign.model_dump(mode="json"),
            "findings": [finding.model_dump(mode="json") for finding in findings],
        }
        path.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    elif payload.format.value == "html":
        environment = Environment(autoescape=select_autoescape(["html", "xml"]))
        path.write_text(
            environment.from_string(REPORT_TEMPLATE).render(campaign=campaign, findings=findings, audience=payload.audience),
            encoding="utf-8",
        )
    else:
        _generate_pdf(path, campaign, findings, payload.audience)
    report.path = str(path)
    store.reports[report.id] = report
    return report


def _generate_pdf(path: Path, campaign, findings, audience: str) -> None:
    styles = getSampleStyleSheet()
    document = SimpleDocTemplate(str(path), pagesize=A4, rightMargin=16 * mm, leftMargin=16 * mm, topMargin=16 * mm, bottomMargin=16 * mm)
    story = [
        Paragraph("BoundedScan", styles["Title"]),
        Paragraph(f"Informe {escape(audience)} · {escape(campaign.name)}", styles["Heading2"]),
        Spacer(1, 8),
        Paragraph(f"Alcance: {escape(', '.join(campaign.targets))}", styles["BodyText"]),
        Paragraph(
            f"Perfil: {escape(campaign.profile.value)} · Endpoints: {campaign.endpoints_discovered} · Findings: {len(findings)}",
            styles["BodyText"],
        ),
        Spacer(1, 12),
    ]
    rows = [["Riesgo", "Hallazgo", "Endpoint", "Evidencia"]]
    for finding in findings:
        rows.append(
            [
                f"{finding.risk.band} ({finding.risk.score})",
                Paragraph(escape(finding.title), styles["BodyText"]),
                Paragraph(escape(finding.endpoint or "-"), styles["BodyText"]),
                Paragraph(escape(finding.evidence.observed_value[:280]), styles["BodyText"]),
            ]
        )
    table = Table(rows, colWidths=[25 * mm, 48 * mm, 48 * mm, 50 * mm], repeatRows=1)
    table.setStyle(
        TableStyle(
            [
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#183b32")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.25, colors.HexColor("#d7dfdc")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("ROWBACKGROUNDS", (0, 1), (-1, -1), [colors.white, colors.HexColor("#f5f8f7")]),
            ]
        )
    )
    story.append(table)
    document.build(story)


def findings_csv() -> bytes:
    buffer = io.StringIO()
    writer = csv.writer(buffer)
    writer.writerow(["id", "risk", "score", "status", "title", "endpoint", "rule_id", "first_seen", "last_seen", "occurrences"])
    for finding in store.findings.values():
        writer.writerow(
            [
                finding.id,
                finding.risk.band,
                finding.risk.score,
                finding.status,
                finding.title,
                finding.endpoint or "",
                finding.rule_id,
                finding.first_seen_at.isoformat(),
                finding.last_seen_at.isoformat(),
                finding.occurrence_count,
            ]
        )
    return buffer.getvalue().encode("utf-8")
