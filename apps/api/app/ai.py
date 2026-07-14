from __future__ import annotations

import json
import re
from urllib.error import URLError
from urllib.request import Request, urlopen

from app.config import settings
from app.schemas import VulnerabilityExplanationRequest, VulnerabilityExplanationResponse


SAFETY_NOTICE = (
    "Generated for authorized defensive vulnerability management. "
    "Review before using in tickets or reports."
)


class OllamaUnavailableError(RuntimeError):
    pass


def build_vulnerability_prompt(payload: VulnerabilityExplanationRequest) -> str:
    evidence = "; ".join(payload.observed_evidence)
    return f"""
Eres analista senior defensivo. Explica este hallazgo en espanol para audiencia {payload.audience}.
Usa solo la evidencia. No inventes CVEs ni impacto. No incluyas payloads, explotacion, bypasses ni intrusiones.
Activo: {payload.asset}
Hallazgo: {payload.title}
CVE: {payload.cve or "no especificada"} | CVSS: {payload.cvss if payload.cvss is not None else "N/A"} | EPSS: {payload.epss if payload.epss is not None else "N/A"} | KEV: {payload.kev_listed} | Riesgo: {payload.risk_band or "N/A"}
Evidencia observada: {evidence}
Devuelve maximo 6 bullets: resumen, hechos, dudas, impacto, remediacion y validacion.
""".strip()


def strip_thinking(text: str) -> str:
    without_tags = re.sub(r"<think>.*?</think>", "", text, flags=re.DOTALL | re.IGNORECASE)
    if "</think>" in without_tags:
        without_tags = without_tags.split("</think>", 1)[1]
    return without_tags.strip()


def explain_vulnerability(payload: VulnerabilityExplanationRequest) -> VulnerabilityExplanationResponse:
    prompt = build_vulnerability_prompt(payload)
    body = json.dumps(
        {
            "model": settings.ollama_model,
            "prompt": prompt,
            "stream": False,
            "think": False,
            "options": {
                "temperature": 0.2,
                "top_p": 0.9,
                "num_predict": 320,
            },
        }
    ).encode("utf-8")
    request = Request(
        f"{settings.ollama_base_url.rstrip('/')}/api/generate",
        data=body,
        headers={"Content-Type": "application/json"},
        method="POST",
    )

    try:
        with urlopen(request, timeout=settings.ollama_timeout_seconds) as response:
            data = json.loads(response.read().decode("utf-8"))
    except (OSError, URLError, TimeoutError) as exc:
        raise OllamaUnavailableError(str(exc)) from exc

    generated = strip_thinking(data.get("response", ""))
    if not generated:
        raise OllamaUnavailableError(
            "model produced no final answer. Try an installed instruction model for this endpoint."
        )

    return VulnerabilityExplanationResponse(
        model=settings.ollama_model,
        explanation=generated,
        safety_notice=SAFETY_NOTICE,
    )


def fallback_explanation(payload: VulnerabilityExplanationRequest, reason: str) -> VulnerabilityExplanationResponse:
    evidence = "\n".join(f"- {item}" for item in payload.observed_evidence)
    cve_text = f" asociada a {payload.cve}" if payload.cve else ""
    explanation = f"""
- Resumen: Se ha registrado el hallazgo "{payload.title}" en el activo {payload.asset}{cve_text}.
- Hechos observados: La evidencia disponible es:
{evidence}
- Dudas: No se debe confirmar explotabilidad ni impacto adicional sin mas evidencia tecnica y contexto del activo.
- Impacto defensivo: El hallazgo puede indicar desviacion de baseline, exposicion o deuda de hardening que debe priorizarse segun criticidad y confianza.
- Remediacion: Revisar la configuracion afectada, aplicar el baseline o parche aprobado y documentar el cambio.
- Validacion: Ejecutar un reescaneo autorizado y comprobar que la evidencia original ya no aparece.
""".strip()
    return VulnerabilityExplanationResponse(
        model=f"fallback-no-llm ({settings.ollama_model} unavailable: {reason})",
        explanation=explanation,
        safety_notice=SAFETY_NOTICE,
    )
