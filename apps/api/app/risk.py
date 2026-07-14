from __future__ import annotations

from pydantic import BaseModel, Field


class RiskInputs(BaseModel):
    cvss: float = Field(ge=0, le=10)
    epss: float = Field(ge=0, le=1)
    kev_listed: bool = False
    public_exposure: bool = False
    asset_criticality: float = Field(ge=0, le=1)
    patch_available: bool = False
    vulnerability_age_days: int = Field(ge=0)
    confidence: float = Field(ge=0, le=1)
    evidence_quality: float = Field(ge=0, le=1)
    business_impact: float = Field(ge=0, le=1)


class RiskResult(BaseModel):
    score: float
    band: str
    formula_version: str
    explanation: dict[str, float | str]


def normalize_age(days: int) -> float:
    if days <= 30:
        return 0.2
    if days <= 180:
        return 0.5
    if days <= 365:
        return 0.75
    return 1.0


def risk_band(score: float) -> str:
    if score >= 75:
        return "critical"
    if score >= 50:
        return "high"
    if score >= 25:
        return "medium"
    return "low"


def calculate_risk(inputs: RiskInputs) -> RiskResult:
    cvss_norm = inputs.cvss / 10
    kev_factor = 1.0 if inputs.kev_listed else 0.0
    exposure_factor = 1.0 if inputs.public_exposure else 0.0
    patch_factor = 1.0 if inputs.patch_available else 0.3
    age_factor = normalize_age(inputs.vulnerability_age_days)

    weighted = {
        "cvss": 0.22 * cvss_norm,
        "epss": 0.16 * inputs.epss,
        "kev": 0.14 * kev_factor,
        "exposure": 0.12 * exposure_factor,
        "asset_criticality": 0.12 * inputs.asset_criticality,
        "patch": 0.08 * patch_factor,
        "age": 0.06 * age_factor,
        "confidence": 0.05 * inputs.confidence,
        "evidence_quality": 0.03 * inputs.evidence_quality,
        "business_impact": 0.02 * inputs.business_impact,
    }
    score = round(100 * sum(weighted.values()), 2)
    return RiskResult(
        score=score,
        band=risk_band(score),
        formula_version="risk-v0.1.0",
        explanation={**weighted, "note": "Deterministic MVP score; calibrate weights with real incident and remediation data."},
    )

