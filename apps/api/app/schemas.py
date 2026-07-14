from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Literal
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from app.risk import RiskInputs, RiskResult
from app.timeutils import utcnow


class ScopeState(str, Enum):
    approved = "approved"
    expired = "expired"
    disabled = "disabled"


class ScopeTarget(BaseModel):
    kind: Literal["domain", "cidr"]
    value: str


class ScopeCreate(BaseModel):
    name: str
    owner: str
    approved_by: str
    approval_ref: str
    targets: list[ScopeTarget] = Field(min_length=1)
    rate_limit_rps: int = Field(default=5, ge=1, le=100)
    expires_at: datetime | None = None


class Scope(ScopeCreate):
    id: UUID = Field(default_factory=uuid4)
    state: ScopeState = ScopeState.approved
    created_at: datetime = Field(default_factory=utcnow)


class AssetCreate(BaseModel):
    type: Literal["domain", "subdomain", "ip", "service"]
    value: str
    scope_id: UUID
    owner: str
    business_criticality: Literal["low", "medium", "high", "critical"] = "medium"
    environment: Literal["dev", "staging", "production", "unknown"] = "unknown"


class Asset(AssetCreate):
    id: UUID = Field(default_factory=uuid4)
    first_seen_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)
    status: Literal["active", "inactive", "pending_review"] = "active"
    endpoints: list[str] = Field(default_factory=list)
    technologies: list[str] = Field(default_factory=list)


class ScanProfile(str, Enum):
    passive_discovery = "passive_discovery"
    low_impact_external_baseline = "low_impact_external_baseline"
    fingerprint_only = "fingerprint_only"


class ScanJobCreate(BaseModel):
    scope_id: UUID
    requested_by: str
    targets: list[str] = Field(min_length=1)
    scan_profile: ScanProfile
    window_start: datetime | None = None
    window_end: datetime | None = None
    approval_ref: str
    ports: list[int] | None = Field(default=None, max_length=100)


class ScanJob(ScanJobCreate):
    id: UUID = Field(default_factory=uuid4)
    state: Literal["queued", "blocked", "running", "completed", "failed"] = "queued"
    created_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    blocked_reason: str | None = None


class Evidence(BaseModel):
    source: str
    observed_value: str
    collected_at: datetime = Field(default_factory=utcnow)
    redaction_level: Literal["none", "partial", "full"] = "partial"


class FindingCreate(BaseModel):
    asset_id: UUID
    title: str
    description: str
    evidence: Evidence
    risk_inputs: RiskInputs


class Finding(FindingCreate):
    id: UUID = Field(default_factory=uuid4)
    status: Literal[
        "open",
        "triaged",
        "remediated",
        "acknowledged",
        "in_progress",
        "pending_verification",
        "resolved",
        "accepted_risk",
        "false_positive",
    ] = "open"
    risk: RiskResult
    created_at: datetime = Field(default_factory=utcnow)
    rule_id: str = "manual"
    endpoint: str | None = None
    fingerprint: str = ""
    first_seen_at: datetime = Field(default_factory=utcnow)
    last_seen_at: datetime = Field(default_factory=utcnow)
    occurrence_count: int = 1
    campaign_id: UUID | None = None
    assignee: str | None = None
    clean_runs: int = 0


class AuditEvent(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    action: str
    actor: str
    entity_type: str
    entity_id: str
    created_at: datetime = Field(default_factory=utcnow)
    details: dict[str, str] = Field(default_factory=dict)


class VulnerabilityExplanationRequest(BaseModel):
    title: str
    asset: str
    observed_evidence: list[str] = Field(min_length=1)
    cve: str | None = None
    cvss: float | None = Field(default=None, ge=0, le=10)
    epss: float | None = Field(default=None, ge=0, le=1)
    kev_listed: bool = False
    risk_band: Literal["low", "medium", "high", "critical"] | None = None
    audience: Literal["technical", "executive"] = "technical"


class VulnerabilityExplanationResponse(BaseModel):
    model: str
    explanation: str
    safety_notice: str


class RulesOfEngagement(BaseModel):
    allowed_techniques: list[str] = Field(default_factory=lambda: ["safe_validation"])
    prohibited_techniques: list[str] = Field(
        default_factory=lambda: [
            "exploit_execution",
            "real_rce",
            "reverse_shell",
            "persistence",
            "evasion",
            "credential_dumping",
            "credential_attack",
            "auth_bypass",
            "lateral_movement",
            "data_exfiltration",
            "destructive_testing",
        ]
    )
    environment: Literal["lab", "staging", "production"] = "staging"
    max_impact_level: Literal["safe", "low", "moderate"] = "safe"
    rate_limit_rps: int = Field(default=3, ge=1, le=20)
    max_requests: int = Field(default=120, ge=10, le=500)
    max_duration_seconds: int = Field(default=180, ge=10, le=900)
    max_crawl_depth: int = Field(default=1, ge=0, le=3)
    emergency_contact: str
    kill_switch: bool = False


class EngagementCreate(BaseModel):
    name: str
    scope_id: UUID
    requested_by: str
    approved_by: str
    second_approved_by: str
    approval_ref: str
    rules: RulesOfEngagement
    starts_at: datetime | None = None
    ends_at: datetime | None = None


class Engagement(EngagementCreate):
    id: UUID = Field(default_factory=uuid4)
    state: Literal["approved", "disabled", "completed"] = "approved"
    created_at: datetime = Field(default_factory=utcnow)


class OffensiveValidationProfile(str, Enum):
    validation_safe = "validation_safe"
    exposure_confirmation = "exposure_confirmation"
    http_control_validation = "http_control_validation"
    pentest_lab_aggressive = "pentest_lab_aggressive"


class OffensiveValidationJobCreate(BaseModel):
    engagement_id: UUID
    requested_by: str
    targets: list[str] = Field(min_length=1)
    ports: list[int] = Field(default_factory=lambda: [80, 443, 8080, 8443], max_length=50)
    profile: OffensiveValidationProfile = OffensiveValidationProfile.validation_safe
    dry_run: bool = True
    justification: str


class OffensiveValidationJob(OffensiveValidationJobCreate):
    id: UUID = Field(default_factory=uuid4)
    state: Literal["queued", "blocked", "running", "completed", "failed"] = "queued"
    created_at: datetime = Field(default_factory=utcnow)
    completed_at: datetime | None = None
    blocked_reason: str | None = None


class OffensiveValidationObservation(BaseModel):
    target: str
    port: int
    check: str
    status: Literal["validated", "not_validated", "skipped", "error"]
    evidence: str
    technique: str = "safe_validation"
    severity_hint: Literal["info", "low", "medium", "high"] = "info"
    confidence: float = Field(default=0.8, ge=0, le=1)
    request_count: int = Field(default=0, ge=0)
    evidence_hash: str = ""
    redacted_evidence: str = ""
    repro_steps_safe: list[str] = Field(default_factory=list)
    impact: Literal["none", "low", "moderate"] = "low"
    recommendation: str


class OffensiveValidationResult(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    job_id: UUID
    created_at: datetime = Field(default_factory=utcnow)
    dry_run: bool
    observations: list[OffensiveValidationObservation]
    validated_count: int
    total_requests: int = 0
    stopped_reason: str | None = None


class OffensiveValidationPlanStep(BaseModel):
    technique: str
    description: str
    estimated_requests: int
    impact: Literal["none", "low", "moderate"]


class OffensiveValidationPlan(BaseModel):
    job_id: UUID
    profile: OffensiveValidationProfile
    environment: Literal["lab", "staging", "production"]
    dry_run: bool
    executable: bool
    estimated_requests: int
    request_budget: int
    rate_limit_rps: int
    max_duration_seconds: int
    max_crawl_depth: int
    steps: list[OffensiveValidationPlanStep]
    warnings: list[str] = Field(default_factory=list)


class PortObservation(BaseModel):
    target: str
    port: int
    protocol: Literal["tcp"] = "tcp"
    state: Literal["open", "closed", "filtered", "error"]
    banner: str | None = None
    service_hint: str | None = None
    error: str | None = None


class HttpObservation(BaseModel):
    target: str
    port: int
    scheme: Literal["http", "https"]
    status_code: int | None = None
    server: str | None = None
    title: str | None = None
    headers: dict[str, str] = Field(default_factory=dict)
    error: str | None = None


class TlsObservation(BaseModel):
    target: str
    port: int
    protocol_version: str | None = None
    cipher: str | None = None
    subject: str | None = None
    issuer: str | None = None
    not_after: datetime | None = None
    days_until_expiry: int | None = None
    error: str | None = None


class ScanTargetResult(BaseModel):
    target: str
    resolved_ips: list[str] = Field(default_factory=list)
    ports: list[PortObservation] = Field(default_factory=list)
    http: list[HttpObservation] = Field(default_factory=list)
    tls: list[TlsObservation] = Field(default_factory=list)
    errors: list[str] = Field(default_factory=list)


class ScanRunResult(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    job_id: UUID
    created_at: datetime = Field(default_factory=utcnow)
    profile: ScanProfile
    targets_scanned: int
    open_ports: int
    findings_created: int
    results: list[ScanTargetResult]
