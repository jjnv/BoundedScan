from __future__ import annotations

from contextlib import asynccontextmanager
from datetime import datetime, timezone
import time
from uuid import UUID, uuid4

from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from prometheus_client import CONTENT_TYPE_LATEST, Counter, Histogram, generate_latest

from app.ai import OllamaUnavailableError, explain_vulnerability, fallback_explanation
from app.auth import authenticate_token, bootstrap_admin
from app.config import settings
from app.database import database_ready, init_db
from app.offensive_validation import (
    build_offensive_validation_plan,
    run_offensive_validation,
    validate_job_profile,
    validate_rules_of_engagement,
)
from app.risk import calculate_risk
from app.scanner import run_scan
from app.schemas import (
    Asset,
    AssetCreate,
    AuditEvent,
    Evidence,
    Engagement,
    EngagementCreate,
    Finding,
    FindingCreate,
    HttpObservation,
    OffensiveValidationJob,
    OffensiveValidationJobCreate,
    OffensiveValidationPlan,
    OffensiveValidationProfile,
    OffensiveValidationResult,
    PortObservation,
    ScanJob,
    ScanJobCreate,
    ScanRunResult,
    Scope,
    ScopeCreate,
    ScopeState,
    TlsObservation,
    VulnerabilityExplanationRequest,
    VulnerabilityExplanationResponse,
)
from app.scope import ScopeRule, is_target_in_scope, validate_targets_in_scope
from app.store import store
from app.timeutils import utcnow
from app.v1 import router as v1_router
from app.version import __version__


@asynccontextmanager
async def lifespan(_: FastAPI):
    settings.validate_runtime()
    init_db(retries=30, delay_seconds=1)
    bootstrap_admin()
    yield


app = FastAPI(
    title="BoundedScan API",
    description="Plataforma ASM web para inventario, campañas autorizadas y priorización de riesgos.",
    version=__version__,
    lifespan=lifespan,
)

REQUESTS = Counter("boundedscan_http_requests_total", "HTTP requests", ["method", "path", "status"])
REQUEST_DURATION = Histogram("boundedscan_http_request_duration_seconds", "HTTP request duration", ["method", "path"])

app.add_middleware(
    CORSMiddleware,
    allow_origins=settings.cors_origins,
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


@app.middleware("http")
async def security_and_metrics(request: Request, call_next):
    started = time.monotonic()
    path = request.url.path
    exempt = (
        request.method == "OPTIONS"
        or path in {"/health", "/health/live", "/health/ready", "/metrics", "/api/v1/auth/login", "/api/v1/meta"}
        or path.startswith("/docs")
        or path.startswith("/openapi")
        or path.startswith("/redoc")
    )
    context = authenticate_token(request.cookies.get("boundedscan_session"))
    if settings.auth_enabled and not exempt and context is None:
        return JSONResponse(status_code=status.HTTP_401_UNAUTHORIZED, content={"detail": "authentication required"})
    request.state.auth = context
    if (
        settings.auth_enabled
        and not exempt
        and request.method in {"POST", "PUT", "PATCH", "DELETE"}
        and context is not None
        and context.session is not None
        and request.headers.get("x-csrf-token") != context.session.csrf_token
    ):
        return JSONResponse(status_code=status.HTTP_403_FORBIDDEN, content={"detail": "invalid CSRF token"})
    response = await call_next(request)
    route = request.scope.get("route")
    route_path = route.path if route else path
    REQUESTS.labels(request.method, route_path, response.status_code).inc()
    REQUEST_DURATION.labels(request.method, route_path).observe(time.monotonic() - started)
    response.headers["X-Correlation-ID"] = request.headers.get("X-Correlation-ID", str(uuid4()))
    return response


def audit(action: str, actor: str, entity_type: str, entity_id: str, details: dict[str, str] | None = None) -> None:
    store.audit_events.append(
        AuditEvent(
            action=action,
            actor=actor,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details or {},
        )
    )


def get_scope_or_404(scope_id: UUID) -> Scope:
    scope = store.scopes.get(scope_id)
    if scope is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scope not found")
    if scope.state != ScopeState.approved:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="scope is not approved")
    if scope.expires_at and is_expired(scope.expires_at):
        scope.state = ScopeState.expired
        store.scopes[scope.id] = scope
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="scope expired")
    return scope


def is_expired(expires_at: datetime) -> bool:
    comparable = expires_at
    if comparable.tzinfo is None:
        comparable = comparable.replace(tzinfo=timezone.utc)
    return comparable < datetime.now(timezone.utc)


def is_before_window(starts_at: datetime | None) -> bool:
    if starts_at is None:
        return False
    comparable = starts_at if starts_at.tzinfo else starts_at.replace(tzinfo=timezone.utc)
    return datetime.now(timezone.utc) < comparable


def scope_rules(scope: Scope) -> list[ScopeRule]:
    return [ScopeRule(kind=target.kind, value=target.value) for target in scope.targets]


@app.get("/health", deprecated=True)
def health() -> dict[str, str]:
    return {"status": "ok", "service": "boundedscan-api"}


@app.get("/health/live")
def health_live() -> dict[str, str]:
    return {"status": "ok"}


@app.get("/health/ready")
def health_ready() -> Response:
    if not database_ready():
        return JSONResponse(status_code=status.HTTP_503_SERVICE_UNAVAILABLE, content={"status": "not_ready", "database": "down"})
    return JSONResponse(content={"status": "ready", "database": "ok"})


@app.get("/metrics", include_in_schema=False)
def metrics() -> Response:
    return Response(content=generate_latest(), media_type=CONTENT_TYPE_LATEST)


@app.post("/scopes", response_model=Scope, status_code=status.HTTP_201_CREATED, deprecated=True)
def create_scope(payload: ScopeCreate) -> Scope:
    scope = Scope(**payload.model_dump())
    store.scopes[scope.id] = scope
    audit("scope.created", payload.owner, "scope", str(scope.id), {"approval_ref": payload.approval_ref})
    return scope


@app.get("/scopes", response_model=list[Scope], deprecated=True)
def list_scopes() -> list[Scope]:
    return list(store.scopes.values())


@app.post("/assets", response_model=Asset, status_code=status.HTTP_201_CREATED, deprecated=True)
def create_asset(payload: AssetCreate) -> Asset:
    scope = get_scope_or_404(payload.scope_id)
    if not is_target_in_scope(payload.value, scope_rules(scope)):
        audit("asset.blocked_out_of_scope", payload.owner, "scope", str(scope.id), {"target": payload.value})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="asset is outside approved scope")
    asset = Asset(**payload.model_dump())
    store.assets[asset.id] = asset
    audit("asset.created", payload.owner, "asset", str(asset.id), {"scope_id": str(scope.id)})
    return asset


def get_or_create_asset(scope: Scope, value: str, owner: str, asset_type: str = "service") -> Asset:
    for asset in store.assets.values():
        if asset.scope_id == scope.id and asset.value == value:
            return asset
    asset = Asset(
        type=asset_type,  # type: ignore[arg-type]
        value=value,
        scope_id=scope.id,
        owner=owner,
        business_criticality="medium",
        environment="unknown",
    )
    store.assets[asset.id] = asset
    audit("asset.created_by_scanner", "scanner", "asset", str(asset.id), {"scope_id": str(scope.id)})
    return asset


@app.get("/assets", response_model=list[Asset], deprecated=True)
def list_assets() -> list[Asset]:
    return list(store.assets.values())


@app.post("/scan-jobs", response_model=ScanJob, status_code=status.HTTP_201_CREATED, deprecated=True)
def create_scan_job(payload: ScanJobCreate) -> ScanJob:
    scope = get_scope_or_404(payload.scope_id)
    out_of_scope = validate_targets_in_scope(payload.targets, scope_rules(scope))
    if out_of_scope:
        job = ScanJob(**payload.model_dump(), state="blocked", blocked_reason="one or more targets are outside approved scope")
        store.scan_jobs[job.id] = job
        audit(
            "scan_job.blocked_out_of_scope",
            payload.requested_by,
            "scan_job",
            str(job.id),
            {"targets": ",".join(out_of_scope)},
        )
        raise HTTPException(
            status_code=status.HTTP_403_FORBIDDEN,
            detail={"message": "scan job contains targets outside approved scope", "targets": out_of_scope},
        )

    job = ScanJob(**payload.model_dump())
    store.scan_jobs[job.id] = job
    audit("scan_job.queued", payload.requested_by, "scan_job", str(job.id), {"profile": payload.scan_profile})
    return job


@app.get("/scan-jobs", response_model=list[ScanJob], deprecated=True)
def list_scan_jobs() -> list[ScanJob]:
    return list(store.scan_jobs.values())


def create_scanner_finding(asset: Asset, title: str, description: str, source: str, observed_value: str, severity_hint: str) -> Finding:
    severity_to_inputs = {
        "low": {"cvss": 3.1, "asset_criticality": 0.35, "confidence": 0.7, "evidence_quality": 0.65, "business_impact": 0.25},
        "medium": {"cvss": 5.3, "asset_criticality": 0.55, "confidence": 0.75, "evidence_quality": 0.75, "business_impact": 0.45},
        "high": {"cvss": 7.5, "asset_criticality": 0.7, "confidence": 0.8, "evidence_quality": 0.8, "business_impact": 0.65},
    }
    selected = severity_to_inputs[severity_hint]
    payload = FindingCreate(
        asset_id=asset.id,
        title=title,
        description=description,
        evidence=Evidence(source=source, observed_value=observed_value),
        risk_inputs={
            **selected,
            "epss": 0.0,
            "kev_listed": False,
            "public_exposure": True,
            "patch_available": False,
            "vulnerability_age_days": 0,
        },
    )
    finding = Finding(**payload.model_dump(), risk=calculate_risk(payload.risk_inputs))
    store.findings[finding.id] = finding
    audit("finding.created_by_scanner", "scanner", "finding", str(finding.id), {"asset_id": str(asset.id)})
    return finding


def generate_port_findings(scope: Scope, job: ScanJob, observation: PortObservation) -> list[Finding]:
    findings: list[Finding] = []
    if observation.state != "open":
        return findings
    sensitive_ports = {
        22: "Remote administration service reachable",
        3389: "Remote desktop service reachable",
        5900: "Remote console service reachable",
        6379: "Data store service reachable",
        9200: "Search/index service reachable",
        1433: "Database service reachable",
        1521: "Database service reachable",
        3306: "Database service reachable",
        5432: "Database service reachable",
    }
    if observation.port not in sensitive_ports:
        return findings
    asset = get_or_create_asset(scope, f"{observation.target}:{observation.port}/tcp", job.requested_by)
    findings.append(
        create_scanner_finding(
            asset,
            sensitive_ports[observation.port],
            "A potentially sensitive service is reachable from the scanner vantage point. Verify business need, exposure policy and access controls.",
            "tcp-connect-scanner",
            f"{observation.target}:{observation.port}/tcp open; service_hint={observation.service_hint}",
            "medium",
        )
    )
    return findings


def generate_http_findings(scope: Scope, job: ScanJob, observation: HttpObservation) -> list[Finding]:
    findings: list[Finding] = []
    if observation.error:
        return findings
    asset = get_or_create_asset(scope, f"{observation.scheme}://{observation.target}:{observation.port}", job.requested_by)
    headers = observation.headers
    if observation.scheme == "https" and "strict-transport-security" not in headers:
        findings.append(
            create_scanner_finding(
                asset,
                "HTTPS endpoint missing HSTS header",
                "The HTTPS endpoint did not present Strict-Transport-Security. Confirm whether the service should enforce HTTPS-only browser access.",
                "http-fingerprint",
                f"{observation.scheme}://{observation.target}:{observation.port} status={observation.status_code}; missing strict-transport-security",
                "medium",
            )
        )
    if "x-content-type-options" not in headers:
        findings.append(
            create_scanner_finding(
                asset,
                "HTTP response missing X-Content-Type-Options",
                "The response did not include X-Content-Type-Options. This is a hardening finding and should be validated against the application baseline.",
                "http-fingerprint",
                f"{observation.scheme}://{observation.target}:{observation.port} status={observation.status_code}; missing x-content-type-options",
                "low",
            )
        )
    if observation.server:
        findings.append(
            create_scanner_finding(
                asset,
                "HTTP server banner exposed",
                "The endpoint exposes a Server header. Verify whether banner disclosure is accepted by the security baseline.",
                "http-fingerprint",
                f"{observation.scheme}://{observation.target}:{observation.port} server={observation.server}",
                "low",
            )
        )
    return findings


def generate_tls_findings(scope: Scope, job: ScanJob, observation: TlsObservation) -> list[Finding]:
    findings: list[Finding] = []
    if observation.error:
        return findings
    asset = get_or_create_asset(scope, f"tls://{observation.target}:{observation.port}", job.requested_by)
    if observation.days_until_expiry is not None and observation.days_until_expiry < 0:
        findings.append(
            create_scanner_finding(
                asset,
                "TLS certificate expired",
                "The observed TLS certificate is expired. Renew and deploy the approved certificate, then rescan.",
                "tls-fingerprint",
                f"{observation.target}:{observation.port} certificate expired {abs(observation.days_until_expiry)} days ago",
                "high",
            )
        )
    elif observation.days_until_expiry is not None and observation.days_until_expiry <= 30:
        findings.append(
            create_scanner_finding(
                asset,
                "TLS certificate close to expiry",
                "The observed TLS certificate expires soon. Plan renewal before service impact.",
                "tls-fingerprint",
                f"{observation.target}:{observation.port} certificate expires in {observation.days_until_expiry} days",
                "medium",
            )
        )
    return findings


@app.post("/scan-jobs/{job_id}/run", response_model=ScanRunResult, deprecated=True)
def run_scan_job(job_id: UUID) -> ScanRunResult:
    job = store.scan_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="scan job not found")
    if job.state == "blocked":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="blocked scan job cannot run")
    scope = get_scope_or_404(job.scope_id)
    out_of_scope = validate_targets_in_scope(job.targets, scope_rules(scope))
    if out_of_scope:
        job.state = "blocked"
        job.blocked_reason = "one or more targets are outside approved scope"
        store.scan_jobs[job.id] = job
        audit("scan_job.blocked_out_of_scope_at_runtime", job.requested_by, "scan_job", str(job.id), {"targets": ",".join(out_of_scope)})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"message": "targets outside approved scope", "targets": out_of_scope})

    job.state = "running"
    store.scan_jobs[job.id] = job
    audit("scan_job.started", job.requested_by, "scan_job", str(job.id), {"profile": job.scan_profile})
    try:
        result = run_scan(job)
        created: list[Finding] = []
        for target_result in result.results:
            for port_observation in target_result.ports:
                created.extend(generate_port_findings(scope, job, port_observation))
            for http_observation in target_result.http:
                created.extend(generate_http_findings(scope, job, http_observation))
            for tls_observation in target_result.tls:
                created.extend(generate_tls_findings(scope, job, tls_observation))
        result.findings_created = len(created)
        store.scan_results[result.id] = result
        job.state = "completed"
        job.completed_at = utcnow()
        store.scan_jobs[job.id] = job
        audit("scan_job.completed", job.requested_by, "scan_job", str(job.id), {"scan_result_id": str(result.id), "findings_created": str(result.findings_created)})
        return result
    except Exception as exc:
        job.state = "failed"
        store.scan_jobs[job.id] = job
        audit("scan_job.failed", job.requested_by, "scan_job", str(job.id), {"error": str(exc)})
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="scan job failed") from exc


@app.get("/scan-results", response_model=list[ScanRunResult], deprecated=True)
def list_scan_results() -> list[ScanRunResult]:
    return list(store.scan_results.values())


@app.post("/engagements", response_model=Engagement, status_code=status.HTTP_201_CREATED, deprecated=True)
def create_engagement(payload: EngagementCreate) -> Engagement:
    scope = get_scope_or_404(payload.scope_id)
    if payload.approved_by == payload.second_approved_by:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="offensive validation requires two distinct approvers")
    rule_errors = validate_rules_of_engagement(payload.rules)
    if rule_errors:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail={"message": "invalid rules of engagement", "errors": rule_errors})
    engagement = Engagement(**payload.model_dump())
    store.engagements[engagement.id] = engagement
    audit(
        "engagement.created",
        payload.requested_by,
        "engagement",
        str(engagement.id),
        {"scope_id": str(scope.id), "approval_ref": payload.approval_ref},
    )
    return engagement


@app.get("/engagements", response_model=list[Engagement], deprecated=True)
def list_engagements() -> list[Engagement]:
    return list(store.engagements.values())


def get_engagement_or_404(engagement_id: UUID) -> Engagement:
    engagement = store.engagements.get(engagement_id)
    if engagement is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="engagement not found")
    if engagement.state != "approved":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement is not approved")
    if engagement.rules.kill_switch:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement kill switch is active")
    if is_before_window(engagement.starts_at):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement window has not started")
    if engagement.ends_at and is_expired(engagement.ends_at):
        engagement.state = "completed"
        store.engagements[engagement.id] = engagement
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement window has ended")
    return engagement


@app.post("/offensive-validation-jobs", response_model=OffensiveValidationJob, status_code=status.HTTP_201_CREATED, deprecated=True)
def create_offensive_validation_job(payload: OffensiveValidationJobCreate) -> OffensiveValidationJob:
    engagement = get_engagement_or_404(payload.engagement_id)
    scope = get_scope_or_404(engagement.scope_id)
    out_of_scope = validate_targets_in_scope(payload.targets, scope_rules(scope))
    if out_of_scope:
        job = OffensiveValidationJob(**payload.model_dump(), state="blocked", blocked_reason="one or more targets are outside approved scope")
        store.offensive_validation_jobs[job.id] = job
        audit(
            "offensive_validation_job.blocked_out_of_scope",
            payload.requested_by,
            "offensive_validation_job",
            str(job.id),
            {"targets": ",".join(out_of_scope)},
        )
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"message": "targets outside approved scope", "targets": out_of_scope})
    job = OffensiveValidationJob(**payload.model_dump())
    profile_errors = validate_job_profile(job, engagement.rules)
    if profile_errors:
        job.state = "blocked"
        job.blocked_reason = "; ".join(profile_errors)
        store.offensive_validation_jobs[job.id] = job
        audit(
            "offensive_validation_job.blocked_by_rules",
            payload.requested_by,
            "offensive_validation_job",
            str(job.id),
            {"errors": job.blocked_reason},
        )
        raise HTTPException(
            status_code=status.HTTP_400_BAD_REQUEST,
            detail={"message": "profile is not permitted by the rules of engagement", "errors": profile_errors},
        )
    store.offensive_validation_jobs[job.id] = job
    audit("offensive_validation_job.queued", payload.requested_by, "offensive_validation_job", str(job.id), {"dry_run": str(payload.dry_run)})
    return job


@app.get("/offensive-validation-jobs", response_model=list[OffensiveValidationJob], deprecated=True)
def list_offensive_validation_jobs() -> list[OffensiveValidationJob]:
    return list(store.offensive_validation_jobs.values())


@app.post("/offensive-validation-jobs/{job_id}/dry-run-plan", response_model=OffensiveValidationPlan, deprecated=True)
def preview_offensive_validation_job(job_id: UUID) -> OffensiveValidationPlan:
    job = store.offensive_validation_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="offensive validation job not found")
    engagement = get_engagement_or_404(job.engagement_id)
    return build_offensive_validation_plan(job, engagement.rules)


@app.post("/offensive-validation-jobs/{job_id}/run", response_model=OffensiveValidationResult, deprecated=True)
def run_offensive_validation_job(job_id: UUID, confirm_active: bool = False) -> OffensiveValidationResult:
    job = store.offensive_validation_jobs.get(job_id)
    if job is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="offensive validation job not found")
    if job.state == "blocked":
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="blocked offensive validation job cannot run")
    engagement = get_engagement_or_404(job.engagement_id)
    if (
        job.profile == OffensiveValidationProfile.pentest_lab_aggressive
        and not job.dry_run
        and not confirm_active
    ):
        raise HTTPException(
            status_code=status.HTTP_409_CONFLICT,
            detail="active aggressive execution requires confirm_active=true after reviewing the dry-run plan",
        )
    scope = get_scope_or_404(engagement.scope_id)
    out_of_scope = validate_targets_in_scope(job.targets, scope_rules(scope))
    if out_of_scope:
        job.state = "blocked"
        job.blocked_reason = "one or more targets are outside approved scope"
        store.offensive_validation_jobs[job.id] = job
        audit("offensive_validation_job.blocked_out_of_scope_at_runtime", job.requested_by, "offensive_validation_job", str(job.id), {"targets": ",".join(out_of_scope)})
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"message": "targets outside approved scope", "targets": out_of_scope})

    job.state = "running"
    store.offensive_validation_jobs[job.id] = job
    audit("offensive_validation_job.started", job.requested_by, "offensive_validation_job", str(job.id), {"profile": job.profile})
    try:
        result = run_offensive_validation(job, engagement.rules)
        store.offensive_validation_results[result.id] = result
        job.state = "completed"
        job.completed_at = utcnow()
        store.offensive_validation_jobs[job.id] = job
        audit(
            "offensive_validation_job.completed",
            job.requested_by,
            "offensive_validation_job",
            str(job.id),
            {"validated_count": str(result.validated_count), "dry_run": str(result.dry_run)},
        )
        return result
    except Exception as exc:
        job.state = "failed"
        store.offensive_validation_jobs[job.id] = job
        audit("offensive_validation_job.failed", job.requested_by, "offensive_validation_job", str(job.id), {"error": str(exc)})
        raise HTTPException(status_code=status.HTTP_500_INTERNAL_SERVER_ERROR, detail="offensive validation job failed") from exc


@app.get("/offensive-validation-results", response_model=list[OffensiveValidationResult], deprecated=True)
def list_offensive_validation_results() -> list[OffensiveValidationResult]:
    return list(store.offensive_validation_results.values())


@app.post("/findings", response_model=Finding, status_code=status.HTTP_201_CREATED, deprecated=True)
def create_finding(payload: FindingCreate) -> Finding:
    if payload.asset_id not in store.assets:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="asset not found")
    finding = Finding(**payload.model_dump(), risk=calculate_risk(payload.risk_inputs))
    store.findings[finding.id] = finding
    audit("finding.created", "system", "finding", str(finding.id), {"asset_id": str(payload.asset_id)})
    return finding


@app.get("/findings", response_model=list[Finding], deprecated=True)
def list_findings() -> list[Finding]:
    return list(store.findings.values())


@app.get("/audit-events", response_model=list[AuditEvent], deprecated=True)
def list_audit_events() -> list[AuditEvent]:
    return list(store.audit_events)


@app.post("/ai/vulnerability-explanation", response_model=VulnerabilityExplanationResponse, deprecated=True)
def create_vulnerability_explanation(payload: VulnerabilityExplanationRequest) -> VulnerabilityExplanationResponse:
    try:
        response = explain_vulnerability(payload)
    except OllamaUnavailableError as exc:
        response = fallback_explanation(payload, str(exc))
    audit("ai.vulnerability_explanation.created", "system", "ai", settings.ollama_model, {"asset": payload.asset})
    return response


app.include_router(v1_router)
