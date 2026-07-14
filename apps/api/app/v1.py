from __future__ import annotations

import asyncio
from ipaddress import ip_address
from pathlib import Path
from uuid import UUID

from fastapi import APIRouter, Depends, HTTPException, Query, Request, Response, status
from fastapi.responses import FileResponse, StreamingResponse

from app.auth import (
    AuthContext,
    auth_response,
    create_session,
    current_context,
    delete_session,
    find_user_by_email,
    hash_password,
    public_user,
    require_roles,
    set_session_cookie,
    verify_password,
)
from app.campaigns import TERMINAL_STATES, differential_credentials_error, host_from_target, initialize_campaign_stages, scope_rules
from app.config import settings
from app.coordination import mark_campaign_cancelled
from app.intel import sync_intelligence
from app.reporting import findings_csv, generate_report
from app.schemas import Asset, AuditEvent, Scope, ScopeCreate, ScopeState
from app.scope import is_target_in_scope
from app.secrets import encrypt_secret
from app.store import store
from app.tasks import dispatch_campaign
from app.v1_schemas import (
    AuthResponse,
    Campaign,
    CampaignCreate,
    CampaignProfile,
    CampaignState,
    CredentialProfile,
    CredentialProfileCreate,
    CredentialProfilePublic,
    DemoSeedResponse,
    FindingBulkUpdate,
    FindingComment,
    FindingCommentCreate,
    FindingUpdate,
    LoginRequest,
    MetaResponse,
    OverviewMetrics,
    Page,
    PasswordReset,
    Report,
    ReportCreate,
    StageState,
    User,
    UserCreate,
    UserPublic,
    UserRole,
)
from app.version import APP_NAME, __version__


router = APIRouter(prefix="/api/v1", tags=["v1"])


def audit(action: str, context: AuthContext, entity_type: str, entity_id: str, details: dict[str, str] | None = None) -> None:
    store.audit_events.append(
        AuditEvent(
            action=action,
            actor=context.user.email,
            entity_type=entity_type,
            entity_id=entity_id,
            details=details or {},
        )
    )


def paginate(items: list, page: int, page_size: int):
    start = (page - 1) * page_size
    return items[start : start + page_size]


@router.get("/meta", response_model=MetaResponse)
def metadata() -> MetaResponse:
    return MetaResponse(name=APP_NAME, version=__version__, demo_enabled=settings.demo_mode)


@router.post("/auth/login", response_model=AuthResponse)
def login(payload: LoginRequest, response: Response) -> AuthResponse:
    if not settings.auth_enabled:
        from app.auth import authenticate_token

        return auth_response(authenticate_token(None))  # type: ignore[arg-type]
    user = find_user_by_email(payload.email)
    if user is None or not user.active or not verify_password(user.password_hash, payload.password):
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="invalid credentials")
    raw_token, session = create_session(user)
    set_session_cookie(response, raw_token)
    return AuthResponse(user=public_user(user), csrf_token=session.csrf_token, auth_enabled=True)


@router.post("/auth/logout", status_code=status.HTTP_204_NO_CONTENT)
def logout(request: Request, response: Response, context: AuthContext = Depends(current_context)) -> Response:
    delete_session(request.cookies.get("boundedscan_session"))
    response.delete_cookie("boundedscan_session", path="/")
    return response


@router.get("/auth/me", response_model=AuthResponse)
def me(context: AuthContext = Depends(current_context)) -> AuthResponse:
    return auth_response(context)


@router.get("/users", response_model=list[UserPublic])
def list_users(context: AuthContext = Depends(require_roles(UserRole.admin))) -> list[UserPublic]:
    return [public_user(user) for user in store.users.values()]


@router.post("/users", response_model=UserPublic, status_code=status.HTTP_201_CREATED)
def create_user(payload: UserCreate, context: AuthContext = Depends(require_roles(UserRole.admin))) -> UserPublic:
    if find_user_by_email(payload.email):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="user email already exists")
    user = User(
        email=payload.email.strip().lower(),
        display_name=payload.display_name,
        role=payload.role,
        password_hash=hash_password(payload.password),
    )
    store.users[user.id] = user
    audit("user.created", context, "user", str(user.id), {"role": user.role.value})
    return public_user(user)


@router.post("/users/{user_id}/reset-password", status_code=status.HTTP_204_NO_CONTENT)
def reset_password(user_id: UUID, payload: PasswordReset, context: AuthContext = Depends(require_roles(UserRole.admin))) -> Response:
    user = store.users.get(user_id)
    if user is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="user not found")
    user.password_hash = hash_password(payload.password)
    store.users[user.id] = user
    audit("user.password_reset", context, "user", str(user.id))
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.get("/overview", response_model=OverviewMetrics)
def overview(context: AuthContext = Depends(current_context)) -> OverviewMetrics:
    findings = store.findings.values()
    campaigns = store.campaigns.values()
    scopes = store.scopes.values()
    assets = store.assets.values()
    covered_scopes = {asset.scope_id for asset in assets}
    return OverviewMetrics(
        scopes=len(scopes),
        assets=len(assets),
        campaigns=len(campaigns),
        campaigns_running=sum(1 for campaign in campaigns if campaign.state == CampaignState.running),
        findings_open=sum(1 for finding in findings if finding.status not in {"resolved", "false_positive"}),
        findings_high=sum(1 for finding in findings if finding.risk.band in {"high", "critical"} and finding.status != "resolved"),
        findings_resolved=sum(1 for finding in findings if finding.status == "resolved"),
        coverage_percent=round((len(covered_scopes) / len(scopes)) * 100) if scopes else 0,
    )


@router.get("/scopes", response_model=Page[Scope])
def scopes(page: int = Query(1, ge=1), page_size: int = Query(25, ge=1, le=100), context: AuthContext = Depends(current_context)) -> Page[Scope]:
    items = store.scopes.values()
    return Page(items=paginate(items, page, page_size), total=len(items), page=page, page_size=page_size)


@router.post("/scopes", response_model=Scope, status_code=status.HTTP_201_CREATED)
def create_scope(payload: ScopeCreate, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> Scope:
    scope = Scope(**payload.model_dump())
    store.scopes[scope.id] = scope
    audit("scope.created", context, "scope", str(scope.id), {"approval_ref": scope.approval_ref})
    return scope


@router.get("/assets", response_model=Page[Asset])
def assets(
    query: str | None = None,
    environment: str | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    context: AuthContext = Depends(current_context),
) -> Page[Asset]:
    items = store.assets.values()
    if query:
        items = [item for item in items if query.lower() in item.value.lower()]
    if environment:
        items = [item for item in items if item.environment == environment]
    return Page(items=paginate(items, page, page_size), total=len(items), page=page, page_size=page_size)


@router.get("/assets/{asset_id}")
def asset_detail(asset_id: UUID, context: AuthContext = Depends(current_context)) -> dict:
    asset = store.assets.get(asset_id)
    if asset is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="asset not found")
    findings = [finding for finding in store.findings.values() if finding.asset_id == asset_id]
    return {"asset": asset.model_dump(mode="json"), "findings": [item.model_dump(mode="json") for item in findings]}


@router.post("/campaigns", response_model=Campaign, status_code=status.HTTP_201_CREATED)
def create_campaign(payload: CampaignCreate, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> Campaign:
    scope = store.scopes.get(payload.scope_id)
    if scope is None or scope.state != ScopeState.approved:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="scope is not approved")
    invalid = [target for target in payload.targets if not is_target_in_scope(host_from_target(target), scope_rules(scope))]
    if invalid:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail={"message": "targets outside scope", "targets": invalid})
    credential_error = differential_credentials_error(payload)
    if credential_error:
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail=credential_error)
    if payload.profile == CampaignProfile.pentest_lab_aggressive and payload.environment == "production":
        raise HTTPException(status_code=status.HTTP_400_BAD_REQUEST, detail="aggressive profile is blocked in production")
    if payload.profile == CampaignProfile.pentest_lab_aggressive:
        engagement = store.engagements.get(payload.engagement_id) if payload.engagement_id else None
        if engagement is None or engagement.state != "approved" or engagement.scope_id != payload.scope_id:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="aggressive campaigns require an approved engagement for the same scope")
        if engagement.rules.environment == "production" or engagement.rules.kill_switch:
            raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="engagement rules block aggressive execution")
    campaign = Campaign(**payload.model_dump(), created_by=context.user.id)
    store.campaigns[campaign.id] = campaign
    initialize_campaign_stages(campaign)
    audit("campaign.created", context, "campaign", str(campaign.id), {"profile": campaign.profile.value})
    return campaign


@router.post("/campaigns/plan")
def campaign_plan(payload: CampaignCreate, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> dict:
    scope = store.scopes.get(payload.scope_id)
    warnings: list[str] = []
    executable = True
    if scope is None or scope.state != ScopeState.approved:
        warnings.append("Scope no aprobado")
        executable = False
    elif any(not is_target_in_scope(host_from_target(target), scope_rules(scope)) for target in payload.targets):
        warnings.append("Uno o más targets están fuera de scope")
        executable = False
    if payload.profile == CampaignProfile.pentest_lab_aggressive:
        engagement = store.engagements.get(payload.engagement_id) if payload.engagement_id else None
        if payload.environment == "production":
            warnings.append("El perfil agresivo está bloqueado en producción")
            executable = False
        if engagement is None or engagement.state != "approved" or engagement.scope_id != payload.scope_id:
            warnings.append("Falta un engagement aprobado para el mismo scope")
            executable = False
    credential_error = differential_credentials_error(payload)
    if credential_error:
        warnings.append(credential_error)
        executable = False
    per_target = 8 if payload.profile == CampaignProfile.web_baseline else 32
    estimated = min(payload.max_requests, len(payload.targets) * per_target)
    return {
        "executable": executable,
        "estimated_requests": estimated,
        "request_budget": payload.max_requests,
        "rate_limit_rps": payload.rate_limit_rps,
        "max_crawl_depth": payload.max_crawl_depth,
        "stages": ["scope", "discovery", "probing", "crawl", "templates", "normalization", "intelligence", "reporting"],
        "warnings": warnings,
    }


@router.get("/campaigns", response_model=Page[Campaign])
def campaigns(
    state: CampaignState | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    context: AuthContext = Depends(current_context),
) -> Page[Campaign]:
    items = list(reversed(store.campaigns.values()))
    if state:
        items = [item for item in items if item.state == state]
    return Page(items=paginate(items, page, page_size), total=len(items), page=page, page_size=page_size)


@router.get("/campaigns/{campaign_id}")
def campaign_detail(campaign_id: UUID, context: AuthContext = Depends(current_context)) -> dict:
    campaign = store.campaigns.get(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")
    stages = sorted(
        [stage for stage in store.campaign_stages.values() if stage.campaign_id == campaign_id],
        key=lambda item: item.position,
    )
    return {"campaign": campaign.model_dump(mode="json"), "stages": [stage.model_dump(mode="json") for stage in stages]}


@router.post("/campaigns/{campaign_id}/run", status_code=status.HTTP_202_ACCEPTED)
def run_campaign(campaign_id: UUID, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> dict[str, str]:
    campaign = store.campaigns.get(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")
    if campaign.state in {CampaignState.running, CampaignState.queued, CampaignState.cancelling}:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="campaign is already active")
    campaign.state = CampaignState.queued
    campaign.progress = 0
    campaign.current_stage = None
    campaign.endpoints_discovered = 0
    campaign.findings_created = 0
    campaign.error = None
    campaign.completed_at = None
    store.campaigns[campaign.id] = campaign
    for stage in store.campaign_stages.values():
        if stage.campaign_id != campaign.id:
            continue
        stage.state = StageState.pending
        stage.started_at = None
        stage.completed_at = None
        stage.item_count = 0
        stage.message = ""
        store.campaign_stages[stage.id] = stage
    task_id = dispatch_campaign(str(campaign.id))
    audit("campaign.queued", context, "campaign", str(campaign.id), {"task_id": task_id})
    return {"campaign_id": str(campaign.id), "task_id": task_id, "state": campaign.state.value}


@router.post("/campaigns/{campaign_id}/cancel", status_code=status.HTTP_202_ACCEPTED)
def cancel_campaign(campaign_id: UUID, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> dict[str, str]:
    campaign = store.campaigns.get(campaign_id)
    if campaign is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")
    if campaign.state not in {CampaignState.running, CampaignState.queued}:
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="campaign is not active")
    campaign.state = CampaignState.cancelling
    store.campaigns[campaign.id] = campaign
    mark_campaign_cancelled(str(campaign.id))
    audit("campaign.cancelling", context, "campaign", str(campaign.id))
    return {"campaign_id": str(campaign.id), "state": campaign.state.value}


@router.get("/campaigns/{campaign_id}/events")
async def campaign_events(campaign_id: UUID, context: AuthContext = Depends(current_context)) -> StreamingResponse:
    if store.campaigns.get(campaign_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="campaign not found")

    async def stream():
        sent: set[UUID] = set()
        while True:
            events = sorted(
                [event for event in store.campaign_events.values() if event.campaign_id == campaign_id],
                key=lambda item: item.created_at,
            )
            for event in events:
                if event.id in sent:
                    continue
                sent.add(event.id)
                yield f"event: {event.event_type}\ndata: {event.model_dump_json()}\n\n"
            campaign = store.campaigns.get(campaign_id)
            if campaign is None or (campaign.state in TERMINAL_STATES and len(sent) >= len(events)):
                break
            yield ": keep-alive\n\n"
            await asyncio.sleep(0.75)

    return StreamingResponse(stream(), media_type="text/event-stream", headers={"Cache-Control": "no-cache"})


@router.get("/findings", response_model=Page)
def findings(
    query: str | None = None,
    risk: str | None = None,
    finding_status: str | None = Query(None, alias="status"),
    campaign_id: UUID | None = None,
    page: int = Query(1, ge=1),
    page_size: int = Query(25, ge=1, le=100),
    context: AuthContext = Depends(current_context),
) -> Page:
    items = list(reversed(store.findings.values()))
    if query:
        items = [item for item in items if query.lower() in f"{item.title} {item.endpoint or ''}".lower()]
    if risk:
        items = [item for item in items if item.risk.band == risk]
    if finding_status:
        items = [item for item in items if item.status == finding_status]
    if campaign_id:
        items = [item for item in items if item.campaign_id == campaign_id]
    return Page(items=[item.model_dump(mode="json") for item in paginate(items, page, page_size)], total=len(items), page=page, page_size=page_size)


@router.get("/findings/{finding_id}")
def finding_detail(finding_id: UUID, context: AuthContext = Depends(current_context)) -> dict:
    finding = store.findings.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    asset = store.assets.get(finding.asset_id)
    occurrences = [item for item in store.finding_occurrences.values() if item.finding_id == finding_id]
    comments = [item for item in store.finding_comments.values() if item.finding_id == finding_id]
    return {
        "finding": finding.model_dump(mode="json"),
        "asset": asset.model_dump(mode="json") if asset else None,
        "occurrences": [item.model_dump(mode="json") for item in occurrences],
        "comments": [item.model_dump(mode="json") for item in comments],
    }


@router.patch("/findings/{finding_id}")
def update_finding(finding_id: UUID, payload: FindingUpdate, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator, UserRole.reviewer))):
    finding = store.findings.get(finding_id)
    if finding is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    if payload.status is not None:
        finding.status = payload.status
    if payload.assignee is not None:
        finding.assignee = payload.assignee
    store.findings[finding.id] = finding
    audit("finding.updated", context, "finding", str(finding.id), payload.model_dump(exclude_none=True))
    return finding


@router.patch("/findings")
def bulk_update_findings(payload: FindingBulkUpdate, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator, UserRole.reviewer))) -> dict[str, int]:
    updated = 0
    for finding_id in payload.finding_ids:
        finding = store.findings.get(finding_id)
        if finding is None:
            continue
        if payload.status is not None:
            finding.status = payload.status
        if payload.assignee is not None:
            finding.assignee = payload.assignee
        store.findings[finding.id] = finding
        updated += 1
    audit("finding.bulk_updated", context, "finding", "bulk", {"count": str(updated)})
    return {"updated": updated}


@router.post("/findings/{finding_id}/comments", response_model=FindingComment, status_code=status.HTTP_201_CREATED)
def add_finding_comment(finding_id: UUID, payload: FindingCommentCreate, context: AuthContext = Depends(current_context)) -> FindingComment:
    if store.findings.get(finding_id) is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="finding not found")
    comment = FindingComment(finding_id=finding_id, author_id=context.user.id, body=payload.body)
    store.finding_comments[comment.id] = comment
    audit("finding.comment_added", context, "finding", str(finding_id))
    return comment


@router.get("/findings-export.csv")
def export_findings(context: AuthContext = Depends(current_context)) -> StreamingResponse:
    return StreamingResponse(iter([findings_csv()]), media_type="text/csv", headers={"Content-Disposition": "attachment; filename=boundedscan-findings.csv"})


@router.get("/credentials", response_model=list[CredentialProfilePublic])
def credential_profiles(context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> list[CredentialProfilePublic]:
    return [CredentialProfilePublic(**item.model_dump(exclude={"encrypted_secret"})) for item in store.credential_profiles.values()]


@router.post("/credentials", response_model=CredentialProfilePublic, status_code=status.HTTP_201_CREATED)
def create_credential_profile(payload: CredentialProfileCreate, context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> CredentialProfilePublic:
    allowed = any(is_target_in_scope(payload.allowed_host, scope_rules(scope)) for scope in store.scopes.values() if scope.state == ScopeState.approved)
    if not allowed:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="credential host is outside approved scopes")
    profile = CredentialProfile(
        name=payload.name,
        allowed_host=payload.allowed_host.lower(),
        kind=payload.kind,
        header_name=payload.header_name,
        encrypted_secret=encrypt_secret(payload.secret_value),
        created_by=context.user.id,
    )
    store.credential_profiles[profile.id] = profile
    audit("credential.created", context, "credential", str(profile.id), {"host": profile.allowed_host})
    return CredentialProfilePublic(**profile.model_dump(exclude={"encrypted_secret"}))


@router.delete("/credentials/{credential_id}", status_code=status.HTTP_204_NO_CONTENT)
def delete_credential_profile(
    credential_id: UUID,
    context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator)),
) -> Response:
    profile = store.credential_profiles.get(credential_id)
    if profile is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="credential profile not found")
    if context.user.role != UserRole.admin and profile.created_by != context.user.id:
        raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="credential profile belongs to another user")
    del store.credential_profiles[credential_id]
    audit("credential.revoked", context, "credential", str(credential_id), {"host": profile.allowed_host})
    return Response(status_code=status.HTTP_204_NO_CONTENT)


@router.post("/reports", response_model=Report, status_code=status.HTTP_201_CREATED)
def create_report(payload: ReportCreate, context: AuthContext = Depends(current_context)) -> Report:
    try:
        report = generate_report(payload, context.user.id)
    except ValueError as exc:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail=str(exc)) from exc
    audit("report.created", context, "report", str(report.id), {"format": report.format.value})
    return report


@router.get("/reports", response_model=list[Report])
def reports(context: AuthContext = Depends(current_context)) -> list[Report]:
    return list(reversed(store.reports.values()))


@router.get("/reports/{report_id}/download")
def download_report(report_id: UUID, context: AuthContext = Depends(current_context)) -> FileResponse:
    report = store.reports.get(report_id)
    if report is None or not Path(report.path).exists():
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="report not found")
    media = {"pdf": "application/pdf", "html": "text/html", "json": "application/json"}[report.format.value]
    return FileResponse(report.path, media_type=media, filename=Path(report.path).name)


@router.get("/audit", response_model=Page[AuditEvent])
def audit_events(page: int = Query(1, ge=1), page_size: int = Query(50, ge=1, le=200), context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.reviewer))) -> Page[AuditEvent]:
    items = list(reversed(list(store.audit_events)))
    return Page(items=paginate(items, page, page_size), total=len(items), page=page, page_size=page_size)


@router.get("/intelligence")
def intelligence_status(context: AuthContext = Depends(current_context)) -> dict:
    records = store.intelligence_cache.values()
    return {"records": [record.model_dump(mode="json") for record in records], "offline": settings.intel_offline}


@router.post("/intelligence/sync")
def intelligence_sync(context: AuthContext = Depends(require_roles(UserRole.admin, UserRole.operator))) -> dict:
    result = sync_intelligence()
    audit("intelligence.synced", context, "intelligence", "catalog", {key: str(value) for key, value in result.items()})
    return result


@router.post("/demo/reset", response_model=DemoSeedResponse)
def reset_demo(context: AuthContext = Depends(require_roles(UserRole.admin))) -> DemoSeedResponse:
    if not settings.demo_mode and settings.auth_enabled:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="demo mode is disabled")
    store.reset_operational_data()
    demo_targets = settings.demo_target_list
    scope_targets = []
    for target in demo_targets:
        host = host_from_target(target)
        try:
            address = ip_address(host)
            scope_targets.append({"kind": "cidr", "value": f"{address}/{address.max_prefixlen}"})
        except ValueError:
            scope_targets.append({"kind": "domain", "value": host})
    scope = Scope(
        name="Laboratorio web aislado",
        owner=context.user.email,
        approved_by=context.user.email,
        approval_ref="DEMO-LOCAL-ONLY",
        targets=scope_targets,
        rate_limit_rps=5,
    )
    store.scopes[scope.id] = scope
    campaign = Campaign(
        name="Campaña guiada BoundedScan",
        scope_id=scope.id,
        targets=demo_targets,
        profile=CampaignProfile.web_deep_non_destructive,
        environment="lab",
        rate_limit_rps=5,
        max_requests=250,
        max_crawl_depth=2,
        max_urls=250,
        created_by=context.user.id,
    )
    store.campaigns[campaign.id] = campaign
    initialize_campaign_stages(campaign)
    audit("demo.reset", context, "campaign", str(campaign.id))
    return DemoSeedResponse(
        scope_id=scope.id,
        campaign_id=campaign.id,
        targets=campaign.targets,
        message="Laboratorio preparado. Ejecuta la campaña para generar resultados reales.",
    )
