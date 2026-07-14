from __future__ import annotations

from datetime import datetime
from enum import Enum
from typing import Generic, Literal, TypeVar
from uuid import UUID, uuid4

from pydantic import BaseModel, Field

from app.timeutils import utcnow


class UserRole(str, Enum):
    admin = "admin"
    operator = "operator"
    reviewer = "reviewer"


class UserCreate(BaseModel):
    email: str = Field(min_length=5, max_length=254)
    display_name: str = Field(min_length=2, max_length=120)
    role: UserRole = UserRole.operator
    password: str = Field(min_length=12, max_length=256)


class User(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    email: str
    display_name: str
    role: UserRole
    password_hash: str
    active: bool = True
    created_at: datetime = Field(default_factory=utcnow)
    last_login_at: datetime | None = None


class UserPublic(BaseModel):
    id: UUID
    email: str
    display_name: str
    role: UserRole
    active: bool
    created_at: datetime
    last_login_at: datetime | None = None


class LoginRequest(BaseModel):
    email: str
    password: str


class PasswordReset(BaseModel):
    password: str = Field(min_length=12, max_length=256)


class AuthSession(BaseModel):
    id: str
    user_id: UUID
    csrf_token: str
    created_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime


class AuthResponse(BaseModel):
    user: UserPublic
    csrf_token: str
    auth_enabled: bool = True


class MetaResponse(BaseModel):
    name: str
    version: str
    demo_enabled: bool


class CampaignProfile(str, Enum):
    web_baseline = "web_baseline"
    web_deep_non_destructive = "web_deep_non_destructive"
    pentest_lab_aggressive = "pentest_lab_aggressive"


class CampaignState(str, Enum):
    draft = "draft"
    queued = "queued"
    running = "running"
    cancelling = "cancelling"
    cancelled = "cancelled"
    completed = "completed"
    failed = "failed"


class StageState(str, Enum):
    pending = "pending"
    running = "running"
    completed = "completed"
    skipped = "skipped"
    failed = "failed"
    cancelled = "cancelled"


class CampaignCreate(BaseModel):
    name: str = Field(min_length=3, max_length=160)
    scope_id: UUID
    targets: list[str] = Field(min_length=1, max_length=100)
    profile: CampaignProfile = CampaignProfile.web_baseline
    environment: Literal["lab", "staging", "production"] = "staging"
    rate_limit_rps: int = Field(default=5, ge=1, le=20)
    max_requests: int = Field(default=500, ge=10, le=10_000)
    max_crawl_depth: int = Field(default=2, ge=0, le=2)
    max_urls: int = Field(default=500, ge=10, le=5_000)
    credential_profile_id: UUID | None = None
    comparison_credential_profile_id: UUID | None = None
    engagement_id: UUID | None = None
    schedule_cron: str | None = Field(default=None, max_length=100)


class Campaign(CampaignCreate):
    id: UUID = Field(default_factory=uuid4)
    state: CampaignState = CampaignState.draft
    created_by: UUID | None = None
    created_at: datetime = Field(default_factory=utcnow)
    updated_at: datetime = Field(default_factory=utcnow)
    started_at: datetime | None = None
    completed_at: datetime | None = None
    current_stage: str | None = None
    progress: int = Field(default=0, ge=0, le=100)
    endpoints_discovered: int = 0
    findings_created: int = 0
    error: str | None = None
    last_run_at: datetime | None = None
    next_run_at: datetime | None = None


class CampaignStage(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    campaign_id: UUID
    name: str
    position: int
    state: StageState = StageState.pending
    started_at: datetime | None = None
    completed_at: datetime | None = None
    item_count: int = 0
    message: str = ""


class CampaignEvent(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    campaign_id: UUID
    event_type: str
    message: str
    progress: int = Field(ge=0, le=100)
    stage: str | None = None
    created_at: datetime = Field(default_factory=utcnow)


class CredentialProfileCreate(BaseModel):
    name: str = Field(min_length=3, max_length=120)
    allowed_host: str = Field(min_length=1, max_length=253)
    kind: Literal["header", "cookie"]
    header_name: str | None = Field(default=None, max_length=100)
    secret_value: str = Field(min_length=1, max_length=8_000)


class CredentialProfile(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    name: str
    allowed_host: str
    kind: Literal["header", "cookie"]
    header_name: str | None = None
    encrypted_secret: str
    created_by: UUID | None = None
    created_at: datetime = Field(default_factory=utcnow)


class CredentialProfilePublic(BaseModel):
    id: UUID
    name: str
    allowed_host: str
    kind: Literal["header", "cookie"]
    header_name: str | None = None
    created_by: UUID | None = None
    created_at: datetime


class FindingOccurrence(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    finding_id: UUID
    campaign_id: UUID
    evidence_hash: str
    observed_at: datetime = Field(default_factory=utcnow)


class FindingUpdate(BaseModel):
    status: Literal[
        "open",
        "acknowledged",
        "in_progress",
        "pending_verification",
        "resolved",
        "accepted_risk",
        "false_positive",
    ] | None = None
    assignee: str | None = Field(default=None, max_length=254)


class FindingBulkUpdate(FindingUpdate):
    finding_ids: list[UUID] = Field(min_length=1, max_length=250)


class FindingCommentCreate(BaseModel):
    body: str = Field(min_length=1, max_length=4_000)


class FindingComment(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    finding_id: UUID
    author_id: UUID | None = None
    body: str
    created_at: datetime = Field(default_factory=utcnow)


class ReportFormat(str, Enum):
    html = "html"
    pdf = "pdf"
    json = "json"


class ReportCreate(BaseModel):
    campaign_id: UUID
    format: ReportFormat = ReportFormat.pdf
    audience: Literal["technical", "executive"] = "technical"


class Report(BaseModel):
    id: UUID = Field(default_factory=uuid4)
    campaign_id: UUID
    format: ReportFormat
    audience: Literal["technical", "executive"]
    path: str
    created_by: UUID | None = None
    created_at: datetime = Field(default_factory=utcnow)


class DemoSeedResponse(BaseModel):
    scope_id: UUID
    campaign_id: UUID
    targets: list[str]
    message: str


T = TypeVar("T")


class Page(BaseModel, Generic[T]):
    items: list[T]
    total: int
    page: int
    page_size: int


class OverviewMetrics(BaseModel):
    scopes: int
    assets: int
    campaigns: int
    campaigns_running: int
    findings_open: int
    findings_high: int
    findings_resolved: int
    coverage_percent: int


class IntelligenceRecord(BaseModel):
    id: str
    source: str
    payload: dict
    fetched_at: datetime = Field(default_factory=utcnow)
    expires_at: datetime | None = None
