from __future__ import annotations

from collections.abc import Iterator, MutableMapping, Sequence
from typing import Any, Generic, TypeVar
from uuid import UUID

from pydantic import BaseModel
from sqlalchemy import delete, select

from app.config import settings
from app.database import (
    AssetRow,
    AuditEventRow,
    AuthSessionRow,
    CampaignEventRow,
    CampaignRow,
    CampaignStageRow,
    CredentialProfileRow,
    EngagementRow,
    FindingCommentRow,
    FindingOccurrenceRow,
    FindingRow,
    IntelligenceCacheRow,
    OffensiveJobRow,
    OffensiveResultRow,
    ReportRow,
    ScanJobRow,
    ScanResultRow,
    ScopeRow,
    SessionLocal,
    UserRow,
    init_db,
)
from app.schemas import (
    Asset,
    AuditEvent,
    Engagement,
    Finding,
    OffensiveValidationJob,
    OffensiveValidationResult,
    ScanJob,
    ScanRunResult,
    Scope,
)
from app.v1_schemas import (
    AuthSession,
    Campaign,
    CampaignEvent,
    CampaignStage,
    CredentialProfile,
    FindingComment,
    FindingOccurrence,
    IntelligenceRecord,
    Report,
    User,
)


K = TypeVar("K")
V = TypeVar("V", bound=BaseModel)


def _key(value: UUID | str) -> str:
    return str(value)


class PersistentMapping(MutableMapping[K, V], Generic[K, V]):
    def __init__(self, row_type: type[Any], schema_type: type[V]) -> None:
        self.row_type = row_type
        self.schema_type = schema_type

    def __getitem__(self, key: K) -> V:
        value = self.get(key)
        if value is None:
            raise KeyError(key)
        return value

    def get(self, key: K, default: V | None = None) -> V | None:
        with SessionLocal() as session:
            row = session.get(self.row_type, _key(key))
            if row is None:
                return default
            return self.schema_type.model_validate(row.payload)

    def __setitem__(self, key: K, value: V) -> None:
        payload = value.model_dump(mode="json")
        with SessionLocal.begin() as session:
            row = session.get(self.row_type, _key(key))
            if row is None:
                session.add(self.row_type(id=_key(key), payload=payload))
            else:
                row.payload = payload

    def __delitem__(self, key: K) -> None:
        with SessionLocal.begin() as session:
            row = session.get(self.row_type, _key(key))
            if row is None:
                raise KeyError(key)
            session.delete(row)

    def __iter__(self) -> Iterator[K]:
        with SessionLocal() as session:
            ids = session.scalars(select(self.row_type.id)).all()
        return iter(ids)  # type: ignore[return-value]

    def __len__(self) -> int:
        with SessionLocal() as session:
            return len(session.scalars(select(self.row_type.id)).all())

    def values(self) -> list[V]:  # type: ignore[override]
        with SessionLocal() as session:
            rows = session.scalars(select(self.row_type).order_by(self.row_type.created_at)).all()
            return [self.schema_type.model_validate(row.payload) for row in rows]

    def clear(self) -> None:
        with SessionLocal.begin() as session:
            session.execute(delete(self.row_type))


class AuditCollection(Sequence[AuditEvent]):
    def __init__(self, mapping: PersistentMapping[str, AuditEvent]) -> None:
        self.mapping = mapping

    def append(self, event: AuditEvent) -> None:
        self.mapping[str(event.id)] = event

    def clear(self) -> None:
        self.mapping.clear()

    def __iter__(self) -> Iterator[AuditEvent]:
        return iter(self.mapping.values())

    def __len__(self) -> int:
        return len(self.mapping)

    def __getitem__(self, index: int) -> AuditEvent:
        return self.mapping.values()[index]


class PersistentStore:
    def __init__(self) -> None:
        if settings.database_url.startswith("sqlite"):
            init_db()
        self.scopes = PersistentMapping[UUID, Scope](ScopeRow, Scope)
        self.assets = PersistentMapping[UUID, Asset](AssetRow, Asset)
        self.scan_jobs = PersistentMapping[UUID, ScanJob](ScanJobRow, ScanJob)
        self.scan_results = PersistentMapping[UUID, ScanRunResult](ScanResultRow, ScanRunResult)
        self.findings = PersistentMapping[UUID, Finding](FindingRow, Finding)
        self.engagements = PersistentMapping[UUID, Engagement](EngagementRow, Engagement)
        self.offensive_validation_jobs = PersistentMapping[UUID, OffensiveValidationJob](OffensiveJobRow, OffensiveValidationJob)
        self.offensive_validation_results = PersistentMapping[UUID, OffensiveValidationResult](OffensiveResultRow, OffensiveValidationResult)
        audit_mapping = PersistentMapping[str, AuditEvent](AuditEventRow, AuditEvent)
        self.audit_events = AuditCollection(audit_mapping)
        self.users = PersistentMapping[UUID, User](UserRow, User)
        self.auth_sessions = PersistentMapping[str, AuthSession](AuthSessionRow, AuthSession)
        self.campaigns = PersistentMapping[UUID, Campaign](CampaignRow, Campaign)
        self.campaign_stages = PersistentMapping[UUID, CampaignStage](CampaignStageRow, CampaignStage)
        self.campaign_events = PersistentMapping[UUID, CampaignEvent](CampaignEventRow, CampaignEvent)
        self.credential_profiles = PersistentMapping[UUID, CredentialProfile](CredentialProfileRow, CredentialProfile)
        self.reports = PersistentMapping[UUID, Report](ReportRow, Report)
        self.finding_occurrences = PersistentMapping[UUID, FindingOccurrence](FindingOccurrenceRow, FindingOccurrence)
        self.finding_comments = PersistentMapping[UUID, FindingComment](FindingCommentRow, FindingComment)
        self.intelligence_cache = PersistentMapping[str, IntelligenceRecord](IntelligenceCacheRow, IntelligenceRecord)

    def reset(self) -> None:
        for collection in (
            self.finding_comments,
            self.finding_occurrences,
            self.reports,
            self.credential_profiles,
            self.campaign_events,
            self.campaign_stages,
            self.campaigns,
            self.auth_sessions,
            self.users,
            self.audit_events,
            self.offensive_validation_results,
            self.offensive_validation_jobs,
            self.engagements,
            self.findings,
            self.scan_results,
            self.scan_jobs,
            self.assets,
            self.scopes,
        ):
            collection.clear()

    def reset_operational_data(self) -> None:
        for collection in (
            self.finding_comments,
            self.finding_occurrences,
            self.reports,
            self.credential_profiles,
            self.campaign_events,
            self.campaign_stages,
            self.campaigns,
            self.audit_events,
            self.offensive_validation_results,
            self.offensive_validation_jobs,
            self.engagements,
            self.findings,
            self.scan_results,
            self.scan_jobs,
            self.assets,
            self.scopes,
        ):
            collection.clear()


store = PersistentStore()
