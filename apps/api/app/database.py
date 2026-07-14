from __future__ import annotations

import time
from datetime import datetime

from sqlalchemy import JSON, DateTime, String, create_engine, text
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column, sessionmaker

from app.config import settings
from app.timeutils import utcnow


class Base(DeclarativeBase):
    pass


class JsonRecordMixin:
    id: Mapped[str] = mapped_column(String(80), primary_key=True)
    payload: Mapped[dict] = mapped_column(JSON, nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, nullable=False)
    updated_at: Mapped[datetime] = mapped_column(DateTime, default=utcnow, onupdate=utcnow, nullable=False)


class ScopeRow(JsonRecordMixin, Base):
    __tablename__ = "scopes"


class AssetRow(JsonRecordMixin, Base):
    __tablename__ = "assets"


class ScanJobRow(JsonRecordMixin, Base):
    __tablename__ = "scan_jobs"


class ScanResultRow(JsonRecordMixin, Base):
    __tablename__ = "scan_results"


class FindingRow(JsonRecordMixin, Base):
    __tablename__ = "findings"


class EngagementRow(JsonRecordMixin, Base):
    __tablename__ = "engagements"


class OffensiveJobRow(JsonRecordMixin, Base):
    __tablename__ = "offensive_validation_jobs"


class OffensiveResultRow(JsonRecordMixin, Base):
    __tablename__ = "offensive_validation_results"


class AuditEventRow(JsonRecordMixin, Base):
    __tablename__ = "audit_events"


class UserRow(JsonRecordMixin, Base):
    __tablename__ = "users"


class AuthSessionRow(JsonRecordMixin, Base):
    __tablename__ = "auth_sessions"


class CampaignRow(JsonRecordMixin, Base):
    __tablename__ = "campaigns"


class CampaignStageRow(JsonRecordMixin, Base):
    __tablename__ = "campaign_stages"


class CampaignEventRow(JsonRecordMixin, Base):
    __tablename__ = "campaign_events"


class CredentialProfileRow(JsonRecordMixin, Base):
    __tablename__ = "credential_profiles"


class ReportRow(JsonRecordMixin, Base):
    __tablename__ = "reports"


class FindingOccurrenceRow(JsonRecordMixin, Base):
    __tablename__ = "finding_occurrences"


class FindingCommentRow(JsonRecordMixin, Base):
    __tablename__ = "finding_comments"


class IntelligenceCacheRow(JsonRecordMixin, Base):
    __tablename__ = "intelligence_cache"


connect_args = {"check_same_thread": False} if settings.database_url.startswith("sqlite") else {}
engine = create_engine(settings.database_url, pool_pre_ping=True, connect_args=connect_args)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def init_db(retries: int = 1, delay_seconds: float = 1.0) -> None:
    last_error: Exception | None = None
    for attempt in range(retries):
        try:
            Base.metadata.create_all(engine)
            return
        except Exception as exc:
            last_error = exc
            if attempt + 1 < retries:
                time.sleep(delay_seconds)
    if last_error:
        raise last_error


def database_ready() -> bool:
    try:
        with engine.connect() as connection:
            connection.execute(text("SELECT 1"))
        return True
    except Exception:
        return False
