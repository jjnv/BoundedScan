from __future__ import annotations

import threading
from uuid import uuid4

from celery import Celery

from app.campaigns import run_campaign_pipeline
from app.config import settings
from app.coordination import clear_campaign_cancelled


celery_app = Celery("boundedscan", broker=settings.broker_url, backend=settings.redis_url)
celery_app.conf.update(
    task_always_eager=settings.task_always_eager,
    task_eager_propagates=True,
    task_serializer="json",
    result_serializer="json",
    accept_content=["json"],
    task_track_started=True,
    worker_prefetch_multiplier=1,
    task_acks_late=True,
    broker_connection_retry_on_startup=True,
)


@celery_app.task(name="boundedscan.run_campaign", bind=True, autoretry_for=(ConnectionError,), retry_backoff=True, max_retries=3)
def run_campaign_task(self, campaign_id: str) -> dict:
    campaign = run_campaign_pipeline(campaign_id)
    return campaign.model_dump(mode="json")


def dispatch_campaign(campaign_id: str) -> str:
    clear_campaign_cancelled(campaign_id)
    if settings.task_always_eager:
        task_id = str(uuid4())
        threading.Thread(target=run_campaign_pipeline, args=(campaign_id,), daemon=True, name=f"campaign-{campaign_id}").start()
        return task_id
    result = run_campaign_task.delay(campaign_id)
    return str(result.id)
