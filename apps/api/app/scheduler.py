from __future__ import annotations

import time
from datetime import datetime

from croniter import croniter
from redis import Redis

from app.config import settings
from app.database import init_db
from app.store import store
from app.tasks import dispatch_campaign
from app.timeutils import utcnow
from app.v1_schemas import CampaignState


def scheduler_tick(redis_client: Redis | None = None) -> int:
    now = utcnow()
    dispatched = 0
    for campaign in store.campaigns.values():
        if not campaign.schedule_cron or campaign.state in {CampaignState.running, CampaignState.queued, CampaignState.cancelling}:
            continue
        if campaign.next_run_at is None:
            campaign.next_run_at = croniter(campaign.schedule_cron, now).get_next(datetime)
            store.campaigns[campaign.id] = campaign
            continue
        if campaign.next_run_at > now:
            continue
        lock_key = f"boundedscan:schedule:{campaign.id}:{campaign.next_run_at.isoformat()}"
        if redis_client is not None and not redis_client.set(lock_key, "1", nx=True, ex=3600):
            continue
        campaign.state = CampaignState.queued
        campaign.progress = 0
        campaign.next_run_at = croniter(campaign.schedule_cron, now).get_next(datetime)
        store.campaigns[campaign.id] = campaign
        dispatch_campaign(str(campaign.id))
        dispatched += 1
    return dispatched


def run_scheduler() -> None:
    init_db(retries=30, delay_seconds=1)
    redis_client: Redis | None
    try:
        redis_client = Redis.from_url(settings.redis_url, decode_responses=True)
        redis_client.ping()
    except Exception:
        redis_client = None
    while True:
        scheduler_tick(redis_client)
        time.sleep(30)


if __name__ == "__main__":
    run_scheduler()
