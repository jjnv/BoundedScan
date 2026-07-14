from __future__ import annotations

import time

from redis import Redis

from app.config import settings


_client: Redis | None = None
_connection_attempted = False


def redis_client() -> Redis | None:
    global _client, _connection_attempted
    if settings.task_always_eager:
        return None
    if _connection_attempted:
        return _client
    _connection_attempted = True
    try:
        client = Redis.from_url(
            settings.redis_url,
            decode_responses=True,
            socket_connect_timeout=0.5,
            socket_timeout=0.5,
        )
        client.ping()
        _client = client
    except Exception:
        _client = None
    return _client


def mark_campaign_cancelled(campaign_id: str) -> None:
    client = redis_client()
    try:
        if client is not None:
            client.set(f"boundedscan:campaign:{campaign_id}:cancel", "1", ex=3600)
    except Exception:
        pass


def clear_campaign_cancelled(campaign_id: str) -> None:
    client = redis_client()
    try:
        if client is not None:
            client.delete(f"boundedscan:campaign:{campaign_id}:cancel")
    except Exception:
        pass


def is_campaign_cancelled(campaign_id: str) -> bool:
    client = redis_client()
    try:
        return bool(client and client.exists(f"boundedscan:campaign:{campaign_id}:cancel"))
    except Exception:
        return False


def publish_campaign_progress(campaign_id: str, progress: int, stage: str, state: str) -> None:
    client = redis_client()
    if client is None:
        return
    try:
        key = f"boundedscan:campaign:{campaign_id}:progress"
        client.hset(key, mapping={"progress": progress, "stage": stage, "state": state})
        client.expire(key, 86400)
    except Exception:
        pass


def wait_for_rate_slot(campaign_id: str, rate_limit_rps: int) -> bool:
    client = redis_client()
    if client is None:
        return False
    interval_ms = max(1, int(1000 / max(rate_limit_rps, 1)))
    key = f"boundedscan:campaign:{campaign_id}:rate"
    try:
        while not client.set(key, "1", nx=True, px=interval_ms):
            time.sleep(min(interval_ms / 1000, 0.05))
        return True
    except Exception:
        return False
