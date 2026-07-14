from __future__ import annotations

import hashlib
import secrets
from dataclasses import dataclass
from datetime import timedelta
from uuid import UUID

from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerifyMismatchError
from fastapi import Depends, HTTPException, Request, Response, status

from app.config import settings
from app.store import store
from app.timeutils import utcnow
from app.v1_schemas import AuthResponse, AuthSession, User, UserPublic, UserRole


SESSION_COOKIE = "boundedscan_session"
password_hasher = PasswordHasher(time_cost=3, memory_cost=65536, parallelism=4)
DEV_USER_ID = UUID("00000000-0000-0000-0000-000000000001")


@dataclass(frozen=True)
class AuthContext:
    user: User
    session: AuthSession | None


def public_user(user: User) -> UserPublic:
    return UserPublic(**user.model_dump(exclude={"password_hash"}))


def hash_password(password: str) -> str:
    return password_hasher.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return password_hasher.verify(password_hash, password)
    except (VerifyMismatchError, InvalidHashError):
        return False


def bootstrap_admin() -> None:
    if not settings.auth_enabled or store.users.values():
        return
    password = settings.bootstrap_admin_password
    if not password and settings.demo_mode:
        password = "boundedscan-demo-2026!"
    if not password:
        raise RuntimeError("BOUNDEDSCAN_BOOTSTRAP_ADMIN_PASSWORD is required when authentication is enabled")
    admin = User(
        email=settings.bootstrap_admin_email.lower(),
        display_name="BoundedScan Administrator",
        role=UserRole.admin,
        password_hash=hash_password(password),
    )
    store.users[admin.id] = admin


def find_user_by_email(email: str) -> User | None:
    normalized = email.strip().lower()
    return next((user for user in store.users.values() if user.email.lower() == normalized), None)


def create_session(user: User) -> tuple[str, AuthSession]:
    raw_token = secrets.token_urlsafe(48)
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    session = AuthSession(
        id=token_hash,
        user_id=user.id,
        csrf_token=secrets.token_urlsafe(32),
        expires_at=utcnow() + timedelta(hours=settings.session_ttl_hours),
    )
    store.auth_sessions[session.id] = session
    user.last_login_at = utcnow()
    store.users[user.id] = user
    return raw_token, session


def set_session_cookie(response: Response, raw_token: str) -> None:
    response.set_cookie(
        SESSION_COOKIE,
        raw_token,
        max_age=settings.session_ttl_hours * 3600,
        httponly=True,
        secure=settings.cookie_secure,
        samesite="lax",
        path="/",
    )


def delete_session(raw_token: str | None) -> None:
    if not raw_token:
        return
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    try:
        del store.auth_sessions[token_hash]
    except KeyError:
        pass


def authenticate_token(raw_token: str | None) -> AuthContext | None:
    if not settings.auth_enabled:
        return AuthContext(
            user=User(
                id=DEV_USER_ID,
                email="developer@boundedscan.local",
                display_name="Local developer",
                role=UserRole.admin,
                password_hash="",
            ),
            session=None,
        )
    if not raw_token:
        return None
    token_hash = hashlib.sha256(raw_token.encode("utf-8")).hexdigest()
    session = store.auth_sessions.get(token_hash)
    if session is None or session.expires_at < utcnow():
        if session is not None:
            delete_session(raw_token)
        return None
    user = store.users.get(session.user_id)
    if user is None or not user.active:
        return None
    return AuthContext(user=user, session=session)


def auth_response(context: AuthContext) -> AuthResponse:
    return AuthResponse(
        user=public_user(context.user),
        csrf_token=context.session.csrf_token if context.session else "dev-csrf-token",
        auth_enabled=settings.auth_enabled,
    )


def current_context(request: Request) -> AuthContext:
    context = getattr(request.state, "auth", None)
    if context is None:
        raise HTTPException(status_code=status.HTTP_401_UNAUTHORIZED, detail="authentication required")
    return context


def require_roles(*roles: UserRole):
    def dependency(context: AuthContext = Depends(current_context)) -> AuthContext:
        if context.user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="insufficient role")
        return context

    return dependency
