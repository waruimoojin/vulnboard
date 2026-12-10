from datetime import UTC, datetime, timedelta
from typing import Annotated

from fastapi import APIRouter, Depends, HTTPException, Request, status
from fastapi.security import OAuth2PasswordRequestForm
from sqlalchemy import select

from app.audit import audit
from app.core.config import get_settings
from app.core.security import create_access_token, verify_password
from app.deps import CurrentUser, DbSession
from app.models import User
from app.ratelimit import limiter
from app.schemas import Token, UserOut

router = APIRouter(prefix="/api/v1/auth", tags=["auth"])

# Même message pour "utilisateur inconnu", "mauvais mot de passe" et "compte verrouillé" :
# l'API ne révèle pas quels comptes existent (T01, T12).
_login_error = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Identifiants invalides",
    headers={"WWW-Authenticate": "Bearer"},
)


def _as_utc(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)


@router.post("/login", response_model=Token)
@limiter.limit(lambda: get_settings().login_rate_limit)
def login(
    request: Request, db: DbSession, form: Annotated[OAuth2PasswordRequestForm, Depends()]
) -> Token:
    settings = get_settings()
    now = datetime.now(UTC)
    user = db.scalar(select(User).where(User.email == form.username.lower()))

    if user and user.locked_until and _as_utc(user.locked_until) > now:
        verify_password(form.password, None)  # temps de réponse constant
        raise _login_error

    if not verify_password(form.password, user.password_hash if user else None) or not user:
        if user:
            user.failed_logins += 1
            if user.failed_logins >= settings.max_failed_logins:
                user.locked_until = now + timedelta(minutes=settings.lockout_minutes)
                user.failed_logins = 0
                audit(db, user, "auth.locked", target=user.email)
            db.commit()
        raise _login_error

    if not user.is_active:
        raise _login_error

    user.failed_logins = 0
    user.locked_until = None
    audit(db, user, "auth.login", target=user.email)
    db.commit()
    return Token(access_token=create_access_token(str(user.id), user.role.value))


@router.get("/me", response_model=UserOut)
def me(user: CurrentUser) -> User:
    return user
