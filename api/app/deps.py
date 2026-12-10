"""Dépendances FastAPI : utilisateur courant et contrôle des rôles (T13)."""

from collections.abc import Callable
from datetime import UTC, datetime
from typing import Annotated

import jwt
from fastapi import Depends, HTTPException, status
from fastapi.security import APIKeyHeader, OAuth2PasswordBearer
from sqlalchemy import select
from sqlalchemy.orm import Session

from app.core.security import decode_access_token, hash_api_token
from app.db import get_db
from app.models import ApiToken, Role, User

oauth2_scheme = OAuth2PasswordBearer(tokenUrl="/api/v1/auth/login")

DbSession = Annotated[Session, Depends(get_db)]

_credentials_error = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED,
    detail="Authentification requise",
    headers={"WWW-Authenticate": "Bearer"},
)


def get_current_user(db: DbSession, token: Annotated[str, Depends(oauth2_scheme)]) -> User:
    try:
        payload = decode_access_token(token)
        user_id = int(payload["sub"])
    except (jwt.PyJWTError, KeyError, ValueError):
        raise _credentials_error from None

    user = db.get(User, user_id)
    if user is None or not user.is_active:
        raise _credentials_error
    return user


CurrentUser = Annotated[User, Depends(get_current_user)]


def require_role(*roles: Role) -> Callable[[User], User]:
    """Refuse l'accès (403) si l'utilisateur n'a pas l'un des rôles demandés.

    Le rôle est relu en base à chaque requête, pas dans le JWT : un admin rétrogradé
    perd ses droits immédiatement.
    """

    def checker(user: CurrentUser) -> User:
        if user.role not in roles:
            raise HTTPException(status_code=status.HTTP_403_FORBIDDEN, detail="Accès refusé")
        return user

    return checker


AdminUser = Annotated[User, Depends(require_role(Role.admin))]


# --- Tokens d'ingestion (machines) ------------------------------------------------

api_token_header = APIKeyHeader(name="X-API-Token", auto_error=False)

_token_error = HTTPException(
    status_code=status.HTTP_401_UNAUTHORIZED, detail="Token d'API invalide"
)


def get_ingest_token(
    db: DbSession, raw: Annotated[str | None, Depends(api_token_header)]
) -> ApiToken:
    """Valide un token d'ingestion (T03).

    Un JWT utilisateur n'est pas accepté ici, et un token d'ingestion n'est accepté
    nulle part ailleurs : les deux mondes (humains / machines) restent séparés.
    """
    if not raw or not raw.startswith("vb_") or len(raw) > 100:
        raise _token_error
    token = db.scalar(select(ApiToken).where(ApiToken.token_hash == hash_api_token(raw)))
    if token is None or token.revoked or token.scope != "ingest":
        raise _token_error
    token.last_used_at = datetime.now(UTC)
    return token


IngestToken = Annotated[ApiToken, Depends(get_ingest_token)]
