from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.audit import audit
from app.core.security import generate_api_token
from app.deps import AdminUser, DbSession
from app.models import ApiToken
from app.schemas import ApiTokenCreate, ApiTokenCreated, ApiTokenOut

router = APIRouter(prefix="/api/v1/tokens", tags=["tokens"])


@router.post("", response_model=ApiTokenCreated, status_code=status.HTTP_201_CREATED)
def create_token(body: ApiTokenCreate, db: DbSession, admin: AdminUser) -> ApiTokenCreated:
    plain, digest = generate_api_token()
    token = ApiToken(name=body.name, token_hash=digest, scope="ingest", created_by_id=admin.id)
    db.add(token)
    db.flush()
    audit(db, admin, "token.create", target=str(token.id), details={"name": body.name})
    db.commit()
    # Seule réponse où le token apparaît en clair : il n'est stocké nulle part
    return ApiTokenCreated(**ApiTokenOut.model_validate(token).model_dump(), token=plain)


@router.get("", response_model=list[ApiTokenOut])
def list_tokens(db: DbSession, admin: AdminUser) -> list[ApiToken]:
    return list(db.scalars(select(ApiToken).order_by(ApiToken.id)))


@router.delete("/{token_id}", status_code=status.HTTP_204_NO_CONTENT)
def revoke_token(token_id: int, db: DbSession, admin: AdminUser) -> None:
    token = db.get(ApiToken, token_id)
    if token is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Introuvable")
    token.revoked = True
    audit(db, admin, "token.revoke", target=str(token_id), details={"name": token.name})
    db.commit()
