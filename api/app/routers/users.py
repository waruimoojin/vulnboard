from fastapi import APIRouter, HTTPException, status
from sqlalchemy import select

from app.audit import audit
from app.core.security import hash_password
from app.deps import AdminUser, DbSession
from app.models import User
from app.schemas import UserCreate, UserOut

router = APIRouter(prefix="/api/v1/users", tags=["users"])


@router.get("", response_model=list[UserOut])
def list_users(db: DbSession, admin: AdminUser) -> list[User]:
    return list(db.scalars(select(User).order_by(User.id)))


@router.post("", response_model=UserOut, status_code=status.HTTP_201_CREATED)
def create_user(body: UserCreate, db: DbSession, admin: AdminUser) -> User:
    email = body.email.lower()
    if db.scalar(select(User).where(User.email == email)):
        raise HTTPException(status_code=status.HTTP_409_CONFLICT, detail="E-mail déjà utilisé")
    user = User(email=email, password_hash=hash_password(body.password), role=body.role)
    db.add(user)
    db.flush()
    audit(db, admin, "user.create", target=email, details={"role": body.role.value})
    db.commit()
    return user
