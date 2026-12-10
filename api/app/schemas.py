"""Schémas Pydantic : tout ce qui entre et sort de l'API est validé et typé (T05)."""

from datetime import datetime

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import Role, Severity, VulnStatus


class Token(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105 (type de token OAuth2, pas un secret)


class UserCreate(BaseModel):
    email: EmailStr
    password: str = Field(min_length=12, max_length=128)
    role: Role = Role.viewer


class UserOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    email: EmailStr
    role: Role
    is_active: bool
    created_at: datetime


class VulnerabilityOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tool: str
    rule_id: str
    title: str
    description: str | None
    severity: Severity
    location: str | None
    status: VulnStatus
    first_seen: datetime
    last_seen: datetime


class VulnerabilityStatusUpdate(BaseModel):
    status: VulnStatus


class Page[T](BaseModel):  # noqa: UP046
    items: list[T]
    total: int
    limit: int
    offset: int
