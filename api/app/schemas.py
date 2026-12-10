"""Schémas Pydantic : tout ce qui entre et sort de l'API est validé et typé (T05)."""

from datetime import datetime
from typing import Literal

from pydantic import BaseModel, ConfigDict, EmailStr, Field

from app.models import ReportStatus, Role, Severity, VulnStatus

# Outils dont VulnBoard sait lire les rapports
Tool = Literal["gitleaks", "semgrep", "trivy", "checkov", "hadolint", "zap"]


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


class ApiTokenCreate(BaseModel):
    name: str = Field(min_length=3, max_length=100, pattern=r"^[\w .:-]+$")


class ApiTokenOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    name: str
    scope: str
    revoked: bool
    created_at: datetime
    last_used_at: datetime | None


class ApiTokenCreated(ApiTokenOut):
    # Le token en clair n'est renvoyé qu'une seule fois, à la création (T03)
    token: str


class ReportIn(BaseModel):
    model_config = ConfigDict(extra="forbid")

    tool: Tool
    source: str = Field(default="manual", min_length=1, max_length=200, pattern=r"^[\w .:/#@-]+$")
    # Objet ou liste selon l'outil (hadolint et checkov produisent des listes)
    report: dict | list


class ReportOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)

    id: int
    tool: str
    source: str
    status: ReportStatus
    error: str | None
    received_at: datetime
    processed_at: datetime | None


class Page[T](BaseModel):  # noqa: UP046
    items: list[T]
    total: int
    limit: int
    offset: int
