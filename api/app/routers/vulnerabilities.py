from typing import Annotated

from fastapi import APIRouter, HTTPException, Query, status
from sqlalchemy import case, func, select

from app.audit import audit
from app.deps import AdminUser, CurrentUser, DbSession
from app.models import Severity, Vulnerability, VulnStatus
from app.schemas import Page, VulnerabilityOut, VulnerabilityStatusUpdate

router = APIRouter(prefix="/api/v1/vulnerabilities", tags=["vulnerabilities"])

# Tri métier : les plus graves d'abord, puis les plus récemment vues
SEVERITY_RANK = case(
    {s.value: rank for rank, s in enumerate(Severity)}, value=Vulnerability.severity, else_=99
)


@router.get("", response_model=Page[VulnerabilityOut])
def list_vulnerabilities(
    db: DbSession,
    user: CurrentUser,
    severity: Severity | None = None,
    vuln_status: Annotated[VulnStatus | None, Query(alias="status")] = None,
    tool: Annotated[str | None, Query(max_length=50)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    offset: Annotated[int, Query(ge=0)] = 0,
) -> Page[VulnerabilityOut]:
    query = select(Vulnerability)
    if severity:
        query = query.where(Vulnerability.severity == severity)
    if vuln_status:
        query = query.where(Vulnerability.status == vuln_status)
    if tool:
        query = query.where(Vulnerability.tool == tool)

    total = db.scalar(select(func.count()).select_from(query.subquery())) or 0
    items = db.scalars(
        query.order_by(SEVERITY_RANK, Vulnerability.last_seen.desc(), Vulnerability.id)
        .limit(limit)
        .offset(offset)
    )
    return Page[VulnerabilityOut](
        items=[VulnerabilityOut.model_validate(v) for v in items],
        total=total,
        limit=limit,
        offset=offset,
    )


@router.get("/{vuln_id}", response_model=VulnerabilityOut)
def get_vulnerability(vuln_id: int, db: DbSession, user: CurrentUser) -> Vulnerability:
    vuln = db.get(Vulnerability, vuln_id)
    if vuln is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Introuvable")
    return vuln


@router.patch("/{vuln_id}", response_model=VulnerabilityOut)
def update_status(
    vuln_id: int, body: VulnerabilityStatusUpdate, db: DbSession, admin: AdminUser
) -> Vulnerability:
    vuln = db.get(Vulnerability, vuln_id)
    if vuln is None:
        raise HTTPException(status_code=status.HTTP_404_NOT_FOUND, detail="Introuvable")
    old = vuln.status
    vuln.status = body.status
    audit(
        db,
        admin,
        "vulnerability.status",
        target=str(vuln_id),
        details={"from": old.value, "to": body.status.value},
    )
    db.commit()
    return vuln
