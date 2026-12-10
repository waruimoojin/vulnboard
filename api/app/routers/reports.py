from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Query, Request, status
from pydantic import ValidationError
from sqlalchemy import select

from app.body import read_limited_json
from app.core.config import get_settings
from app.deps import CurrentUser, DbSession, IngestToken
from app.models import Report
from app.ratelimit import limiter
from app.schemas import ReportIn, ReportOut

router = APIRouter(prefix="/api/v1/reports", tags=["reports"])


@router.post("", response_model=ReportOut, status_code=status.HTTP_202_ACCEPTED)
@limiter.limit(lambda: get_settings().ingest_rate_limit)
def submit_report(
    request: Request,
    db: DbSession,
    token: IngestToken,
    payload: Annotated[Any, Depends(read_limited_json)],
) -> Report:
    """Reçoit un rapport de scan et le met en file d'attente pour le worker.

    Ordre des contrôles : token (401) → taille et profondeur (413 / 400) → schéma (422).
    Le rapport n'est pas interprété ici : c'est le worker qui le parse, avec ses propres
    limites (T05, T16).
    """
    try:
        body = ReportIn.model_validate(payload)
    except ValidationError as exc:
        raise HTTPException(
            status_code=422,
            detail=exc.errors(include_url=False, include_input=False),
        ) from None

    report = Report(tool=body.tool, source=f"{token.name}:{body.source}", raw=body.report)
    db.add(report)
    db.commit()
    return report


@router.get("", response_model=list[ReportOut])
def list_reports(
    db: DbSession,
    user: CurrentUser,
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> list[Report]:
    return list(db.scalars(select(Report).order_by(Report.id.desc()).limit(limit)))
