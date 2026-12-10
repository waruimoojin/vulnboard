from datetime import UTC, datetime, timedelta

from fastapi import APIRouter
from pydantic import BaseModel
from sqlalchemy import func, select

from app.deps import CurrentUser, DbSession
from app.models import Severity, Vulnerability, VulnStatus

router = APIRouter(prefix="/api/v1/stats", tags=["stats"])

TREND_DAYS = 30


class DayCount(BaseModel):
    day: str  # AAAA-MM-JJ
    new: int


class Stats(BaseModel):
    open_by_severity: dict[str, int]
    open_by_tool: dict[str, int]
    by_status: dict[str, int]
    new_last_30_days: list[DayCount]


@router.get("", response_model=Stats)
def get_stats(db: DbSession, user: CurrentUser) -> Stats:
    """Agrégats pour le tableau de bord, calculés en base (aucune donnée brute renvoyée)."""
    is_open = Vulnerability.status == VulnStatus.open

    by_sev = dict(
        db.execute(
            select(Vulnerability.severity, func.count())
            .where(is_open)
            .group_by(Vulnerability.severity)
        ).all()
    )
    by_tool = dict(
        db.execute(
            select(Vulnerability.tool, func.count()).where(is_open).group_by(Vulnerability.tool)
        ).all()
    )
    by_status = dict(
        db.execute(select(Vulnerability.status, func.count()).group_by(Vulnerability.status)).all()
    )

    today = datetime.now(UTC).date()
    since = today - timedelta(days=TREND_DAYS - 1)
    per_day: dict[str, int] = {}
    for (first_seen,) in db.execute(
        select(Vulnerability.first_seen).where(
            Vulnerability.first_seen >= datetime.combine(since, datetime.min.time(), UTC)
        )
    ):
        key = first_seen.date().isoformat()
        per_day[key] = per_day.get(key, 0) + 1

    return Stats(
        open_by_severity={s.value: by_sev.get(s, 0) for s in Severity},
        open_by_tool={str(k): v for k, v in sorted(by_tool.items())},
        by_status={s.value: by_status.get(s, 0) for s in VulnStatus},
        new_last_30_days=[
            DayCount(day=(d := (since + timedelta(days=i)).isoformat()), new=per_day.get(d, 0))
            for i in range(TREND_DAYS)
        ],
    )
