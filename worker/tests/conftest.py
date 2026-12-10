import json
import os
from pathlib import Path

# Le worker ne reçoit que l'URL de la base : pas de VULNBOARD_JWT_SECRET ici (ADR 0008)
os.environ["VULNBOARD_DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
os.environ.pop("VULNBOARD_JWT_SECRET", None)

import pytest  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.db import Base  # noqa: E402
from app.models import Report  # noqa: E402

FIXTURES = Path(__file__).parent / "fixtures"
SECRET_MARKERS = ("FAKE-SECRET-MARKER-ONE", "FAKE-SECRET-MARKER-TWO", "FAKE-SECRET-MARKER-THREE")


def load(name: str):
    return json.loads((FIXTURES / name).read_text())


@pytest.fixture
def db():
    engine = create_engine(
        "sqlite+pysqlite:///:memory:",
        connect_args={"check_same_thread": False},
        poolclass=StaticPool,
    )
    Base.metadata.create_all(engine)
    session = sessionmaker(bind=engine, expire_on_commit=False)()
    yield session
    session.close()


@pytest.fixture
def submit(db):
    """Ajoute un rapport en attente, comme le ferait POST /api/v1/reports."""

    def _submit(tool: str, raw, source: str = "test") -> Report:
        report = Report(tool=tool, source=source, raw=raw)
        db.add(report)
        db.commit()
        return report

    return _submit
