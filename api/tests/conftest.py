import os

# Configuration de test, posée avant tout import de l'application
os.environ["VULNBOARD_ENV"] = "test"
os.environ["VULNBOARD_DATABASE_URL"] = "sqlite+pysqlite:///:memory:"
os.environ["VULNBOARD_JWT_SECRET"] = "test-secret-" + "x" * 32
os.environ["VULNBOARD_RATE_LIMIT_ENABLED"] = "false"

import pytest  # noqa: E402
from fastapi.testclient import TestClient  # noqa: E402
from sqlalchemy import create_engine  # noqa: E402
from sqlalchemy.orm import sessionmaker  # noqa: E402
from sqlalchemy.pool import StaticPool  # noqa: E402

from app.core.security import hash_password  # noqa: E402
from app.db import Base, get_db  # noqa: E402
from app.main import app  # noqa: E402
from app.models import Role, Severity, User, Vulnerability  # noqa: E402

PASSWORD = "correct-horse-battery"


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
def client(db):
    app.dependency_overrides[get_db] = lambda: db
    with TestClient(app) as c:
        yield c
    app.dependency_overrides.clear()


def make_user(db, email: str, role: Role) -> User:
    user = User(email=email, password_hash=hash_password(PASSWORD), role=role)
    db.add(user)
    db.commit()
    return user


@pytest.fixture
def admin(db):
    return make_user(db, "admin@vulnboard.io", Role.admin)


@pytest.fixture
def viewer(db):
    return make_user(db, "viewer@vulnboard.io", Role.viewer)


@pytest.fixture
def vuln(db):
    v = Vulnerability(
        fingerprint="f" * 64,
        tool="semgrep",
        rule_id="python.sqli",
        title="Injection SQL",
        severity=Severity.high,
        location="api/x.py:12",
    )
    db.add(v)
    db.commit()
    return v


def login(client, email: str, password: str = PASSWORD):
    return client.post("/api/v1/auth/login", data={"username": email, "password": password})


def auth_header(client, email: str) -> dict[str, str]:
    token = login(client, email).json()["access_token"]
    return {"Authorization": f"Bearer {token}"}
