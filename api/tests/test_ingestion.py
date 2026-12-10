"""Tokens d'ingestion et réception des rapports (T03, T05, T10, T15)."""

import json

import pytest
from sqlalchemy import select

from app.core.config import get_settings
from app.core.security import hash_api_token
from app.models import ApiToken, AuditLog, Report, ReportStatus
from tests.conftest import auth_header

SARIF = {"version": "2.1.0", "runs": [{"tool": {"driver": {"name": "Semgrep"}}, "results": []}]}


@pytest.fixture
def ingest_token(client, admin) -> str:
    r = client.post(
        "/api/v1/tokens", json={"name": "ci-github"}, headers=auth_header(client, admin.email)
    )
    assert r.status_code == 201
    return r.json()["token"]


def send(client, token: str | None, body, **kwargs):
    headers = {"Content-Type": "application/json"}
    if token:
        headers["X-API-Token"] = token
    content = body if isinstance(body, (bytes, str)) else json.dumps(body)
    return client.post("/api/v1/reports", content=content, headers=headers, **kwargs)


# --- Gestion des tokens -----------------------------------------------------------


def test_token_affiche_une_seule_fois_et_stocke_hache(client, db, admin, ingest_token):
    assert ingest_token.startswith("vb_")
    stored = db.scalar(select(ApiToken))
    assert stored.token_hash == hash_api_token(ingest_token)
    assert ingest_token not in stored.token_hash

    listing = client.get("/api/v1/tokens", headers=auth_header(client, admin.email)).json()
    assert "token" not in listing[0]
    assert "token_hash" not in listing[0]


def test_viewer_ne_peut_pas_creer_de_token(client, viewer):
    r = client.post(
        "/api/v1/tokens", json={"name": "pirate"}, headers=auth_header(client, viewer.email)
    )
    assert r.status_code == 403


def test_creation_et_revocation_auditees(client, db, admin, ingest_token):
    token_id = db.scalar(select(ApiToken)).id
    r = client.delete(f"/api/v1/tokens/{token_id}", headers=auth_header(client, admin.email))
    assert r.status_code == 204
    actions = set(db.scalars(select(AuditLog.action)))
    assert {"token.create", "token.revoke"} <= actions


# --- Authentification de l'ingestion ----------------------------------------------


def test_rapport_accepte_avec_un_token_valide(client, db, ingest_token):
    r = send(client, ingest_token, {"tool": "semgrep", "source": "run-42", "report": SARIF})
    assert r.status_code == 202
    assert r.json()["status"] == "pending"
    report = db.scalar(select(Report))
    assert report.source == "ci-github:run-42"
    assert report.status == ReportStatus.pending
    assert db.scalar(select(ApiToken)).last_used_at is not None


def test_rapport_sans_token_refuse(client):
    assert send(client, None, {"tool": "semgrep", "report": SARIF}).status_code == 401


def test_token_inconnu_refuse(client, ingest_token):
    r = send(client, "vb_" + "A" * 43, {"tool": "semgrep", "report": SARIF})
    assert r.status_code == 401


def test_token_revoque_refuse(client, db, admin, ingest_token):
    token_id = db.scalar(select(ApiToken)).id
    client.delete(f"/api/v1/tokens/{token_id}", headers=auth_header(client, admin.email))
    assert send(client, ingest_token, {"tool": "semgrep", "report": SARIF}).status_code == 401


def test_jwt_admin_refuse_pour_l_ingestion(client, admin):
    headers = auth_header(client, admin.email) | {"Content-Type": "application/json"}
    r = client.post(
        "/api/v1/reports", headers=headers, content=json.dumps({"tool": "semgrep", "report": SARIF})
    )
    assert r.status_code == 401


def test_token_d_ingestion_refuse_sur_les_routes_utilisateur(client, ingest_token):
    r = client.get("/api/v1/vulnerabilities", headers={"Authorization": f"Bearer {ingest_token}"})
    assert r.status_code == 401


def test_token_verifie_avant_de_lire_le_corps(client):
    # Sans token valide, même un corps invalide renvoie 401 : on ne travaille pas pour un inconnu
    assert send(client, None, b"{pas du json").status_code == 401


# --- Validation du contenu --------------------------------------------------------


def test_rapport_trop_volumineux(client, ingest_token, monkeypatch):
    monkeypatch.setattr(get_settings(), "max_report_bytes", 1024)
    big = {"tool": "semgrep", "report": {"data": "x" * 2000}}
    assert send(client, ingest_token, big).status_code == 413


def test_json_invalide(client, ingest_token):
    assert send(client, ingest_token, b"{pas du json").status_code == 400


def test_json_trop_imbrique(client, ingest_token):
    nested: dict = {}
    current = nested
    for _ in range(get_settings().max_report_depth + 5):
        current["a"] = {}
        current = current["a"]
    r = send(client, ingest_token, {"tool": "semgrep", "report": nested})
    assert r.status_code == 400


def test_json_extremement_imbrique_ne_fait_pas_planter_l_api(client, ingest_token):
    bomb = '{"tool": "semgrep", "report": ' + "[" * 100_000 + "]" * 100_000 + "}"
    assert send(client, ingest_token, bomb).status_code == 400


def test_outil_inconnu_refuse(client, ingest_token):
    r = send(client, ingest_token, {"tool": "outil-maison", "report": SARIF})
    assert r.status_code == 422


def test_champ_inattendu_refuse(client, ingest_token):
    r = send(client, ingest_token, {"tool": "semgrep", "report": SARIF, "admin": True})
    assert r.status_code == 422


def test_source_avec_caracteres_interdits(client, ingest_token):
    r = send(client, ingest_token, {"tool": "semgrep", "source": "<script>", "report": SARIF})
    assert r.status_code == 422


def test_viewer_voit_la_file_des_rapports(client, viewer, ingest_token):
    send(client, ingest_token, {"tool": "trivy", "report": {"Results": []}})
    r = client.get("/api/v1/reports", headers=auth_header(client, viewer.email))
    assert r.status_code == 200
    assert r.json()[0]["tool"] == "trivy"
    assert "raw" not in r.json()[0]
