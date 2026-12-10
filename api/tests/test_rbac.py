"""Contrôle d'accès par rôle (T13) et journal d'audit (T10)."""

from sqlalchemy import select

from app.models import AuditLog
from tests.conftest import auth_header


def test_viewer_peut_lire_les_vulnerabilites(client, viewer, vuln):
    r = client.get("/api/v1/vulnerabilities", headers=auth_header(client, viewer.email))
    assert r.status_code == 200
    assert r.json()["total"] == 1


def test_viewer_ne_peut_pas_changer_un_statut(client, viewer, vuln):
    r = client.patch(
        f"/api/v1/vulnerabilities/{vuln.id}",
        json={"status": "fixed"},
        headers=auth_header(client, viewer.email),
    )
    assert r.status_code == 403


def test_viewer_ne_peut_pas_creer_d_utilisateur(client, viewer):
    r = client.post(
        "/api/v1/users",
        json={"email": "x@vulnboard.io", "password": "un-mot-de-passe-long", "role": "admin"},
        headers=auth_header(client, viewer.email),
    )
    assert r.status_code == 403


def test_admin_change_un_statut_et_c_est_audite(client, db, admin, vuln):
    r = client.patch(
        f"/api/v1/vulnerabilities/{vuln.id}",
        json={"status": "fixed"},
        headers=auth_header(client, admin.email),
    )
    assert r.status_code == 200
    assert r.json()["status"] == "fixed"
    entry = db.scalar(select(AuditLog).where(AuditLog.action == "vulnerability.status"))
    assert entry is not None
    assert entry.details == {"from": "open", "to": "fixed"}


def test_admin_cree_un_utilisateur(client, admin):
    r = client.post(
        "/api/v1/users",
        json={"email": "New@Vulnboard.io", "password": "un-mot-de-passe-long"},
        headers=auth_header(client, admin.email),
    )
    assert r.status_code == 201
    assert r.json()["email"] == "new@vulnboard.io"
    assert r.json()["role"] == "viewer"


def test_mot_de_passe_trop_court_refuse(client, admin):
    r = client.post(
        "/api/v1/users",
        json={"email": "y@vulnboard.io", "password": "court"},
        headers=auth_header(client, admin.email),
    )
    assert r.status_code == 422


def test_admin_retrograde_perd_ses_droits_immediatement(client, db, admin, vuln):
    headers = auth_header(client, admin.email)
    admin.role = "viewer"
    db.commit()
    r = client.patch(
        f"/api/v1/vulnerabilities/{vuln.id}", json={"status": "fixed"}, headers=headers
    )
    assert r.status_code == 403


def test_pagination_limitee(client, viewer):
    r = client.get("/api/v1/vulnerabilities?limit=1000", headers=auth_header(client, viewer.email))
    assert r.status_code == 422


def test_liste_triee_par_gravite(client, db, viewer):
    from app.models import Severity, Vulnerability

    for i, sev in enumerate([Severity.low, Severity.critical, Severity.medium]):
        db.add(
            Vulnerability(
                fingerprint=str(i) * 64, tool="t", rule_id="r", title=sev.value, severity=sev
            )
        )
    db.commit()
    r = client.get("/api/v1/vulnerabilities", headers=auth_header(client, viewer.email))
    assert [v["severity"] for v in r.json()["items"]] == ["critical", "medium", "low"]
