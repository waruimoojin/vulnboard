"""Authentification : T01 (bruteforce), T02 (JWT forgé), T12 (fuite d'information)."""

from datetime import UTC, datetime, timedelta

import jwt

from app.core.config import get_settings
from tests.conftest import PASSWORD, auth_header, login


def test_login_ok_retourne_un_jwt(client, admin):
    r = login(client, admin.email)
    assert r.status_code == 200
    assert r.json()["token_type"] == "bearer"


def test_mauvais_mot_de_passe_et_compte_inconnu_ont_la_meme_reponse(client, admin):
    wrong = login(client, admin.email, "mauvais-mot-de-passe")
    unknown = login(client, "personne@vulnboard.io", "mauvais-mot-de-passe")
    assert wrong.status_code == unknown.status_code == 401
    assert wrong.json() == unknown.json()


def test_compte_verrouille_apres_trop_d_echecs(client, admin):
    for _ in range(get_settings().max_failed_logins):
        login(client, admin.email, "mauvais-mot-de-passe")
    # Même le bon mot de passe est refusé pendant le verrouillage
    assert login(client, admin.email, PASSWORD).status_code == 401


def test_compte_desactive_refuse(client, db, viewer):
    viewer.is_active = False
    db.commit()
    assert login(client, viewer.email).status_code == 401


def test_me_sans_token_refuse(client):
    assert client.get("/api/v1/auth/me").status_code == 401


def test_me_avec_token(client, viewer):
    r = client.get("/api/v1/auth/me", headers=auth_header(client, viewer.email))
    assert r.status_code == 200
    assert r.json()["email"] == viewer.email
    assert "password_hash" not in r.json()


def test_token_alg_none_refuse(client, admin):
    forged = jwt.encode(
        {
            "sub": str(admin.id),
            "role": "admin",
            "type": "access",
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        key=None,
        algorithm="none",
    )
    r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401


def test_token_signe_avec_une_autre_cle_refuse(client, admin):
    forged = jwt.encode(
        {
            "sub": str(admin.id),
            "role": "admin",
            "type": "access",
            "iat": datetime.now(UTC),
            "exp": datetime.now(UTC) + timedelta(minutes=5),
        },
        "une-autre-cle-tres-longue-de-plus-de-32-caracteres",
        algorithm="HS256",
    )
    r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {forged}"})
    assert r.status_code == 401


def test_token_expire_refuse(client, admin):
    secret = get_settings().jwt_secret.get_secret_value()
    expired = jwt.encode(
        {
            "sub": str(admin.id),
            "role": "admin",
            "type": "access",
            "iat": datetime.now(UTC) - timedelta(hours=2),
            "exp": datetime.now(UTC) - timedelta(hours=1),
        },
        secret,
        algorithm="HS256",
    )
    r = client.get("/api/v1/auth/me", headers={"Authorization": f"Bearer {expired}"})
    assert r.status_code == 401
