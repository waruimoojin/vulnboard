"""En-têtes de sécurité et absence de fuite d'information (T06, T12)."""


def test_health(client):
    assert client.get("/health").json() == {"status": "ok"}


def test_en_tetes_de_securite_presents(client):
    headers = client.get("/health").headers
    assert headers["X-Content-Type-Options"] == "nosniff"
    assert headers["X-Frame-Options"] == "DENY"
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["Cache-Control"] == "no-store"


def test_vulnerabilite_inexistante_404_sans_detail(client, viewer):
    from tests.conftest import auth_header

    r = client.get("/api/v1/vulnerabilities/9999", headers=auth_header(client, viewer.email))
    assert r.status_code == 404
    assert r.json() == {"detail": "Introuvable"}
