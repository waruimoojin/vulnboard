from datetime import UTC, datetime, timedelta

from app.models import Severity, Vulnerability, VulnStatus
from tests.conftest import auth_header


def add(db, n: int, severity: Severity, tool: str, status=VulnStatus.open, days_ago: int = 0):
    for i in range(n):
        seen = datetime.now(UTC) - timedelta(days=days_ago)
        db.add(
            Vulnerability(
                fingerprint=f"{tool}{severity}{status}{days_ago}{i}".ljust(64, "0"),
                tool=tool,
                rule_id="r",
                title="t",
                severity=severity,
                status=status,
                first_seen=seen,
                last_seen=seen,
            )
        )
    db.commit()


def test_stats_requiert_une_connexion(client):
    assert client.get("/api/v1/stats").status_code == 401


def test_stats_agregats(client, db, viewer):
    add(db, 2, Severity.critical, "trivy")
    add(db, 1, Severity.high, "semgrep", days_ago=3)
    add(db, 1, Severity.high, "semgrep", status=VulnStatus.fixed)
    add(db, 1, Severity.low, "zap", days_ago=60)  # hors des 30 jours

    s = client.get("/api/v1/stats", headers=auth_header(client, viewer.email)).json()
    assert s["open_by_severity"] == {"critical": 2, "high": 1, "medium": 0, "low": 1, "info": 0}
    assert s["open_by_tool"] == {"semgrep": 1, "trivy": 2, "zap": 1}
    assert s["by_status"]["fixed"] == 1
    assert s["by_status"]["open"] == 4
    assert len(s["new_last_30_days"]) == 30
    assert sum(d["new"] for d in s["new_last_30_days"]) == 4  # la faille de 60 jours exclue
    assert s["new_last_30_days"][-1]["new"] == 3  # aujourd'hui : 2 trivy + 1 semgrep fixed


def test_stats_base_vide(client, viewer):
    s = client.get("/api/v1/stats", headers=auth_header(client, viewer.email)).json()
    assert sum(s["open_by_severity"].values()) == 0
    assert s["open_by_tool"] == {}
