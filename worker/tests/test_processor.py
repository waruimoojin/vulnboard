"""Traitement : déduplication, cycle de vie, limites et fuites de secrets (T05, T16, T20)."""

import time

from sqlalchemy import func, select

from app.models import ReportStatus, Vulnerability, VulnStatus
from tests.conftest import SECRET_MARKERS, load
from vulnboard_worker import parsers
from vulnboard_worker.config import get_worker_settings
from vulnboard_worker.processor import process_pending


def count(db) -> int:
    return db.scalar(select(func.count()).select_from(Vulnerability))


def statuses(db) -> dict[str, VulnStatus]:
    return {v.rule_id: v.status for v in db.scalars(select(Vulnerability))}


def test_rapport_traite_et_vulnerabilites_creees(db, submit):
    report = submit("trivy", load("trivy.json"))
    assert process_pending(db) == 1
    assert report.status == ReportStatus.processed
    assert report.processed_at is not None
    assert count(db) == 4


def test_meme_rapport_deux_fois_pas_de_doublon(db, submit):
    submit("semgrep", load("semgrep.sarif.json"))
    process_pending(db)
    first = {v.fingerprint: v.last_seen for v in db.scalars(select(Vulnerability))}

    submit("semgrep", load("semgrep.sarif.json"))
    process_pending(db)
    assert count(db) == 2
    for v in db.scalars(select(Vulnerability)):
        assert v.last_seen >= first[v.fingerprint]


def test_faille_disparue_marquee_corrigee_puis_rouverte(db, submit):
    full = load("hadolint.json")
    submit("hadolint", full)
    process_pending(db)

    submit("hadolint", [i for i in full if i["code"] != "DL3002"])  # DL3002 corrigée
    process_pending(db)
    assert statuses(db)["DL3002"] == VulnStatus.fixed
    assert statuses(db)["DL3007"] == VulnStatus.open

    submit("hadolint", full)  # régression : DL3002 revient
    process_pending(db)
    assert statuses(db)["DL3002"] == VulnStatus.open


def test_statut_humain_jamais_ecrase(db, submit):
    full = load("hadolint.json")
    submit("hadolint", full)
    process_pending(db)
    vuln = db.scalar(select(Vulnerability).where(Vulnerability.rule_id == "DL3013"))
    vuln.status = VulnStatus.false_positive
    db.commit()

    submit("hadolint", [])  # plus rien : seules les failles "open" passent à fixed
    process_pending(db)
    assert statuses(db)["DL3013"] == VulnStatus.false_positive
    assert statuses(db)["DL3007"] == VulnStatus.fixed


def test_un_outil_ne_ferme_pas_les_failles_d_un_autre(db, submit):
    submit("trivy", load("trivy.json"))
    submit("hadolint", load("hadolint.json"))
    process_pending(db)
    submit("hadolint", [])
    process_pending(db)
    trivy_vulns = db.scalars(select(Vulnerability).where(Vulnerability.tool == "trivy"))
    assert all(v.status == VulnStatus.open for v in trivy_vulns)


def test_aucun_secret_stocke(db, submit):
    submit("gitleaks", load("gitleaks.sarif.json"))
    submit("trivy", load("trivy.json"))
    process_pending(db)
    for v in db.scalars(select(Vulnerability)):
        stored = " ".join(str(x) for x in (v.title, v.description, v.location, v.rule_id))
        for marker in SECRET_MARKERS:
            assert marker not in stored


def test_rapport_malforme_failed_sans_bloquer_les_suivants(db, submit):
    bad = submit("semgrep", {"pas": "du sarif"})
    good = submit("hadolint", load("hadolint.json"))
    assert process_pending(db) == 2
    assert bad.status == ReportStatus.failed
    assert "SARIF attendu" in bad.error
    assert good.status == ReportStatus.processed


def test_outil_inconnu_failed(db, submit):
    report = submit("outil-maison", {})
    process_pending(db)
    assert report.status == ReportStatus.failed


def test_trop_de_resultats_failed(db, submit, monkeypatch):
    monkeypatch.setattr(get_worker_settings(), "max_findings", 2)
    report = submit("hadolint", load("hadolint.json"))  # 3 résultats
    process_pending(db)
    assert report.status == ReportStatus.failed
    assert count(db) == 0  # rien d'écrit pour un rapport rejeté


def test_parsing_trop_long_interrompu(db, submit, monkeypatch):
    monkeypatch.setattr(get_worker_settings(), "parse_timeout_seconds", 1)

    def slow_parser(tool, report):
        time.sleep(5)
        yield from ()

    monkeypatch.setitem(parsers.PARSERS, "zap", slow_parser)
    report = submit("zap", {})
    start = time.monotonic()
    process_pending(db)
    assert time.monotonic() - start < 3
    assert report.status == ReportStatus.failed
    assert "interrompu" in report.error


def test_erreur_inattendue_message_generique(db, submit, monkeypatch):
    def broken_parser(tool, report):
        raise RuntimeError("détail interne /etc/vulnboard/secret")
        yield

    monkeypatch.setitem(parsers.PARSERS, "zap", broken_parser)
    report = submit("zap", {})
    process_pending(db)
    assert report.status == ReportStatus.failed
    assert report.error == "erreur interne pendant le traitement"


def test_seuls_les_rapports_en_attente_sont_traites(db, submit):
    submit("hadolint", load("hadolint.json"))
    process_pending(db)
    assert process_pending(db) == 0


def test_lot_limite(db, submit, monkeypatch):
    monkeypatch.setattr(get_worker_settings(), "batch_size", 2)
    for _ in range(3):
        submit("hadolint", load("hadolint.json"))
    assert process_pending(db) == 2
    assert process_pending(db) == 1
