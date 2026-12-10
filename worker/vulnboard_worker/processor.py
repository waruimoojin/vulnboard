"""Traitement des rapports en attente.

Pour chaque rapport :
1. parsing avec des limites strictes (durée, nombre de résultats) ;
2. déduplication par empreinte : une faille déjà connue est mise à jour, pas recréée ;
3. cycle de vie : une faille absente du nouveau scan de son outil passe à `fixed`,
   et une faille `fixed` qui réapparaît repasse à `open` (régression).

Un rapport invalide passe à `failed` avec un message court, sans bloquer les suivants.
"""

import logging
import signal
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import UTC, datetime

from sqlalchemy import select
from sqlalchemy.orm import Session

from app.models import Report, ReportStatus, Vulnerability, VulnStatus
from vulnboard_worker.config import get_worker_settings
from vulnboard_worker.findings import Finding
from vulnboard_worker.parsers import PARSERS, ReportFormatError

logger = logging.getLogger("vulnboard.worker")


class ParseTimeout(Exception):
    pass


class TooManyFindings(Exception):
    pass


@contextmanager
def time_limit(seconds: int) -> Iterator[None]:
    """Interrompt le bloc s'il dépasse `seconds` (Linux, thread principal)."""

    def _raise(signum, frame):
        raise ParseTimeout(f"traitement interrompu après {seconds} s")

    previous = signal.signal(signal.SIGALRM, _raise)
    signal.setitimer(signal.ITIMER_REAL, seconds)
    try:
        yield
    finally:
        signal.setitimer(signal.ITIMER_REAL, 0)
        signal.signal(signal.SIGALRM, previous)


def parse_report(report: Report) -> dict[str, Finding]:
    """Retourne les résultats du rapport, dédupliqués par empreinte."""
    settings = get_worker_settings()
    parser = PARSERS.get(report.tool)
    if parser is None:
        raise ReportFormatError(f"outil non pris en charge : {report.tool}")

    findings: dict[str, Finding] = {}
    with time_limit(settings.parse_timeout_seconds):
        for finding in parser(report.tool, report.raw):
            findings[finding.fingerprint] = finding
            if len(findings) > settings.max_findings:
                raise TooManyFindings(f"plus de {settings.max_findings} résultats")
    return findings


def apply_findings(db: Session, report: Report, findings: dict[str, Finding]) -> dict[str, int]:
    """Met à jour la table des vulnérabilités. Retourne des compteurs pour les logs."""
    now = datetime.now(UTC)
    stats = {"new": 0, "seen": 0, "reopened": 0, "fixed": 0}

    known = {
        v.fingerprint: v
        for v in db.scalars(select(Vulnerability).where(Vulnerability.tool == report.tool))
    }

    for fp, f in findings.items():
        vuln = known.get(fp)
        if vuln is None:
            db.add(
                Vulnerability(
                    fingerprint=fp,
                    tool=f.tool,
                    rule_id=f.rule_id,
                    title=f.title,
                    description=f.description,
                    severity=f.severity,
                    location=f.location,
                    first_seen=now,
                    last_seen=now,
                    report_id=report.id,
                )
            )
            stats["new"] += 1
            continue

        vuln.last_seen = now
        vuln.report_id = report.id
        vuln.severity = f.severity
        vuln.title = f.title
        vuln.description = f.description
        if vuln.status == VulnStatus.fixed:
            vuln.status = VulnStatus.open  # régression : la faille est revenue
            stats["reopened"] += 1
        else:
            stats["seen"] += 1

    # Un rapport est un scan complet pour son outil (ADR 0009) : ce qui a disparu est corrigé.
    # Les statuts posés par un humain (acknowledged, false_positive) ne sont pas touchés.
    for fp, vuln in known.items():
        if fp not in findings and vuln.status == VulnStatus.open:
            vuln.status = VulnStatus.fixed
            stats["fixed"] += 1

    return stats


def process_report(db: Session, report: Report) -> None:
    try:
        findings = parse_report(report)
        stats = apply_findings(db, report, findings)
        report.status = ReportStatus.processed
        report.error = None
        logger.info("rapport %s (%s) traité : %s", report.id, report.tool, stats)
    except (ReportFormatError, ParseTimeout, TooManyFindings) as exc:
        # Erreurs de parsing : levées avant toute écriture en base, rien à annuler
        report.status = ReportStatus.failed
        report.error = str(exc)[:500]
        logger.warning("rapport %s (%s) rejeté : %s", report.id, report.tool, report.error)
    except Exception:
        # Erreur inattendue : le détail reste dans les logs, pas dans la base (T12)
        db.rollback()
        report.status = ReportStatus.failed
        report.error = "erreur interne pendant le traitement"
        logger.exception("rapport %s (%s) : erreur inattendue", report.id, report.tool)
    report.processed_at = datetime.now(UTC)
    db.commit()


def process_pending(db: Session) -> int:
    """Traite jusqu'à `batch_size` rapports en attente. Retourne le nombre traité.

    Chaque rapport est verrouillé (`FOR UPDATE SKIP LOCKED` sur PostgreSQL) pendant sa
    propre transaction : plusieurs workers peuvent tourner sans traiter deux fois le même
    rapport.
    """
    settings = get_worker_settings()
    done = 0
    while done < settings.batch_size:
        report = db.scalar(
            select(Report)
            .where(Report.status == ReportStatus.pending)
            .order_by(Report.id)
            .limit(1)
            .with_for_update(skip_locked=True)
        )
        if report is None:
            break
        process_report(db, report)  # se termine par un commit, qui libère le verrou
        done += 1
    return done
