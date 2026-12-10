"""Format commun dans lequel chaque parseur traduit son rapport."""

import hashlib
from dataclasses import dataclass

from app.models import Severity

MAX_TITLE = 500
MAX_DESCRIPTION = 4000
MAX_LOCATION = 500
MAX_RULE_ID = 200


@dataclass(frozen=True)
class Finding:
    tool: str
    rule_id: str
    title: str
    severity: Severity
    location: str | None = None
    description: str | None = None

    @property
    def fingerprint(self) -> str:
        """Identifiant stable d'une même faille d'un scan à l'autre.

        Construit à partir de l'outil, de la règle et de l'emplacement, jamais à partir du
        texte du message (qui peut varier) ni d'un éventuel extrait de code.
        """
        key = "\x1f".join((self.tool, self.rule_id, self.location or ""))
        return hashlib.sha256(key.encode()).hexdigest()


def clip(value: object, limit: int) -> str | None:
    """Convertit en texte et tronque : un rapport ne peut pas imposer des champs géants."""
    if value is None:
        return None
    text = str(value).strip()
    if not text:
        return None
    return text if len(text) <= limit else text[: limit - 1] + "…"


def make_finding(
    *,
    tool: str,
    rule_id: object,
    title: object,
    severity: Severity,
    location: object = None,
    description: object = None,
) -> Finding:
    return Finding(
        tool=tool,
        rule_id=clip(rule_id, MAX_RULE_ID) or "unknown",
        title=clip(title, MAX_TITLE) or clip(rule_id, MAX_TITLE) or "Sans titre",
        severity=severity,
        location=clip(location, MAX_LOCATION),
        description=clip(description, MAX_DESCRIPTION),
    )


def severity_from_score(score: float) -> Severity:
    """Échelle CVSS, utilisée par la propriété SARIF « security-severity »."""
    if score >= 9.0:
        return Severity.critical
    if score >= 7.0:
        return Severity.high
    if score >= 4.0:
        return Severity.medium
    if score > 0:
        return Severity.low
    return Severity.info
