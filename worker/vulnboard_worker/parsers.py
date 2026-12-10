"""Parseurs des rapports de scan.

Règles communes :
- on ne fait confiance à aucune structure : chaque accès est défensif (`_get`, `_items`) ;
- on ne recopie JAMAIS un extrait de code, un « snippet » ou une valeur détectée :
  un rapport Gitleaks ou Trivy contient le secret trouvé, et VulnBoard ne doit pas
  devenir un second endroit où il fuit (menace T20) ;
- chaque parseur produit des `Finding` ; le reste du traitement est commun.
"""

from collections.abc import Callable, Iterator
from typing import Any

from app.models import Severity
from vulnboard_worker.findings import Finding, make_finding, severity_from_score


class ReportFormatError(ValueError):
    """Le rapport ne correspond pas au format attendu pour l'outil."""


def _get(obj: Any, *path: str, default: Any = None) -> Any:
    for key in path:
        if not isinstance(obj, dict):
            return default
        obj = obj.get(key)
    return default if obj is None else obj


def _items(obj: Any) -> list:
    return obj if isinstance(obj, list) else []


def _severity(value: Any, mapping: dict[str, Severity], default: Severity) -> Severity:
    return mapping.get(str(value).strip().lower(), default) if value is not None else default


# --- SARIF (Semgrep, Gitleaks) ----------------------------------------------------

_SARIF_LEVELS = {
    "error": Severity.high,
    "warning": Severity.medium,
    "note": Severity.low,
    "none": Severity.info,
}


def parse_sarif(tool: str, report: Any) -> Iterator[Finding]:
    if not isinstance(report, dict) or not isinstance(report.get("runs"), list):
        raise ReportFormatError("SARIF attendu : objet avec une liste « runs »")

    for run in _items(report["runs"]):
        rules = {
            r.get("id"): r
            for r in _items(_get(run, "tool", "driver", "rules"))
            if isinstance(r, dict)
        }
        for result in _items(_get(run, "results")):
            if not isinstance(result, dict):
                continue
            rule_id = result.get("ruleId") or _get(result, "rule", "id") or "unknown"
            rule = rules.get(rule_id, {})

            if tool == "gitleaks":
                # Un secret exposé est toujours grave, quel que soit le niveau SARIF
                severity = Severity.high
            else:
                score = _get(rule, "properties", "security-severity")
                try:
                    severity = severity_from_score(float(score))
                except (TypeError, ValueError):
                    severity = _severity(result.get("level"), _SARIF_LEVELS, Severity.medium)

            locations = _items(result.get("locations"))
            phys = locations[0] if locations and isinstance(locations[0], dict) else {}
            # On ne lit que le fichier et la ligne : jamais « region.snippet »
            uri = _get(phys, "physicalLocation", "artifactLocation", "uri")
            line = _get(phys, "physicalLocation", "region", "startLine")
            location = f"{uri}:{line}" if uri and line else uri

            # Titre : description courte de la règle, sinon le message.
            # Pour gitleaks, le message peut citer le secret : on n'utilise que la règle.
            title = _get(rule, "shortDescription", "text") or _get(rule, "name")
            description = _get(rule, "fullDescription", "text")
            if tool != "gitleaks":
                title = title or _get(result, "message", "text")
                description = description or _get(result, "message", "text")
            else:
                title = title or f"Secret détecté ({rule_id})"
                description = None

            yield make_finding(
                tool=tool,
                rule_id=rule_id,
                title=title,
                severity=severity,
                location=location,
                description=description,
            )


# --- Trivy (JSON) -----------------------------------------------------------------

_TRIVY_LEVELS = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "unknown": Severity.info,
}


def parse_trivy(tool: str, report: Any) -> Iterator[Finding]:
    if not isinstance(report, dict) or "Results" not in report:
        raise ReportFormatError("JSON Trivy attendu : objet avec « Results »")

    for result in _items(report.get("Results")):
        target = _get(result, "Target")

        for v in _items(_get(result, "Vulnerabilities")):
            pkg = _get(v, "PkgName")
            installed, fixed = _get(v, "InstalledVersion"), _get(v, "FixedVersion")
            fix_hint = (
                f"Version installée : {installed}. Corrigé en : {fixed or 'pas de correctif'}."
            )
            yield make_finding(
                tool=tool,
                rule_id=_get(v, "VulnerabilityID"),
                title=_get(v, "Title") or f"{_get(v, 'VulnerabilityID')} dans {pkg}",
                severity=_severity(_get(v, "Severity"), _TRIVY_LEVELS, Severity.info),
                # Pas de version dans l'emplacement : après une mise à jour qui ne corrige
                # pas la faille, c'est la même vulnérabilité qui persiste.
                location=f"{target} › {pkg}",
                description=fix_hint,
            )

        for m in _items(_get(result, "Misconfigurations")):
            line = _get(m, "CauseMetadata", "StartLine")
            yield make_finding(
                tool=tool,
                rule_id=_get(m, "ID") or _get(m, "AVDID"),
                title=_get(m, "Title"),
                severity=_severity(_get(m, "Severity"), _TRIVY_LEVELS, Severity.info),
                location=f"{target}:{line}" if line else target,
                description=_get(m, "Resolution") or _get(m, "Description"),
            )

        for s in _items(_get(result, "Secrets")):
            # Les champs « Match » et « Code » contiennent le secret : jamais recopiés (T20)
            line = _get(s, "StartLine")
            yield make_finding(
                tool=tool,
                rule_id=_get(s, "RuleID"),
                title=_get(s, "Title") or "Secret détecté",
                severity=_severity(_get(s, "Severity"), _TRIVY_LEVELS, Severity.high),
                location=f"{target}:{line}" if line else target,
            )


# --- Checkov (JSON) ---------------------------------------------------------------

_CHECKOV_LEVELS = {
    "critical": Severity.critical,
    "high": Severity.high,
    "medium": Severity.medium,
    "low": Severity.low,
    "info": Severity.info,
}


def parse_checkov(tool: str, report: Any) -> Iterator[Finding]:
    # Checkov produit un objet pour un seul framework, une liste pour plusieurs
    blocks = report if isinstance(report, list) else [report]
    if not all(isinstance(b, dict) and "results" in b for b in blocks):
        raise ReportFormatError("JSON Checkov attendu : objet(s) avec « results »")

    for block in blocks:
        for check in _items(_get(block, "results", "failed_checks")):
            lines = _items(_get(check, "file_line_range"))
            path = _get(check, "file_path")
            location = f"{path}:{lines[0]}" if path and lines else path
            yield make_finding(
                tool=tool,
                rule_id=_get(check, "check_id"),
                title=_get(check, "check_name"),
                # La version open source de Checkov ne renseigne souvent pas la gravité
                severity=_severity(_get(check, "severity"), _CHECKOV_LEVELS, Severity.medium),
                location=f"{location} ({_get(check, 'resource')})"
                if _get(check, "resource")
                else location,
                description=_get(check, "guideline"),
            )


# --- Hadolint (JSON) --------------------------------------------------------------

_HADOLINT_LEVELS = {
    "error": Severity.high,
    "warning": Severity.medium,
    "info": Severity.low,
    "style": Severity.info,
}


def parse_hadolint(tool: str, report: Any) -> Iterator[Finding]:
    if not isinstance(report, list):
        raise ReportFormatError("JSON Hadolint attendu : liste de résultats")
    for item in report:
        if not isinstance(item, dict):
            continue
        path, line = _get(item, "file"), _get(item, "line")
        yield make_finding(
            tool=tool,
            rule_id=_get(item, "code"),
            title=_get(item, "message"),
            severity=_severity(_get(item, "level"), _HADOLINT_LEVELS, Severity.low),
            location=f"{path}:{line}" if path and line else path,
        )


# --- OWASP ZAP (JSON) -------------------------------------------------------------

_ZAP_RISK = {"3": Severity.high, "2": Severity.medium, "1": Severity.low, "0": Severity.info}


def parse_zap(tool: str, report: Any) -> Iterator[Finding]:
    if not isinstance(report, dict) or not isinstance(report.get("site"), list):
        raise ReportFormatError("JSON ZAP attendu : objet avec une liste « site »")

    for site in report["site"]:
        site_name = _get(site, "@name")
        for alert in _items(_get(site, "alerts")):
            instances = _items(_get(alert, "instances"))
            uri = _get(instances[0], "uri") if instances else None
            yield make_finding(
                tool=tool,
                rule_id=_get(alert, "pluginid") or _get(alert, "alertRef"),
                title=_get(alert, "alert") or _get(alert, "name"),
                severity=_severity(_get(alert, "riskcode"), _ZAP_RISK, Severity.info),
                location=uri or site_name,
                description=_get(alert, "solution") or _get(alert, "desc"),
            )


PARSERS: dict[str, Callable[[str, Any], Iterator[Finding]]] = {
    "semgrep": parse_sarif,
    "gitleaks": parse_sarif,
    "trivy": parse_trivy,
    "checkov": parse_checkov,
    "hadolint": parse_hadolint,
    "zap": parse_zap,
}
