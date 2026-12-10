"""Chaque parseur sur un rapport réaliste de son outil."""

import pytest

from app.models import Severity
from tests.conftest import load
from vulnboard_worker.parsers import PARSERS, ReportFormatError


def parse(tool: str, fixture: str):
    return list(PARSERS[tool](tool, load(fixture)))


def test_semgrep_sarif():
    findings = parse("semgrep", "semgrep.sarif.json")
    assert len(findings) == 2
    sqli = next(f for f in findings if "formatted-sql-query" in f.rule_id)
    # security-severity 7.5 → high (prioritaire sur le niveau SARIF)
    assert sqli.severity == Severity.high
    assert sqli.location == "api/app/legacy.py:42"
    assert sqli.title == "Requête SQL construite par formatage de chaîne"
    debug = next(f for f in findings if "debug-enabled" in f.rule_id)
    assert debug.severity == Severity.medium  # pas de score → niveau SARIF "warning"


def test_semgrep_ne_recopie_pas_le_code_source():
    for f in parse("semgrep", "semgrep.sarif.json"):
        assert "cursor.execute" not in f"{f.title}{f.description}{f.location}"


def test_gitleaks_toujours_high_et_titre_issu_de_la_regle():
    findings = parse("gitleaks", "gitleaks.sarif.json")
    assert len(findings) == 2
    assert all(f.severity == Severity.high for f in findings)
    aws = next(f for f in findings if f.rule_id == "aws-access-token")
    assert aws.title == "AWS Access Key"
    assert aws.location == "config/settings.py:3"
    assert aws.description is None


def test_trivy_vulnerabilites_misconfigurations_et_secrets():
    findings = parse("trivy", "trivy.json")
    by_rule = {f.rule_id: f for f in findings}
    assert set(by_rule) == {"CVE-2024-45491", "CVE-2023-50495", "DS002", "github-pat"}
    assert by_rule["CVE-2024-45491"].severity == Severity.critical
    assert "2.5.0-1+deb12u1" in by_rule["CVE-2024-45491"].description
    assert "pas de correctif" in by_rule["CVE-2023-50495"].description
    assert by_rule["DS002"].location == "Dockerfile:1"
    assert by_rule["github-pat"].location == "app/config.py:12"


def test_trivy_emplacement_sans_version():
    cve = next(f for f in parse("trivy", "trivy.json") if f.rule_id == "CVE-2024-45491")
    assert "2.5.0" not in cve.location
    assert cve.location.endswith("› libexpat1")


def test_checkov_liste_de_frameworks_et_gravite_absente():
    findings = parse("checkov", "checkov.json")
    assert len(findings) == 2
    tf = next(f for f in findings if f.rule_id == "CKV_K8S_20")
    assert tf.severity == Severity.medium  # severity null → medium par défaut
    assert tf.location == "/infra/terraform/falco.tf:10 (helm_release.falco)"
    k8s = next(f for f in findings if f.rule_id == "CKV_K8S_40")
    assert k8s.severity == Severity.low


def test_hadolint():
    findings = parse("hadolint", "hadolint.json")
    assert [f.rule_id for f in findings] == ["DL3007", "DL3013", "DL3002"]
    assert findings[2].location == "api/Dockerfile:9"
    assert all(f.severity == Severity.medium for f in findings)


def test_zap():
    findings = parse("zap", "zap.json")
    assert len(findings) == 2
    csp = next(f for f in findings if f.rule_id == "10038")
    assert csp.severity == Severity.medium
    assert csp.location == "http://vulnboard-staging.local:8088/"


@pytest.mark.parametrize(
    ("tool", "bad"),
    [
        ("semgrep", {"pas": "du sarif"}),
        ("trivy", ["liste"]),
        ("checkov", {"autre": 1}),
        ("hadolint", {"objet": "au lieu d'une liste"}),
        ("zap", {"site": "pas une liste"}),
    ],
)
def test_format_inattendu_refuse(tool, bad):
    with pytest.raises(ReportFormatError):
        list(PARSERS[tool](tool, bad))


def test_champs_geants_tronques():
    raw = [
        {"code": "DL1", "message": "x" * 100_000, "file": "f" * 10_000, "line": 1, "level": "error"}
    ]
    (f,) = PARSERS["hadolint"]("hadolint", raw)
    assert len(f.title) <= 500
    assert len(f.location) <= 500


def test_types_inattendus_ignores_sans_plantage():
    raw = {"version": "2.1.0", "runs": [None, 42, {"results": ["texte", None, {"ruleId": 7}]}]}
    findings = list(PARSERS["semgrep"]("semgrep", raw))
    assert len(findings) == 1
    assert findings[0].rule_id == "7"
