"""Gate de la CI : même politique de gravité que VulnBoard, et « fail closed »."""

import json

from tests.conftest import FIXTURES
from vulnboard_worker.gate import main


def test_bloque_sur_une_faille_haute_ou_critique(capsys):
    assert main([f"trivy:{FIXTURES / 'trivy.json'}"]) == 1
    out = capsys.readouterr().out
    assert "::error title=trivy critical::CVE-2024-45491" in out


def test_passe_sous_le_seuil(tmp_path):
    report = tmp_path / "hadolint.json"
    report.write_text(
        json.dumps(
            [
                {
                    "code": "DL3007",
                    "message": "m",
                    "level": "warning",
                    "file": "Dockerfile",
                    "line": 1,
                }
            ]
        )
    )
    assert main([f"hadolint:{report}"]) == 0  # warning → medium, sous le seuil high


def test_seuil_configurable(tmp_path):
    report = tmp_path / "hadolint.json"
    report.write_text(json.dumps([{"code": "DL3007", "message": "m", "level": "warning"}]))
    assert main([f"hadolint:{report}", "--fail-on", "medium"]) == 1


def test_rapport_vide_passe(tmp_path):
    report = tmp_path / "semgrep.sarif"
    report.write_text(json.dumps({"version": "2.1.0", "runs": [{"results": []}]}))
    assert main([f"semgrep:{report}"]) == 0


def test_fail_closed_rapport_absent(tmp_path, capsys):
    assert main([f"semgrep:{tmp_path / 'absent.sarif'}"]) == 1
    assert "rapport absent" in capsys.readouterr().out


def test_fail_closed_rapport_illisible(tmp_path):
    report = tmp_path / "semgrep.sarif"
    report.write_text("{pas du json")
    assert main([f"semgrep:{report}"]) == 1


def test_fail_closed_format_inattendu(tmp_path):
    report = tmp_path / "trivy.json"
    report.write_text(json.dumps({"autre": "chose"}))
    assert main([f"trivy:{report}"]) == 1


def test_fail_closed_outil_inconnu(tmp_path):
    report = tmp_path / "x.json"
    report.write_text("{}")
    assert main([f"outil-maison:{report}"]) == 1


def test_resume_ecrit_pour_github(tmp_path, monkeypatch):
    summary = tmp_path / "summary.md"
    monkeypatch.setenv("GITHUB_STEP_SUMMARY", str(summary))
    main([f"gitleaks:{FIXTURES / 'gitleaks.sarif.json'}"])
    text = summary.read_text()
    assert "| gitleaks |" in text
    assert "bloquante" in text
    # Le résumé public de la CI ne contient pas les secrets du rapport
    assert "FAKE-SECRET-MARKER" not in text


def test_injection_de_commande_github_neutralisee(tmp_path, capsys):
    report = tmp_path / "hadolint.json"
    report.write_text(
        json.dumps(
            [{"code": "DL1", "level": "error", "message": "x\n::add-mask::secret\n::error::faux"}]
        )
    )
    main([f"hadolint:{report}"])
    lines = capsys.readouterr().out.splitlines()
    assert not any(line.startswith("::add-mask") for line in lines)
    assert any("%0A::add-mask::" in line for line in lines)
