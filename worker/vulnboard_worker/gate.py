"""Gate de sécurité de la CI.

    python -m vulnboard_worker.gate semgrep:reports/semgrep.sarif trivy:reports/trivy.json

Lit les rapports avec LES MÊMES parseurs que le worker : la gravité qui bloque une
pull request est exactement celle affichée ensuite dans VulnBoard (une seule politique).

- Bloque (code de sortie 1) dès qu'un résultat atteint le seuil (`--fail-on`, défaut high).
- Fail closed : un rapport absent, illisible ou au format inattendu bloque aussi.
  Un scanner qui plante ne doit jamais laisser passer une PR en silence.
- Écrit un résumé en Markdown dans $GITHUB_STEP_SUMMARY quand il tourne dans GitHub Actions.
"""

import argparse
import json
import os
import sys
from collections import Counter
from pathlib import Path

from app.models import Severity
from vulnboard_worker.findings import Finding
from vulnboard_worker.parsers import PARSERS, ReportFormatError

ORDER = list(Severity)  # critical, high, medium, low, info


def escape(value: str) -> str:
    """Échappe une donnée avant de l'écrire dans une commande de workflow GitHub.

    Les titres et emplacements viennent des rapports, donc potentiellement du code de la PR :
    un retour à la ligne permettrait d'injecter une commande `::…::` dans le runner.
    """
    return value.replace("%", "%25").replace("\r", "%0D").replace("\n", "%0A")


def blocking(findings: list[Finding], threshold: Severity) -> list[Finding]:
    limit = ORDER.index(threshold)
    return [f for f in findings if ORDER.index(f.severity) <= limit]


def load(tool: str, path: Path) -> list[Finding]:
    if tool not in PARSERS:
        raise ReportFormatError(f"outil inconnu : {tool}")
    raw = json.loads(path.read_text(encoding="utf-8"))
    return list(PARSERS[tool](tool, raw))


def summary(rows: list[tuple[str, str, Counter, int, str]], threshold: Severity) -> str:
    lines = [
        f"### Gate de sécurité (bloque à partir de `{threshold.value}`)",
        "",
        "| Outil | Rapport | Critique | Haute | Moyenne | Faible | Info | Résultat |",
        "|---|---|---|---|---|---|---|---|",
    ]
    for tool, path, counts, blocked, error in rows:
        if error:
            result = f"❌ {error}"
        else:
            result = f"❌ {blocked} bloquante(s)" if blocked else "✅ OK"
        cells = " | ".join(str(counts.get(s, 0)) for s in ORDER)
        lines.append(f"| {tool} | `{path}` | {cells} | {result} |")
    return "\n".join(lines) + "\n"


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(description="Gate de sécurité VulnBoard")
    parser.add_argument("reports", nargs="+", metavar="OUTIL:CHEMIN")
    parser.add_argument("--fail-on", default="high", choices=[s.value for s in Severity])
    args = parser.parse_args(argv)
    threshold = Severity(args.fail_on)

    failed = False
    rows = []
    for spec in args.reports:
        tool, _, path = spec.partition(":")
        counts: Counter = Counter()
        try:
            findings = load(tool, Path(path))
            counts = Counter(f.severity for f in findings)
            bad = blocking(findings, threshold)
            rows.append((tool, path, counts, len(bad), ""))
            for f in bad:
                message = f"{f.rule_id} — {f.title} ({f.location or 'emplacement inconnu'})"
                print(f"::error title={tool} {f.severity.value}::{escape(message)}")
            failed |= bool(bad)
        except FileNotFoundError:
            rows.append((tool, path, counts, 0, "rapport absent"))
            failed = True
        except (ValueError, ReportFormatError) as exc:  # JSON invalide ou format inattendu
            rows.append((tool, path, counts, 0, f"rapport illisible ({exc})"[:120]))
            failed = True

    text = summary(rows, threshold)
    print(text)
    if step_summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(step_summary, "a", encoding="utf-8") as fh:
            fh.write(text)
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
