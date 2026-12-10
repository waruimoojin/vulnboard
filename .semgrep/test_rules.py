"""Vérifie que chaque règle maison attrape les exemples annotés `# ruleid: <règle>`
et ne signale rien sur les lignes `ok`.

    python .semgrep/test_rules.py

Les exemples sont copiés hors du repo avant l'analyse : ils sont exclus du scan normal
(.semgrepignore) puisqu'ils contiennent volontairement du code vulnérable.
"""

import json
import re
import shutil
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

HERE = Path(__file__).parent
ANNOTATION = re.compile(r"(?:#|//)\s*ruleid:\s*([\w-]+)")


def main() -> int:
    expected: Counter = Counter()
    for path in (HERE / "examples").rglob("*"):
        if path.is_file():
            expected.update(ANNOTATION.findall(path.read_text()))

    with tempfile.TemporaryDirectory() as tmp:
        target = Path(tmp) / "examples"
        shutil.copytree(HERE / "examples", target)
        out = subprocess.run(
            ["semgrep", "scan", "--metrics=off", "--quiet", "--json",
             "--config", str(HERE / "vulnboard.yml"), "."],
            cwd=target, capture_output=True, text=True, check=False,
        )
    results = json.loads(out.stdout)["results"]
    found = Counter(r["check_id"].split(".")[-1] for r in results)

    ok = found == expected
    for rule in sorted(set(expected) | set(found)):
        status = "OK " if found[rule] == expected[rule] else "ÉCHEC"
        print(f"{status} {rule}: attendu {expected[rule]}, trouvé {found[rule]}")
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
