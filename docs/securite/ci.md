# Pipeline CI sécurisé

Chaque pull request et chaque commit sur `main` passent par le workflow `CI` (`.github/workflows/ci.yml`). Une PR ne peut être fusionnée que si **tous** les jobs sont verts : ils sont déclarés comme *checks obligatoires* dans la protection de `main`.

```mermaid
flowchart LR
    PR["Pull request"] --> T["Tests et qualité<br/>API · Worker · Frontend · Docs"]
    PR --> S["Sécurité<br/>Gitleaks · Semgrep · Trivy · pip-audit · npm audit · Checkov"]
    S --> R["Rapports<br/>onglet Security + artifacts"]
    S --> G{"Gate<br/>high ou critical ?"}
    T --> M{"Tous verts ?"}
    G -->|non| M
    G -->|oui| X["❌ Fusion bloquée"]
    M -->|oui| OK["✅ Fusion possible"]
    M -->|non| X
```

## Les jobs

| Job | Ce qu'il vérifie | Bloque si |
|---|---|---|
| API · tests et lint | `ruff` (dont les règles de sécurité bandit), 42 tests | Une erreur de lint ou un test échoue |
| Worker · tests et lint | `ruff`, 38 tests (parseurs, traitement, gate) | Idem |
| Frontend · tests, audit et build | `npm ci --ignore-scripts`, `npm audit`, 13 tests, types, build | Une dépendance `high`/`critical`, un test ou le build échoue |
| Documentation · build strict | `mkdocs build --strict` | Un lien cassé ou une page absente de la navigation |
| Sécurité · secrets | **Gitleaks** sur tout l'historique Git | Un secret est trouvé |
| Sécurité · analyse statique | **Semgrep** : règles communautaires (`p/python`, `p/typescript`, `p/react`, `p/owasp-top-ten`) + [règles maison](#les-regles-maison) | Un résultat `high`/`critical` |
| Sécurité · dépendances et configuration | **Trivy** (dépendances npm, secrets, configuration) + **pip-audit** (dépendances Python) | Un résultat Trivy `high`/`critical`, ou toute vulnérabilité Python connue |
| Sécurité · workflows | **Checkov** sur les workflows GitHub Actions | Un contrôle en échec |

## Une seule politique de gravité

Le seuil de blocage est appliqué par `python -m vulnboard_worker.gate`, qui lit les rapports avec **les mêmes parseurs que le worker** ([ADR 0011](../adr/0011-gate-de-securite.md)). Une faille qui bloque une PR a donc exactement la gravité qu'elle aura ensuite dans VulnBoard.

- **Seuil** : `high` et `critical` bloquent ; `medium` et en dessous sont visibles, mais n'empêchent pas la fusion.
- **Fail closed** : un rapport absent, illisible ou au format inattendu **bloque**. Un scanner qui plante ne doit jamais laisser passer une PR en silence.
- **Résumé** : un tableau par outil s'affiche dans le résumé du job sur GitHub.
- **Pas d'injection** : les titres et emplacements, qui viennent du code de la PR, sont échappés avant d'être écrits dans les commandes `::error::` du runner.

Les rapports sont toujours publiés, même quand le gate bloque : dans l'onglet **Security** du repo (SARIF de Gitleaks et Semgrep) et en *artifacts* `report-*`, conservés 30 jours. C'est là que le worker les récupérera ([ADR 0006](../adr/0006-modele-pull.md)).

## Les règles maison

`.semgrep/vulnboard.yml` transforme les décisions de sécurité du projet en contrôles automatiques :

| Règle | Interdit | Décision protégée |
|---|---|---|
| `vulnboard-react-dangerously-set-inner-html` | `dangerouslySetInnerHTML` | Données des scanners affichées comme du texte (T06) |
| `vulnboard-token-in-web-storage` | `localStorage.setItem`, `sessionStorage.setItem`, `document.cookie =` | Token en mémoire ([ADR 0010](../adr/0010-token-en-memoire.md)) |
| `vulnboard-sql-built-from-string` | SQL construit avec une f-string, `%`, `+` ou `.format()` | Requêtes paramétrées (T04) |
| `vulnboard-jwt-decode-unsafe` | `jwt.decode` sans `algorithms=` ou sans vérification de signature | JWT durci (T02) |
| `vulnboard-worker-reads-secret-value` | Lire `snippet`, `Match` ou `Code` dans le worker | Aucun secret recopié (T20) |

Chaque règle est elle-même testée : `.semgrep/examples/` contient du code volontairement vulnérable annoté (`# ruleid:` / `# ok:`), et `python .semgrep/test_rules.py` vérifie que chaque règle attrape exactement ce qu'elle doit. Ce test tourne avant le scan dans la CI.

!!! note "Pourquoi les tests sont exclus de Semgrep"
    Les tests contiennent des charges d'attaque volontaires (JWT `alg: none`, clés de signature factices, XSS) pour vérifier que l'application les refuse. Ils sont exclus de Semgrep (`.semgrepignore`) mais restent analysés par ruff et par Gitleaks.

## Durcissement des workflows (T09)

| Mesure | Pourquoi |
|---|---|
| Déclencheur `pull_request`, jamais `pull_request_target` | Le code d'une PR venant d'un fork s'exécute sans secret et avec un token en lecture seule |
| `permissions: {}` au niveau du workflow, puis le minimum par job | Un job compromis ne peut rien modifier ; seuls les jobs de scan ont `security-events: write`, et seul le déploiement des docs a `pages: write` |
| Actions épinglées par **empreinte de commit** (`@3d3c42e…`), version en commentaire | Un tag comme `v7` peut être déplacé vers du code malveillant ; une empreinte, non |
| Binaires Gitleaks et Trivy vérifiés par **SHA-256** avant exécution | Un binaire altéré au téléchargement est refusé |
| Outils Python épinglés en version exacte | Pas de mise à jour silencieuse d'un outil de sécurité |
| `persist-credentials: false` | Le token GitHub n'est pas laissé dans `.git/config` après le checkout |
| `npm ci --ignore-scripts` | Les scripts d'installation des paquets npm ne s'exécutent pas |
| Publication SARIF seulement depuis le repo lui-même | Les PR de forks n'ont pas les droits d'écriture |
| `timeout-minutes` sur chaque job, `concurrency` | Pas de job bloqué indéfiniment, pas d'exécutions en double |
| Checkov sur les workflows | Ces règles sont elles-mêmes vérifiées : 260 contrôles passés |

Les workflows sont aussi vérifiés localement avec `actionlint`.

## Dépendances à jour

Dependabot (`.github/dependabot.yml`) ouvre chaque semaine une PR groupée par écosystème : actions GitHub, Python (API et worker), npm (frontend), et chaque mois pour les outils de la documentation.

Un délai (`cooldown`) de **7 jours** s'applique avant qu'une nouvelle version soit proposée : les paquets piégés après le vol du compte d'un mainteneur sont généralement repérés et retirés dans ce délai. Ce point a été signalé par Semgrep (`dependabot-missing-cooldown`) dès le premier passage de la CI. Chaque PR Dependabot passe par toute la CI avant de pouvoir être fusionnée, y compris quand elle met à jour les empreintes des actions.

Côté GitHub : la détection de secrets, la *push protection* et les alertes Dependabot sont activées sur le repo.

## Documentation publiée

Le workflow `Documentation` (`.github/workflows/docs.yml`) construit ce site et le publie sur GitHub Pages à chaque modification de `docs/` sur `main` : [waruimoojin.github.io/vulnboard](https://waruimoojin.github.io/vulnboard/).

## Reproduire en local

```bash
pre-commit run --all-files                                   # secrets, lint, format
semgrep scan --config .semgrep/vulnboard.yml --error .       # règles maison
python .semgrep/test_rules.py                                # test des règles maison
gitleaks detect --source . --redact                          # secrets dans l'historique
cd frontend && npm audit --audit-level=high                  # dépendances npm
checkov -d . --framework github_actions --compact            # workflows
actionlint .github/workflows/*.yml                           # syntaxe des workflows
```
