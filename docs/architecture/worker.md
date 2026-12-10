# Le worker

Le worker transforme les rapports bruts reçus par l'API en vulnérabilités suivies dans le temps. Il tourne en continu, à côté de l'API, et ne partage avec elle que la base de données.

## Parcours d'un rapport

```mermaid
flowchart LR
    A["POST /api/v1/reports"] --> B[("reports<br/>status = pending")]
    B --> C["Worker<br/>verrouille le rapport"]
    C --> D{"Parsing<br/>≤ 30 s, ≤ 10 000 résultats"}
    D -->|"format invalide,<br/>trop long, trop gros"| E["status = failed<br/>+ message court"]
    D -->|"OK"| F["Déduplication<br/>par empreinte"]
    F --> G[("vulnerabilities")]
    F --> H["status = processed"]
```

L'API ne fait que **recevoir et valider l'enveloppe** du rapport (token, taille, profondeur, schéma). Le contenu n'est interprété que par le worker, avec ses propres limites. Un rapport piégé ne peut donc ni ralentir l'API ni bloquer les autres rapports.

## Formats pris en charge

| Outil | Format | Commande pour produire le rapport | Gravité |
|---|---|---|---|
| Semgrep | SARIF | `semgrep scan --config auto --sarif -o semgrep.sarif` | Score `security-severity` de la règle (échelle CVSS), sinon niveau SARIF |
| Gitleaks | SARIF | `gitleaks detect --redact -f sarif -r gitleaks.sarif` | Toujours `high` |
| Trivy | JSON | `trivy image -f json -o trivy.json <image>` | Champ `Severity` |
| Checkov | JSON | `checkov -d infra/ -o json > checkov.json` | Champ `severity`, `medium` s'il est vide |
| Hadolint | JSON | `hadolint -f json Dockerfile > hadolint.json` | `error` → high, `warning` → medium, `info` → low, `style` → info |
| OWASP ZAP | JSON | `zap-baseline.py -t <url> -J zap.json` | `riskcode` 3 → high, 2 → medium, 1 → low, 0 → info |

Pour Trivy, les trois familles de résultats sont lues : vulnérabilités des paquets, erreurs de configuration et secrets.

## Les secrets ne sont jamais recopiés

Un rapport Gitleaks ou Trivy contient **la valeur du secret trouvé** (champs `snippet`, `Match`, `Code`). Si VulnBoard la stockait, il deviendrait un second endroit où le secret fuit (menace **T20**).

Les parseurs ne lisent donc que la règle, le fichier et la ligne. Pour Gitleaks, le message lui-même n'est pas utilisé, car il peut citer le secret. Un test vérifie qu'aucune valeur de secret présente dans les rapports de test ne se retrouve en base.

!!! tip "Défense en profondeur"
    Lancez Gitleaks avec `--redact` : le secret est masqué dès la production du rapport, avant même d'arriver à VulnBoard.

!!! warning "Le rapport brut reste en base"
    La table `reports` conserve le rapport tel qu'il a été reçu, pour pouvoir le retraiter. Elle n'est exposée par aucune route de l'API, et une purge des rapports traités est prévue.

## Déduplication

Chaque résultat reçoit une **empreinte** : `SHA-256(outil + règle + emplacement)`.

- Le texte du message n'en fait pas partie : il peut changer d'une version de l'outil à l'autre.
- Pour Trivy, l'emplacement est `cible › paquet`, sans la version : si une mise à jour ne corrige pas la faille, c'est bien la même vulnérabilité qui persiste.

Une faille déjà connue est mise à jour (`last_seen`, gravité, titre), jamais recréée.

## Cycle de vie d'une vulnérabilité

```mermaid
stateDiagram-v2
    [*] --> open: première détection
    open --> fixed: absente du scan suivant de son outil
    fixed --> open: réapparaît (régression)
    open --> acknowledged: admin
    open --> false_positive: admin
    acknowledged --> open: admin
    false_positive --> open: admin
```

- Un rapport est considéré comme **le scan complet de son outil** ([ADR 0009](../adr/0009-rapport-scan-complet.md)) : une faille `open` absente du nouveau rapport du même outil passe à `fixed`.
- Un scan d'un outil ne ferme jamais les failles d'un autre outil.
- Les statuts posés par un humain (`acknowledged`, `false_positive`) ne sont jamais modifiés automatiquement.

## Limites et erreurs

| Situation | Effet |
|---|---|
| Format inattendu pour l'outil | `failed`, message explicite (ex. « SARIF attendu… ») |
| Parsing de plus de 30 s | Interrompu, `failed` |
| Plus de 10 000 résultats | `failed`, rien n'est écrit |
| Champ texte géant | Tronqué (titre 500, description 4 000, emplacement 500 caractères) |
| Erreur inattendue | `failed` avec un message générique ; le détail reste dans les logs |

Un rapport rejeté ne bloque jamais les suivants.

## Plusieurs workers

Chaque rapport est verrouillé avec `SELECT … FOR UPDATE SKIP LOCKED` (PostgreSQL) pendant son traitement. On peut lancer plusieurs workers sans qu'un rapport soit traité deux fois.

## Configuration

Le worker ne reçoit **que l'accès à la base**, jamais le secret JWT de l'API ([ADR 0008](../adr/0008-worker-modeles-partages.md)).

| Variable | Défaut | Rôle |
|---|---|---|
| `VULNBOARD_DATABASE_URL` | PostgreSQL local | Connexion à la base |
| `VULNBOARD_WORKER_POLL_SECONDS` | `5` | Pause quand il n'y a rien à traiter |
| `VULNBOARD_WORKER_BATCH_SIZE` | `10` | Rapports traités par lot |
| `VULNBOARD_WORKER_PARSE_TIMEOUT_SECONDS` | `30` | Durée maximale de parsing d'un rapport |
| `VULNBOARD_WORKER_MAX_FINDINGS` | `10000` | Nombre maximal de résultats par rapport |

## Lancer le worker

```bash
cd worker
python3 -m venv .venv && source .venv/bin/activate
pip install -e ../api -e ".[dev]"
export VULNBOARD_DATABASE_URL=postgresql+psycopg://vulnboard:<mot-de-passe>@localhost:5432/vulnboard

python -m vulnboard_worker          # en continu (Ctrl+C pour arrêter proprement)
python -m vulnboard_worker --once   # un seul lot
pytest                              # tests
```

## À venir

La récupération automatique des rapports dans les artifacts de GitHub Actions ([ADR 0006](../adr/0006-modele-pull.md)) sera ajoutée avec la CI, en phase 4.
