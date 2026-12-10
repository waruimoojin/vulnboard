# Développer en local

## Lancer l'API

```bash
cp .env.example .env               # puis remplacer chaque valeur "change-moi"
docker compose up -d postgres      # PostgreSQL sur 127.0.0.1:5432

cd api
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
set -a && source ../.env && set +a # charge les variables VULNBOARD_*

python -m app.cli init-db                          # crée les tables
python -m app.cli create-admin admin@vulnboard.io  # demande le mot de passe
uvicorn app.main:app --reload --no-server-header
```

- API : `http://localhost:8000`
- Documentation interactive (dev uniquement) : `http://localhost:8000/docs`

!!! info "Générer des secrets"
    `openssl rand -base64 48` produit une valeur adaptée pour `VULNBOARD_JWT_SECRET` et `POSTGRES_PASSWORD`. L'API refuse de démarrer si `VULNBOARD_JWT_SECRET` est absent ou fait moins de 32 caractères.

## Lancer le worker

Dans un second terminal :

```bash
cd worker
python3 -m venv .venv && source .venv/bin/activate
pip install -e ../api -e ".[dev]"
export VULNBOARD_DATABASE_URL="$(grep ^VULNBOARD_DATABASE_URL ../.env | cut -d= -f2-)"
python -m vulnboard_worker
```

Le worker ne reçoit volontairement que l'URL de la base. Détails : [Le worker](../architecture/worker.md).

## Lancer le frontend

Dans un troisième terminal :

```bash
cd frontend
npm ci
npm run dev    # http://127.0.0.1:5173
```

Détails et sécurité : [Le frontend](../architecture/frontend.md).

## Configuration

Toute la configuration passe par des variables d'environnement préfixées `VULNBOARD_`.

| Variable | Défaut | Rôle |
|---|---|---|
| `VULNBOARD_ENV` | `dev` | `dev`, `test`, `staging` ou `prod`. Hors `dev`/`test`, `/docs` et `/openapi.json` sont désactivés |
| `VULNBOARD_DATABASE_URL` | PostgreSQL local | Chaîne de connexion SQLAlchemy |
| `VULNBOARD_JWT_SECRET` | *aucun, obligatoire* | Clé de signature des JWT (32 caractères minimum) |
| `VULNBOARD_ACCESS_TOKEN_MINUTES` | `15` | Durée de vie d'un token (1 à 60) |
| `VULNBOARD_MAX_FAILED_LOGINS` | `5` | Échecs avant verrouillage du compte |
| `VULNBOARD_LOCKOUT_MINUTES` | `15` | Durée du verrouillage |
| `VULNBOARD_RATE_LIMIT_ENABLED` | `true` | Limitation de débit sur la connexion |
| `VULNBOARD_LOGIN_RATE_LIMIT` | `10/minute` | Requêtes de connexion autorisées par adresse IP |
| `VULNBOARD_INGEST_RATE_LIMIT` | `30/minute` | Envois de rapports autorisés par adresse IP |
| `VULNBOARD_MAX_REPORT_BYTES` | `5242880` | Taille maximale d'un rapport (5 Mo) |
| `VULNBOARD_MAX_REPORT_DEPTH` | `32` | Imbrication JSON maximale d'un rapport |
| `VULNBOARD_CORS_ORIGINS` | `[]` | Origines autorisées, au format JSON |

## Tests et qualité

Dans `api/` comme dans `worker/` (chacun avec son venv) :

```bash
pytest            # tests unitaires et de sécurité
ruff check .      # lint, y compris les règles de sécurité (bandit)
ruff format .     # formatage
```

Les tests tournent sur une base SQLite en mémoire : ils ne nécessitent pas PostgreSQL.

Une partie des tests vérifie directement des menaces du [threat model](../securite/threat-model.md) : token signé avec l'algorithme `none`, token expiré, verrouillage après échecs, accès d'un `viewer` à une action d'`admin`… La correspondance complète est dans la [matrice des contrôles](../securite/controles.md).

## Avant chaque commit

`pre-commit install` (une seule fois) active les contrôles suivants à chaque `git commit` :

- **gitleaks** : bloque le commit si un secret est détecté ;
- **ruff** : lint et formatage du code Python ;
- détection de clés privées, de gros fichiers et de YAML invalide.

Pour lancer les contrôles sur tout le repo : `pre-commit run --all-files`.

## Documentation

```bash
pip install -r docs/requirements.txt
mkdocs serve -a 127.0.0.1:8001
```
