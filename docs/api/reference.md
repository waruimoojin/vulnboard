# Référence de l'API

Base : `/api/v1`. Deux modes d'authentification, strictement séparés :

- **utilisateurs** : en-tête `Authorization: Bearer <JWT>`, pour toutes les routes sauf `/health`, `/auth/login` et `POST /reports` ;
- **machines** (CI, scans locaux) : en-tête `X-API-Token: vb_…`, **uniquement** pour `POST /reports`.

La documentation interactive complète (OpenAPI) est disponible sur `http://localhost:8000/docs` en environnement de développement. Elle est volontairement désactivée en staging et en prod.

## Routes

| Méthode | Route | Rôle requis | Description |
|---|---|---|---|
| `GET` | `/health` | — | État de l'API |
| `POST` | `/api/v1/auth/login` | — | Connexion, retourne un JWT |
| `GET` | `/api/v1/auth/me` | connecté | Utilisateur courant |
| `GET` | `/api/v1/users` | `admin` | Liste des utilisateurs |
| `POST` | `/api/v1/users` | `admin` | Création d'un utilisateur |
| `GET` | `/api/v1/vulnerabilities` | connecté | Liste paginée et filtrable |
| `GET` | `/api/v1/vulnerabilities/{id}` | connecté | Détail |
| `PATCH` | `/api/v1/vulnerabilities/{id}` | `admin` | Changement de statut |
| `POST` | `/api/v1/tokens` | `admin` | Création d'un token d'ingestion (affiché une seule fois) |
| `GET` | `/api/v1/tokens` | `admin` | Liste des tokens (sans leur valeur) |
| `DELETE` | `/api/v1/tokens/{id}` | `admin` | Révocation d'un token |
| `POST` | `/api/v1/reports` | token d'ingestion | Envoi d'un rapport de scan (mis en file pour le worker) |
| `GET` | `/api/v1/reports` | connecté | File des rapports et leur statut de traitement |
| `GET` | `/api/v1/stats` | connecté | Agrégats du tableau de bord : ouvertes par gravité et par outil, répartition par statut, nouvelles détections par jour sur 30 jours |

## Exemples

```bash
# Connexion
TOKEN=$(curl -s -X POST http://localhost:8000/api/v1/auth/login \
  -d "username=admin@vulnboard.io" -d "password=$VB_PASSWORD" | jq -r .access_token)

# Vulnérabilités critiques encore ouvertes
curl -s -H "Authorization: Bearer $TOKEN" \
  "http://localhost:8000/api/v1/vulnerabilities?severity=critical&status=open&limit=20"

# Marquer une vulnérabilité comme corrigée (admin)
curl -s -X PATCH -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"status": "fixed"}' http://localhost:8000/api/v1/vulnerabilities/42
```

## Envoyer un rapport de scan

```bash
# 1. Un admin crée un token (la valeur n'est affichée qu'ici)
curl -s -X POST -H "Authorization: Bearer $TOKEN" -H "Content-Type: application/json" \
  -d '{"name": "scan-local"}' http://localhost:8000/api/v1/tokens

# 2. Le token sert à envoyer un rapport
semgrep scan --config auto --sarif -o semgrep.sarif
jq -n --slurpfile r semgrep.sarif '{tool: "semgrep", source: "poste-dev", report: $r[0]}' \
  | curl -s -X POST -H "X-API-Token: $VB_INGEST_TOKEN" -H "Content-Type: application/json" \
      --data-binary @- http://localhost:8000/api/v1/reports
```

Corps attendu :

| Champ | Contrainte |
|---|---|
| `tool` | `gitleaks`, `semgrep`, `trivy`, `checkov`, `hadolint` ou `zap` |
| `source` | 1 à 200 caractères parmi lettres, chiffres, espace et `. : / # @ - _` (défaut `manual`) |
| `report` | objet ou liste JSON : le rapport brut de l'outil (Hadolint et Checkov produisent des listes) |

Aucun autre champ n'est accepté. La réponse `202 Accepted` signifie que le rapport est **en file** (`status: pending`) : son contenu est interprété ensuite par le worker.

Limites : 5 Mo par rapport, 32 niveaux d'imbrication JSON, 30 envois par minute et par adresse IP.

## Filtres de `GET /vulnerabilities`

| Paramètre | Valeurs |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `status` | `open`, `acknowledged`, `fixed`, `false_positive` |
| `tool` | nom de l'outil, ex. `semgrep` |
| `limit` | 1 à 100 (défaut 50) |
| `offset` | ≥ 0 |

Réponse : `{"items": [...], "total": 123, "limit": 50, "offset": 0}`, triée par gravité (critique d'abord), puis par date de dernière détection.

## Codes d'erreur

| Code | Signification |
|---|---|
| 401 | Token absent, invalide ou expiré, ou identifiants refusés |
| 403 | Rôle insuffisant |
| 404 | Ressource introuvable |
| 400 | JSON invalide ou trop profondément imbriqué |
| 409 | Conflit (ex. e-mail déjà utilisé) |
| 413 | Rapport trop volumineux |
| 422 | Entrée invalide |
| 429 | Trop de tentatives de connexion ou d'envois de rapports |
| 500 | Erreur interne (sans détail dans la réponse) |
