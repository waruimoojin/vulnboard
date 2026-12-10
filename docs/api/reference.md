# Référence de l'API

Base : `/api/v1`. Toutes les routes, sauf `/health` et `/auth/login`, exigent l'en-tête `Authorization: Bearer <token>`.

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

## Filtres de `GET /vulnerabilities`

| Paramètre | Valeurs |
|---|---|
| `severity` | `critical`, `high`, `medium`, `low`, `info` |
| `status` | `open`, `acknowledged`, `fixed`, `false_positive` |
| `tool` | nom de l'outil, ex. `semgrep` |
| `limit` | 1 à 100 (défaut 50) |
| `offset` | ≥ 0 |

Réponse : `{"items": [...], "total": 123, "limit": 50, "offset": 0}`.

## Codes d'erreur

| Code | Signification |
|---|---|
| 401 | Token absent, invalide ou expiré, ou identifiants refusés |
| 403 | Rôle insuffisant |
| 404 | Ressource introuvable |
| 409 | Conflit (ex. e-mail déjà utilisé) |
| 422 | Entrée invalide |
| 429 | Trop de tentatives de connexion |
| 500 | Erreur interne (sans détail dans la réponse) |
