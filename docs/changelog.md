# Journal des modifications

## Phase 2 — Application (en cours)

### 2026-12-10 — Réception des rapports

- Tokens d'ingestion : création (valeur affichée une seule fois, empreinte SHA-256 stockée), liste, révocation, date de dernière utilisation, actions auditées.
- `POST /api/v1/reports` : en-tête `X-API-Token`, taille max 5 Mo lue par morceaux, profondeur JSON max 32, schéma strict (outils autorisés, aucun champ supplémentaire), 30 envois/min par IP. Le rapport est mis en file (`pending`) pour le worker.
- `GET /api/v1/reports` : file des rapports et statut de traitement.
- 18 nouveaux tests (38 au total). Threat model : T03 ✅ en place, T15 🟡 partiel.

### 2026-12-10

- API FastAPI : configuration par variables d'environnement, modèles de données (utilisateurs, tokens d'API, rapports, vulnérabilités, journal d'audit).
- Authentification JWT, hachage argon2id, verrouillage après échecs, limitation de débit sur la connexion.
- Rôles `admin` et `viewer`, relus en base à chaque requête.
- Routes : connexion, utilisateur courant, gestion des utilisateurs, liste et mise à jour des vulnérabilités.
- En-têtes de sécurité, erreurs génériques, `/docs` désactivé hors dev.
- 20 tests automatisés, dont des tests de sécurité reliés au threat model.
- Hooks pre-commit : gitleaks, ruff, détection de clés privées.
- Documentation MkDocs.

## Phase 1 — Conception

### 2026-12-10

- Cluster k3d `vulnboard` (1 server + 2 agents) sur le port 8088.
- Vue d'ensemble de l'architecture et threat model STRIDE (19 menaces).
- Décision du modèle pull ([ADR 0006](adr/0006-modele-pull.md)).

### 2026-12-03

- Choix du projet et du plan sur 8 semaines.
- Environnement : WSL2 (Ubuntu 24.04) sur SSD NVMe, Docker Engine, outils installés.
