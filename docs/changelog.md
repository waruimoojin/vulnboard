# Journal des modifications

## Phase 4 — CI sécurisée

### 2026-12-10

- Workflow `CI` : tests et lint (API, worker, frontend, docs) et 4 jobs de sécurité (Gitleaks, Semgrep, Trivy + pip-audit, Checkov sur les workflows).
- Gate unique `vulnboard_worker.gate` : bloque à partir de `high`, mêmes parseurs que VulnBoard, échoue fermé, sans injection possible dans le runner (ADR 0011).
- 5 règles Semgrep maison qui codifient les décisions de sécurité, testées sur des exemples annotés.
- Durcissement : `permissions: {}`, actions épinglées par SHA, binaires vérifiés par SHA-256, `persist-credentials: false`, `npm ci --ignore-scripts`.
- Rapports publiés dans l'onglet Security (SARIF) et en artifacts `report-*`.
- Dependabot (actions, pip, npm), documentation publiée sur GitHub Pages.
- Threat model : T04, T09, T11 ✅ en place ; T08 🟡 partiel.

## Phase 2 — Application

### 2026-12-10 — Le frontend

- Interface React + TypeScript + Vite : connexion, tableau de bord (gravité, outils, statuts, tendance 30 jours), liste des vulnérabilités (filtres, pagination, détail, changement de statut pour les admins), file des rapports.
- Token JWT en mémoire uniquement, déconnexion à l'expiration et au premier 401 (ADR 0010).
- Données des rapports toujours affichées comme du texte ; emplacements jamais cliquables ; CSP stricte sans `unsafe-inline` en production.
- Deux dépendances d'exécution (`react`, `react-dom`), `npm audit` propre.
- API : `GET /api/v1/stats` et tri des vulnérabilités par gravité.
- 13 tests frontend, 42 tests API, 28 tests worker (83 au total). Threat model : T06 ✅ en place.

### 2026-12-10 — Le worker

- Parseurs pour Semgrep et Gitleaks (SARIF), Trivy (vulnérabilités, configurations, secrets), Checkov, Hadolint et OWASP ZAP.
- Déduplication par empreinte (outil + règle + emplacement), cycle de vie automatique : corrigé quand la faille disparaît, rouvert en cas de régression ; statuts humains préservés.
- Limites : 30 s de parsing, 10 000 résultats, champs tronqués ; un rapport invalide passe à `failed` sans bloquer les autres.
- Aucune valeur de secret recopiée depuis les rapports (nouvelle menace T20).
- Verrouillage `FOR UPDATE SKIP LOCKED` : plusieurs workers possibles.
- Configuration de l'API découpée : le worker n'a plus besoin du secret JWT (ADR 0008).
- `POST /reports` accepte aussi une liste JSON (formats Hadolint et Checkov).
- 28 tests pour le worker (66 au total). Threat model : T05, T16 et T20 ✅ en place. ADR 0008 et 0009.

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
