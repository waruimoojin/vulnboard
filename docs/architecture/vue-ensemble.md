# Architecture — VulnBoard

VulnBoard centralise les vulnérabilités remontées par les scanners de sécurité (Gitleaks, Semgrep, Trivy, Checkov, OWASP ZAP) et les présente dans un tableau de bord avec suivi (statut, gravité, tendances).

L'application est elle-même construite et déployée par un pipeline DevSecOps dont les rapports de scan alimentent VulnBoard : l'outil surveille sa propre sécurité.

## Vue d'ensemble

```mermaid
flowchart LR
    subgraph GH["GitHub (Internet)"]
        DEV["Développeur<br/>pre-commit Gitleaks"] --> PR["Pull request<br/>main protégée"]
        PR --> CI["GitHub Actions<br/>SAST · SCA · IaC · build · scan · SBOM · cosign"]
        CI --> GHCR[("GHCR<br/>images signées")]
        CI --> ART[("Artifacts CI<br/>rapports SARIF / JSON")]
        CI --> GITOPS[("Repo Git<br/>manifests k8s")]
    end

    subgraph K3D["Cluster k3d (PC local, WSL2)"]
        ING["Traefik<br/>Ingress"]
        subgraph NS["namespace vulnboard-staging / vulnboard-prod"]
            FE["frontend<br/>React + nginx non-root"]
            API["api<br/>FastAPI"]
            WK["worker<br/>Python"]
            DB[("PostgreSQL")]
        end
        ARGO["Argo CD"]
        KYV["Kyverno"]
        FALCO["Falco + Falcosidekick"]
        MON["Prometheus · Grafana · Loki"]
    end

    USER["Navigateur"] -->|"HTTP :8088"| ING
    ING -->|"/"| FE
    ING -->|"/api"| API
    API --> DB
    WK --> DB
    WK -.->|"pull (token lecture seule)"| ART
    ARGO -.->|"pull"| GITOPS
    NS -.->|"pull images"| GHCR
    KYV -.->|"vérifie signature cosign"| NS
    FALCO -->|"alertes"| MON
```

## Composants

| Composant | Techno | Rôle | Expose |
|---|---|---|---|
| frontend | React, servi par nginx (image non-root) | Interface : liste des vulnérabilités, filtres, graphiques | HTTP 8080 (interne) |
| api | Python 3.12, FastAPI, SQLAlchemy, Pydantic | Authentification, rôles, CRUD des vulnérabilités, réception de rapports | HTTP 8000 (interne) |
| worker | Python 3.12 | Récupère les rapports des artifacts GitHub Actions, parse SARIF/JSON, déduplique, calcule les tendances | Rien |
| postgres | PostgreSQL 16 | Stockage : utilisateurs, tokens, rapports bruts, vulnérabilités | TCP 5432 (interne) |
| Traefik | Ingress fourni par k3s | Point d'entrée unique du cluster | Port 8088 sur l'hôte |

## Flux principaux

1. **Consultation** : navigateur → Traefik → frontend (fichiers statiques) ; les appels `/api/*` passent par Traefik → api → PostgreSQL. Authentification par JWT (rôles `admin` et `viewer`).
2. **Ingestion automatique (pull)** : la CI publie ses rapports en artifacts. Le worker les récupère via l'API GitHub avec un token *fine-grained* en lecture seule, les parse et écrit en base. Rien sur Internet ne pousse vers le cluster.
3. **Ingestion manuelle** : `POST /api/v1/reports` avec un token d'API dédié (scope `ingest`, stocké haché), pour les scans lancés en local (`make scan`).
4. **Déploiement (GitOps, pull)** : la CI met à jour les tags d'image dans le repo ; Argo CD synchronise le cluster. Kyverno refuse tout pod dont l'image n'est pas signée par la CI.

### Pourquoi un modèle « pull » ?

Le cluster tourne sur un PC local, injoignable depuis les runners GitHub. Plutôt qu'ouvrir un tunnel ou installer un runner auto-hébergé (dangereux sur un repo public : une PR externe pourrait exécuter du code sur la machine), le cluster va lui-même chercher ce dont il a besoin : images (GHCR), manifests (Argo CD), rapports (worker). Aucun port entrant n'est exposé à Internet.

## Frontières de confiance

| # | Frontière | Entre | Contrôles |
|---|---|---|---|
| TB1 | Navigateur ↔ cluster | Utilisateur et Traefik | JWT, rate limiting, en-têtes de sécurité, CORS strict |
| TB2 | GitHub ↔ cluster | Artifacts, GHCR, repo Git et le cluster | Pull uniquement, token lecture seule, signature cosign vérifiée par Kyverno |
| TB3 | Applicatif ↔ données | api / worker et PostgreSQL | NetworkPolicy, comptes DB distincts, secrets chiffrés (Sealed Secrets) |
| TB4 | Développeur ↔ repo | Poste local et GitHub | pre-commit, branche protégée, checks obligatoires |

## Réseau dans le cluster (NetworkPolicies)

Politique par défaut : **tout refuser** (entrant et sortant) dans les namespaces applicatifs, puis autoriser explicitement :

| Source | Destination | Port |
|---|---|---|
| Traefik (kube-system) | frontend | 8080 |
| Traefik (kube-system) | api | 8000 |
| api | postgres | 5432 |
| worker | postgres | 5432 |
| worker | api.github.com (sortie Internet) | 443 |
| tous les pods | kube-dns | 53 |
| Prometheus (monitoring) | api, worker (métriques) | port metrics |

## Environnements

| Environnement | Namespace | Déploiement |
|---|---|---|
| Local dev | — | `docker compose up` |
| Staging | `vulnboard-staging` | Automatique à chaque merge sur `main`, puis scan OWASP ZAP |
| Prod | `vulnboard-prod` | Promotion uniquement si le scan ZAP ne remonte rien de High |

## Infrastructure

- PC Windows, WSL2 (Ubuntu 24.04), Docker Engine, données sur le SSD E:.
- Cluster k3d `vulnboard` : 1 server + 2 agents, load balancer sur `localhost:8088`.
- Terraform (providers Helm et Kubernetes) installe la couche plateforme : namespaces, Kyverno, Falco, Prometheus/Grafana/Loki, Sealed Secrets, Argo CD.
