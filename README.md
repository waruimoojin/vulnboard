# VulnBoard

> Plateforme de centralisation des vulnérabilités, construite et déployée par un pipeline DevSecOps qui l'alimente avec ses propres rapports de scan.

[![CI](https://github.com/waruimoojin/vulnboard/actions/workflows/ci.yml/badge.svg)](https://github.com/waruimoojin/vulnboard/actions/workflows/ci.yml) ![statut](https://img.shields.io/badge/statut-en%20cours-orange) ![semaine](https://img.shields.io/badge/semaine-4%2F8-blue)

VulnBoard récupère les résultats des scanners de sécurité (Gitleaks, Semgrep, Trivy, Checkov, OWASP ZAP), les déduplique et les présente dans un tableau de bord avec suivi par gravité et par statut.

Le projet sert surtout de démonstration d'une chaîne DevSecOps complète : sécurité dès la conception (threat model STRIDE), contrôles bloquants dans la CI, images signées vérifiées à l'admission, cluster Kubernetes durci et détection à l'exécution.

![Tableau de bord de VulnBoard](docs/assets/tableau-de-bord.png)

## Points clés de sécurité

- **Threat model STRIDE** : 20 menaces, chacune reliée à une contre-mesure, un test et une phase du projet
- **Pipeline bloquant** : Gitleaks, Semgrep (dont 5 règles maison testées), Trivy, pip-audit, npm audit et Checkov à chaque PR ; une faille High ou Critical bloque la fusion, et un scanner en panne aussi (fail closed)
- **CI durcie** : permissions minimales, actions épinglées par SHA, binaires vérifiés par SHA-256, aucun secret exposé aux PR externes
- **Supply chain** : SBOM, images signées avec cosign, signature vérifiée par Kyverno avant tout déploiement
- **Zéro port entrant** : le cluster va chercher images, manifests et rapports (modèle pull)
- **Kubernetes durci** : RBAC minimal, NetworkPolicies deny-all, Pod Security Standards `restricted`
- **Détection à l'exécution** : Falco, alertes dans Grafana
- **Frontend durci** : token en mémoire uniquement, CSP stricte sans `unsafe-inline`, données des scanners jamais interprétées comme du HTML
- **Aucun secret recopié** : les valeurs détectées par Gitleaks ou Trivy ne sont jamais stockées par VulnBoard

## Démarrage rapide (API)

```bash
cp .env.example .env            # puis remplacer les valeurs
docker compose up -d postgres
cd api
python3 -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]"
set -a && source ../.env && set +a
python -m app.cli init-db
python -m app.cli create-admin admin@vulnboard.io
uvicorn app.main:app --reload --no-server-header
```

Documentation interactive de l'API : http://localhost:8000/docs (en dev uniquement).

Worker (second terminal) :

```bash
cd worker
python3 -m venv .venv && source .venv/bin/activate
pip install -e ../api -e ".[dev]"
export VULNBOARD_DATABASE_URL=...   # même base que l'API, sans le secret JWT
python -m vulnboard_worker
```

Frontend (troisième terminal) :

```bash
cd frontend && npm ci && npm run dev   # http://127.0.0.1:5173
```

## Documentation

La documentation complète est publiée sur **[waruimoojin.github.io/vulnboard](https://waruimoojin.github.io/vulnboard/)** (sources dans [`docs/`](docs/index.md)). Pour la consulter en local :

```bash
pip install -r docs/requirements.txt
mkdocs serve    # http://localhost:8000
```

## Structure

```
api/              API FastAPI
worker/           Traitement des rapports de scan
frontend/         Interface React
infra/terraform/  Couche plateforme du cluster
k8s/              Manifests de l'application
docs/             Documentation (MkDocs)
.github/workflows CI/CD
```
