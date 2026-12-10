# Décisions d'architecture (ADR)

Chaque choix structurant du projet est consigné dans un *Architecture Decision Record* : le contexte, la décision, et ses conséquences, y compris les inconvénients acceptés. Une décision n'est jamais effacée : si elle change, un nouvel ADR la remplace.

| # | Décision | Statut | Date |
|---|---|---|---|
| [0001](0001-projet-de-zero.md) | Construire un projet de zéro plutôt que réutiliser une appli existante | Acceptée | 2026-12-03 |
| [0002](0002-falco-plutot-que-wazuh.md) | Falco + Loki/Grafana plutôt que Wazuh pour la détection | Acceptée | 2026-12-03 |
| [0003](0003-k3d-dans-wsl2.md) | Cluster k3d dans WSL2 plutôt que des VMs | Acceptée | 2026-12-03 |
| [0004](0004-docker-engine-wsl.md) | Docker Engine dans WSL plutôt que Docker Desktop | Acceptée | 2026-12-03 |
| [0005](0005-terraform-plateforme.md) | Terraform pour installer la couche plateforme | Acceptée | 2026-12-03 |
| [0006](0006-modele-pull.md) | Modèle pull : rien ne pousse vers le cluster | Acceptée | 2026-12-10 |
| [0007](0007-role-relu-en-base.md) | Rôle relu en base à chaque requête | Acceptée | 2026-12-10 |
| [0008](0008-worker-modeles-partages.md) | Le worker partage les modèles de l'API, pas ses secrets | Acceptée | 2026-12-10 |
| [0009](0009-rapport-scan-complet.md) | Un rapport est le scan complet de son outil | Acceptée | 2026-12-10 |
| [0010](0010-token-en-memoire.md) | Le token du frontend reste en mémoire | Acceptée | 2026-12-10 |
| [0011](0011-gate-de-securite.md) | Un gate de sécurité unique, qui échoue fermé | Acceptée | 2026-12-10 |
