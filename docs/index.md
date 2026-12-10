# VulnBoard

VulnBoard centralise les vulnérabilités trouvées par les scanners de sécurité et les présente dans un tableau de bord avec un suivi par gravité, par statut et dans le temps.

Le projet a un second rôle, tout aussi important : démontrer une **chaîne DevSecOps complète**, où la sécurité est pensée dès la conception, vérifiée automatiquement à chaque modification et surveillée en exécution. Les rapports produits par cette chaîne alimentent VulnBoard lui-même : **l'outil surveille sa propre sécurité.**

## Ce que le projet démontre

| Domaine | Ce qui est mis en place |
|---|---|
| Conception | Threat model STRIDE, frontières de confiance, décisions documentées (ADR) |
| Code | Validation stricte des entrées, ORM, hachage argon2, JWT durci, contrôle d'accès par rôle, journal d'audit |
| CI | Détection de secrets, SAST, SCA et scan IaC bloquants |
| Supply chain | Images durcies et scannées, SBOM, signature cosign |
| Kubernetes | RBAC minimal, NetworkPolicies deny-all, Pod Security Standards, Kyverno |
| Exécution | Tests dynamiques OWASP ZAP, détection Falco, supervision Grafana |

## Avancement

| Phase | Contenu | Statut |
|---|---|---|
| 1 | Conception, environnement, architecture, threat model | :white_check_mark: Terminé |
| 2-3 | Application : API, worker, frontend, PostgreSQL | :white_check_mark: Terminé |
| 4 | CI sécurisée | :construction: En cours (pipeline en place, reste la récupération des rapports par le worker) |
| 5 | Images et infrastructure as code | À venir |
| 6 | Kubernetes durci et GitOps | À venir |
| 7 | DAST et détection à l'exécution | À venir |
| 8 | Démonstration et bilan | À venir |

## Par où commencer

- **Comprendre le projet** : [Vue d'ensemble de l'architecture](architecture/vue-ensemble.md)
- **Comprendre les choix de sécurité** : [Threat model](securite/threat-model.md), puis la [matrice des contrôles](securite/controles.md)
- **Installer et lancer** : [Préparer l'environnement](demarrage/environnement.md), puis [Développer en local](demarrage/developpement.md)
- **Comment chaque PR est contrôlée** : [Pipeline CI sécurisé](securite/ci.md)
- **Pourquoi tel choix ?** : [Décisions d'architecture](adr/index.md)
