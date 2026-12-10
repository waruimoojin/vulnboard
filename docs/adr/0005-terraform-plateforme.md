# ADR 0005 · Terraform pour la couche plateforme

**Statut** : acceptée · **Date** : 2026-12-03

## Contexte

Avec k3d, il n'y a pas de machines virtuelles à créer. Le cluster a pourtant besoin d'une couche plateforme : namespaces, Kyverno, Falco, Prometheus/Grafana/Loki, Sealed Secrets, Argo CD.

## Décision

Décrire cette couche plateforme avec **Terraform**, via les providers Helm et Kubernetes. Le code Terraform est scanné par **Checkov** dans la CI.

## Conséquences

- ✅ Plateforme reproductible et versionnée : `terraform apply` reconstruit tout.
- ✅ Démontre l'infrastructure as code et son contrôle de sécurité.
- ✅ Séparation claire : Terraform gère la plateforme, Argo CD gère l'application.
- ⚠️ L'état Terraform contient des informations sensibles : il reste local et est exclu de Git.
