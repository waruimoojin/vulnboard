# ADR 0003 · Cluster k3d dans WSL2

**Statut** : acceptée · **Date** : 2026-12-03

## Contexte

Il faut un cluster Kubernetes multi-nœuds pour démontrer les NetworkPolicies, le RBAC et les contrôles d'admission. Aucune infrastructure n'existait : ni Proxmox, ni VMs. Le poste est un PC Windows avec 32 Go de RAM et WSL2.

## Décision

Utiliser **k3d**, qui fait tourner k3s (distribution Kubernetes légère et certifiée) dans des conteneurs Docker : 1 server et 2 agents, dans WSL2.

## Conséquences

- ✅ Création et suppression du cluster en une commande : environnement reproductible.
- ✅ Consommation faible : tout le projet tient dans 8 à 12 Go de RAM.
- ✅ Vrai Kubernetes (API, RBAC, NetworkPolicies, admission), suffisant pour la démonstration.
- ⚠️ Mono-machine : pas de haute disponibilité réelle. Risque accepté pour un projet de démonstration.
- ⚠️ Le cluster n'est pas joignable depuis Internet, ce qui a conduit à l'[ADR 0006](0006-modele-pull.md).
