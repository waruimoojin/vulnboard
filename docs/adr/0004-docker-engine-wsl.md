# ADR 0004 · Docker Engine dans WSL plutôt que Docker Desktop

**Statut** : acceptée · **Date** : 2026-12-03

## Contexte

k3d a besoin d'un moteur Docker. Docker Desktop n'était pas installé sur le poste.

## Décision

Installer **Docker Engine** directement dans la distribution Ubuntu de WSL2, géré par systemd.

## Conséquences

- ✅ Plus léger : pas d'application Windows ni de VM supplémentaire.
- ✅ Identique à ce qui tourne sur un serveur Linux.
- ✅ Les données Docker vivent dans la distribution, déplacée sur le SSD NVMe : aucun réglage supplémentaire.
- ⚠️ Pas d'interface graphique : tout se fait en ligne de commande.
