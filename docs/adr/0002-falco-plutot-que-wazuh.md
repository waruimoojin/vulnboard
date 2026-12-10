# ADR 0002 · Falco + Loki/Grafana plutôt que Wazuh

**Statut** : acceptée · **Date** : 2026-12-03

## Contexte

Le projet a besoin d'une détection à l'exécution (comportements suspects dans les conteneurs) et d'un endroit où consulter les alertes. Wazuh (SIEM/XDR) était envisagé.

Une installation Wazuh complète (manager, indexer, dashboard) demande à elle seule environ 8 Go de RAM et 4 vCPU, l'indexer OpenSearch étant le plus gourmand. Le tout doit tenir sur un PC qui fait déjà tourner le cluster, l'application et la supervision.

## Décision

Utiliser **Falco** pour la détection, **Falcosidekick** pour acheminer les alertes, **Loki** pour les stocker et **Grafana** pour les afficher.

## Conséquences

- ✅ Quelques centaines de Mo au lieu de plusieurs Go.
- ✅ Outils natifs de l'écosystème Kubernetes, installés comme le reste via Helm.
- ✅ Un seul tableau de bord pour les métriques, les logs et les alertes de sécurité.
- ⚠️ Pas de corrélation SIEM avancée. Wazuh reste une extension possible sur une machine séparée.
