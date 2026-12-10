# ADR 0006 · Modèle pull : rien ne pousse vers le cluster

**Statut** : acceptée · **Date** : 2026-12-10

## Contexte

Le pipeline tourne sur les runners hébergés par GitHub. Le cluster tourne sur un PC local, derrière une box, et n'est pas joignable depuis Internet. Il faut pourtant y déployer les images et y transmettre les rapports de scan.

Options étudiées :

| Option | Problème |
|---|---|
| Exposer le cluster (redirection de port, tunnel) | Ouvre une surface d'attaque sur le poste |
| Runner GitHub auto-hébergé sur le PC | Dangereux sur un repo public : une pull request externe pourrait exécuter du code sur la machine |
| Le cluster va chercher ce dont il a besoin | Aucun des deux problèmes |

## Décision

Tout fonctionne en **pull** :

- **images** : le cluster les télécharge depuis GHCR ;
- **manifests** : Argo CD synchronise le cluster depuis le repo Git ;
- **rapports de scan** : la CI les publie en artifacts, et le worker les récupère via l'API GitHub avec un token *fine-grained* en lecture seule, limité au repo.

## Conséquences

- ✅ Aucun port entrant ouvert sur le poste.
- ✅ C'est le modèle GitOps recommandé en entreprise.
- ✅ Les identifiants présents dans le cluster sont en lecture seule.
- ⚠️ Léger délai entre la fin de la CI et l'apparition des résultats (intervalle de synchronisation).
- ⚠️ Le token GitHub du worker est un secret à durée de vie longue : impact limité (lecture seule, un repo), renouvellement manuel.
