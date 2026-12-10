# ADR 0009 · Un rapport est le scan complet de son outil

**Statut** : acceptée · **Date** : 2026-12-10

## Contexte

Pour savoir qu'une faille est corrigée, il faut constater qu'elle a disparu. Encore faut-il savoir ce que le scan couvrait : un scan partiel (un seul dossier) ne prouve rien sur le reste du code.

## Décision

Chaque rapport reçu est traité comme **le scan complet du projet par son outil**. Une vulnérabilité `open` détectée par cet outil et absente du nouveau rapport passe à `fixed`. Si elle réapparaît plus tard, elle repasse à `open` (régression).

Garde-fous :

- un outil ne ferme jamais les failles d'un autre outil ;
- les statuts posés par un humain (`acknowledged`, `false_positive`) ne sont jamais modifiés automatiquement.

## Conséquences

- ✅ Suivi automatique des corrections et des régressions, sans intervention.
- ✅ Correspond au fonctionnement de la CI, qui scanne tout le repo à chaque exécution.
- ⚠️ Envoyer un scan partiel (un seul dossier) marquerait à tort le reste comme corrigé. Les scans manuels doivent donc porter sur tout le projet.
- ➡️ Évolution possible : un champ « périmètre » dans le rapport, pour ne fermer que ce qui a été réellement scanné.
