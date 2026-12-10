# ADR 0011 · Un gate de sécurité unique, qui échoue fermé

**Statut** : acceptée · **Date** : 2026-12-10

## Contexte

Chaque scanner a sa propre échelle de gravité (niveaux SARIF, score CVSS, `riskcode` de ZAP, gravité absente chez Checkov) et sa propre option pour faire échouer la CI. Configurer le blocage outil par outil donnerait des règles incohérentes, et différentes de ce que VulnBoard affiche ensuite.

Autre risque : un scanner qui plante, ou qui produit un fichier vide, ferait passer la CI au vert alors que rien n'a été vérifié.

## Décision

- Les scanners produisent leur rapport **sans** faire échouer le job.
- Un seul outil décide : `python -m vulnboard_worker.gate`, qui lit les rapports avec **les parseurs du worker**.
- Seuil : `high` et `critical` bloquent.
- **Fail closed** : rapport absent, illisible ou au format inattendu → échec.
- Exceptions assumées : pip-audit (pas de gravité dans ses résultats) bloque sur toute vulnérabilité connue, et Checkov (gravité souvent absente en open source) bloque sur tout contrôle en échec.

## Conséquences

- ✅ Une seule politique, la même en CI et dans VulnBoard.
- ✅ Un scanner cassé est remarqué tout de suite.
- ✅ Le gate est testé (seuil, fail closed, injection de commandes GitHub) comme le reste du code.
- ⚠️ Une nouvelle règle communautaire Semgrep classée `ERROR` peut bloquer une PR du jour au lendemain. C'est voulu : soit on corrige, soit on justifie l'exception dans le code avec `# nosemgrep: <règle>` et une explication, relue en PR.
