# ADR 0008 · Le worker partage les modèles de l'API, pas ses secrets

**Statut** : acceptée · **Date** : 2026-12-10

## Contexte

Le worker lit et écrit les mêmes tables que l'API (`reports`, `vulnerabilities`). Deux définitions du schéma finiraient par diverger. Mais en important le code de l'API, le worker chargeait aussi sa configuration, qui exige le secret de signature des JWT : un composant qui n'authentifie personne aurait détenu la clé capable de forger une session admin.

## Décision

- Le worker **importe les modèles SQLAlchemy de l'API** (`pip install -e ../api`) : une seule définition du schéma.
- La configuration de l'API est découpée : `DatabaseSettings` (URL de la base uniquement) et `Settings` (tout le reste, dont le secret JWT). La connexion à la base n'utilise que `DatabaseSettings`.
- Le worker démarre **sans** `VULNBOARD_JWT_SECRET`. Ses tests le vérifient en retirant la variable de l'environnement.

## Conséquences

- ✅ Moindre privilège : la compromission du worker ne permet pas de forger des JWT.
- ✅ Un seul schéma de données, testé des deux côtés.
- ⚠️ Le worker dépend du paquet de l'API : leurs versions doivent avancer ensemble (même repo, même pipeline).
- ➡️ En phase 6, le worker aura aussi son propre compte PostgreSQL, limité aux tables dont il a besoin.
