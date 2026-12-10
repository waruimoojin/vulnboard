# Authentification et autorisations

## Vue d'ensemble

```mermaid
sequenceDiagram
    participant U as Utilisateur
    participant A as API
    participant D as PostgreSQL
    U->>A: POST /api/v1/auth/login (e-mail, mot de passe)
    A->>D: Recherche de l'utilisateur
    A->>A: Vérification argon2id + verrouillage
    A-->>U: JWT (15 min)
    U->>A: GET /api/v1/vulnerabilities + Authorization: Bearer <JWT>
    A->>A: Vérification signature, algorithme, expiration
    A->>D: Relecture de l'utilisateur et de son rôle
    A-->>U: Données (ou 401 / 403)
```

## Utilisateurs humains : JWT

- **Connexion** : `POST /api/v1/auth/login`, formulaire OAuth2 (`username` = e-mail, `password`).
- **Mots de passe** : 12 caractères minimum, hachés avec **argon2id**.
- **Token** : JWT signé en HS256, valable **15 minutes**, contenant `sub` (id), `role`, `iat`, `exp` et `type`.
- **Vérification** : l'algorithme est imposé côté serveur (un token `alg: none` ou signé avec une autre clé est refusé), et `exp`, `iat` et `sub` sont obligatoires.

### Protection contre le bruteforce

| Mécanisme | Effet |
|---|---|
| Limitation de débit | 10 tentatives par minute et par adresse IP (réponse 429) |
| Verrouillage | 5 échecs → compte verrouillé 15 minutes, même avec le bon mot de passe |
| Réponse unique | « Identifiants invalides » dans tous les cas d'échec |
| Temps constant | Un hash factice est vérifié quand le compte n'existe pas |

Les deux derniers points empêchent de deviner quels e-mails ont un compte.

## Rôles

| Action | `viewer` | `admin` |
|---|:---:|:---:|
| Consulter les vulnérabilités | ✅ | ✅ |
| Changer le statut d'une vulnérabilité | ❌ | ✅ |
| Lister et créer des utilisateurs | ❌ | ✅ |

Le rôle présent dans le JWT n'est **pas** utilisé pour autoriser une action : l'API relit l'utilisateur en base à chaque requête. Un admin rétrogradé ou un compte désactivé perd ses droits immédiatement, sans attendre l'expiration du token (voir [ADR 0007](../adr/0007-role-relu-en-base.md)).

## Machines : tokens d'ingestion

Les scans lancés hors de la CI envoient leurs rapports avec un token d'API dédié, dans l'en-tête `X-API-Token` :

- format `vb_` + 43 caractères aléatoires, affiché **une seule fois** à la création ;
- seule son empreinte SHA-256 est stockée ;
- scope limité à `ingest` : il ne donne accès à aucune autre route ;
- révocable à tout moment (`DELETE /api/v1/tokens/{id}`), avec date de dernière utilisation visible ;
- **cloisonné** : un token d'ingestion n'ouvre aucune route utilisateur, et un JWT utilisateur, même admin, n'est pas accepté pour l'ingestion.

Le token est vérifié **avant** la lecture du corps de la requête : un client inconnu ne peut pas faire travailler l'API sur un gros rapport.

!!! note "Pourquoi SHA-256 et pas argon2 pour ces tokens ?"
    argon2 est conçu pour ralentir le cassage de mots de passe humains, peu aléatoires. Un token de 256 bits aléatoires ne peut pas être deviné : une empreinte SHA-256 suffit et permet une recherche directe en base.

## Journal d'audit

Chaque action sensible est enregistrée dans la table `audit_logs` (qui, quoi, sur quoi, quand) :

| Action | Déclencheur |
|---|---|
| `auth.login` | Connexion réussie |
| `auth.locked` | Compte verrouillé après trop d'échecs |
| `user.create` | Création d'un utilisateur (avec son rôle) |
| `vulnerability.status` | Changement de statut (ancien → nouveau) |
| `token.create` | Création d'un token d'ingestion |
| `token.revoke` | Révocation d'un token d'ingestion |
