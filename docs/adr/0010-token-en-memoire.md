# ADR 0010 · Le token du frontend reste en mémoire

**Statut** : acceptée · **Date** : 2026-12-10

## Contexte

Le frontend reçoit un JWT à la connexion et doit le présenter à chaque appel. Trois emplacements sont courants :

| Option | Risque principal |
|---|---|
| `localStorage` / `sessionStorage` | Lisible par n'importe quel script de la page : une XSS vole la session |
| Cookie `HttpOnly` | Illisible par les scripts, mais envoyé automatiquement : il faut gérer le CSRF, et l'API devrait changer de mode d'authentification |
| Mémoire (état React) | Perdu au rechargement de l'onglet |

## Décision

Garder le token **uniquement en mémoire**, et l'envoyer explicitement dans l'en-tête `Authorization`, avec `credentials: "omit"`.

## Conséquences

- ✅ Aucun stockage persistant à voler ; pas de cookie, donc pas de CSRF.
- ✅ Aucune modification de l'API, qui reste en `Bearer`.
- ✅ Combiné à la CSP stricte, qui empêche l'exécution d'un script injecté.
- ⚠️ Recharger la page impose de se reconnecter. C'est acceptable pour un outil interne avec des sessions de 15 minutes.
- ➡️ Évolution possible : un *refresh token* en cookie `HttpOnly; Secure; SameSite=Strict`, limité à une route de renouvellement.
