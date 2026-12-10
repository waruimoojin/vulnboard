# ADR 0007 · Rôle relu en base à chaque requête

**Statut** : acceptée · **Date** : 2026-12-10

## Contexte

Le JWT contient le rôle de l'utilisateur. On pourrait l'utiliser directement pour autoriser les actions, sans interroger la base. Mais un token reste valide jusqu'à son expiration : un admin rétrogradé ou un compte désactivé garderait ses droits jusque-là.

## Décision

Le rôle du JWT est informatif. À chaque requête, l'API relit l'utilisateur en base et vérifie qu'il est actif et qu'il a le rôle requis.

## Conséquences

- ✅ Une rétrogradation ou une désactivation prend effet immédiatement (testé par `test_admin_retrograde_perd_ses_droits_immediatement`).
- ✅ Durée de vie courte des tokens (15 min) en plus, comme défense en profondeur.
- ⚠️ Une requête en base par appel authentifié : coût négligeable à cette échelle.
