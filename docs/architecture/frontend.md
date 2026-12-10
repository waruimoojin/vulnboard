# Le frontend

Interface web de VulnBoard : connexion, tableau de bord, liste des vulnérabilités et file des rapports. Construite avec React, TypeScript et Vite, avec **deux dépendances d'exécution seulement** (`react`, `react-dom`) : chaque bibliothèque en plus serait une surface d'attaque de plus dans la chaîne d'approvisionnement.

## Écrans

![Tableau de bord](../assets/tableau-de-bord.png)

![Liste des vulnérabilités](../assets/vulnerabilites.png)

| Écran | Contenu | Accès |
|---|---|---|
| Connexion | E-mail et mot de passe | Public |
| Tableau de bord | Ouvertes par gravité, par outil, par statut ; nouvelles détections sur 30 jours | Connecté |
| Vulnérabilités | Liste triée par gravité, filtres (gravité, statut, outil), pagination, détail au clic | Connecté |
| Vulnérabilités : changement de statut | Liste déroulante par ligne | `admin` uniquement |
| Rapports | 50 derniers rapports reçus, statut de traitement, motif de rejet | Connecté |

Les graphiques sont de simples éléments HTML et CSS : pas de bibliothèque de graphiques.

## Sécurité

### Le token reste en mémoire

Le JWT n'est **jamais** écrit dans `localStorage`, `sessionStorage` ni dans un cookie : il vit dans l'état React, le temps de l'onglet ([ADR 0010](../adr/0010-token-en-memoire.md)).

| Conséquence | Pourquoi c'est voulu |
|---|---|
| Un script injecté ne peut pas lire le token dans le stockage du navigateur | Limite l'impact d'une éventuelle XSS |
| Recharger ou fermer l'onglet déconnecte | Pas de session qui traîne |
| Déconnexion automatique à l'expiration (15 min) | Minuteur basé sur le champ `exp` du JWT |
| Déconnexion au premier `401` | Un compte désactivé ou un token refusé ferme la session tout de suite |

Les requêtes partent avec `credentials: "omit"` : aucun cookie n'est envoyé, ce qui écarte aussi les attaques CSRF.

### Aucune donnée de rapport n'est interprétée comme du HTML

Les titres, descriptions et emplacements viennent des scanners, donc de l'extérieur : ce sont des données **non fiables** (menace T06).

- Tout est affiché par React comme du **texte** (échappement automatique). `dangerouslySetInnerHTML` n'est utilisé nulle part.
- Les descriptions HTML de ZAP (`<p>…</p>`) sont simplifiées en texte pour la lecture, mais ce nettoyage n'est **pas** la protection : la protection reste l'échappement de React.
- Un emplacement n'est jamais transformé en lien cliquable : une valeur `javascript:…` reste du texte.

Ces trois points sont vérifiés par des tests, dont un titre contenant `<img src=x onerror=…>`.

### Politique de sécurité du contenu (CSP)

Le build de production est servi avec une CSP stricte, sans aucun `unsafe-inline` :

```
default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:;
connect-src 'self'; font-src 'self'; object-src 'none'; base-uri 'none';
form-action 'self'; frame-ancestors 'none'
```

- Seuls les scripts et styles du site lui-même sont exécutés : un script injecté serait bloqué par le navigateur, même si une faille d'affichage existait.
- `connect-src 'self'` : l'interface ne peut parler qu'à sa propre origine, donc pas d'exfiltration vers un autre domaine.
- `frame-ancestors 'none'` et `X-Frame-Options: DENY` : la page ne peut pas être intégrée dans une autre (clickjacking).

`npm run preview` applique ces en-têtes ; nginx les appliquera dans l'image Docker (phase 5). En `npm run dev`, la CSP est désactivée, car le rechargement à chaud de Vite injecte des scripts inline.

### Autres mesures

- Messages d'erreur génériques : le détail technique renvoyé par l'API n'est jamais affiché tel quel.
- Le champ mot de passe est vidé après chaque tentative de connexion.
- Paramètres de recherche encodés avec `URLSearchParams`, jamais concaténés à la main.
- Pas de source map en production : le code source n'est pas publié.
- `npm audit` sans vulnérabilité connue au moment de l'écriture ; il sera bloquant en CI (phase 4).

!!! note "L'interface n'est pas une barrière de sécurité"
    Masquer la liste des statuts à un `viewer` est un confort d'affichage. Le vrai contrôle est fait par l'API, qui refuse la modification avec un `403` quel que soit le client utilisé.

## Développer

```bash
cd frontend
npm ci
npm run dev        # http://127.0.0.1:5173, appels /api relayés vers l'API sur le port 8000
npm test           # tests (vitest + Testing Library)
npm run build      # vérification des types + build de production dans dist/
npm run preview    # sert dist/ avec les en-têtes de sécurité, sur http://127.0.0.1:4173
```

L'API doit tourner sur `127.0.0.1:8000` (voir [Développer en local](../demarrage/developpement.md)).
