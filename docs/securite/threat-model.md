# Threat model — VulnBoard

Méthode : **STRIDE** appliquée aux composants et aux frontières de confiance décrits dans [la vue d’ensemble de l’architecture](../architecture/vue-ensemble.md).

Statut de chaque contre-mesure : `prévu` → `🟡 partiel` → `✅ en place`. Le détail de l’implémentation et des tests est dans la [matrice des contrôles](controles.md).

## Actifs à protéger

| Actif | Pourquoi c'est sensible |
|---|---|
| Données de vulnérabilités | Elles décrivent précisément comment attaquer l'application : très utiles à un attaquant |
| Secrets cités dans les rapports de scan | Un rapport Gitleaks ou Trivy contient la valeur du secret trouvé |
| Comptes utilisateurs et mots de passe | Accès au tableau de bord et aux actions admin |
| Tokens d'API d'ingestion et token GitHub | Permettent d'injecter de faux rapports ou de lire le repo |
| Clé de signature JWT | Permet de forger n'importe quelle session |
| Images et pipeline CI | Une image ou un pipeline compromis = code malveillant en prod (supply chain) |
| Cluster et nœuds | Point d'appui pour pivoter vers le poste local |

## Hypothèses et hors périmètre

- Le PC hôte et WSL2 sont considérés de confiance (la sécurité du poste est hors périmètre).
- Aucun port du cluster n'est exposé à Internet ; seule une exposition locale (`localhost:8088`) existe.
- GitHub (Actions, GHCR) est considéré de confiance ; le risque traité est la mauvaise configuration de notre côté, pas une compromission de GitHub.
- Pas de données personnelles réelles : comptes de démonstration uniquement.

## Menaces STRIDE

| ID | Cat. | Composant / flux | Menace | Contre-mesure | Phase | Statut |
|---|---|---|---|---|---|---|
| T01 | S | api (TB1) | Vol ou devinette de mot de passe, bruteforce du login | Hachage argon2, rate limiting sur `/auth/login`, verrouillage temporaire | Sem. 2-3 | ✅ en place |
| T02 | S | api (TB1) | JWT forgé ou rejoué | Clé secrète forte via Sealed Secret, expiration courte, vérification `alg` stricte | Sem. 2-3 | ✅ en place |
| T03 | S | ingestion (TB1/TB2) | Faux rapport envoyé avec un token volé | Token d'API dédié, scope `ingest` uniquement, stocké haché, révocable | Sem. 2-3 | ✅ en place |
| T04 | T | api → postgres (TB3) | Injection SQL | ORM SQLAlchemy, requêtes paramétrées, règles Semgrep dédiées | Sem. 2-4 | ✅ en place |
| T05 | T | worker (TB2) | Rapport SARIF/JSON malformé ou piégé (fichier énorme, JSON imbriqué, zip bomb) | Validation par schéma Pydantic, taille max, profondeur max, timeout de parsing | Sem. 2-3 | ✅ en place |
| T06 | T | frontend (TB1) | XSS via un champ de vulnérabilité (titre ou description issus d'un scanner) | Échappement React par défaut, pas de `dangerouslySetInnerHTML`, CSP stricte | Sem. 2-3 | ✅ en place |
| T07 | T | supply chain (TB2) | Image modifiée ou non issue de la CI déployée dans le cluster | Signature cosign en CI, politique Kyverno `verifyImages` | Sem. 5-6 | prévu |
| T08 | T | supply chain (TB4) | Dépendance vulnérable ou malveillante | Lockfiles, Trivy SCA bloquant, SBOM Syft, Dependabot | Sem. 4-5 | 🟡 partiel |
| T09 | T | CI (TB4) | Workflow modifié par une PR externe pour exfiltrer des secrets | Pas de secret sur `pull_request` depuis un fork, `permissions:` minimales, actions épinglées par SHA | Sem. 4 | ✅ en place |
| T10 | R | api | Action admin (suppression, changement de statut) non traçable | Journal d'audit (qui, quoi, quand) envoyé dans Loki | Sem. 7 | 🟡 partiel |
| T11 | I | dépôt Git (TB4) | Secret commité (token, mot de passe DB) | Gitleaks en pre-commit et en CI, Sealed Secrets | Sem. 1-4 | ✅ en place |
| T12 | I | api (TB1) | Fuite d'informations dans les erreurs (stack traces, versions) | Gestionnaire d'erreurs générique, en-têtes serveur masqués, scan ZAP | Sem. 2-3 / 7 | 🟡 partiel |
| T13 | I | api (TB1) | Un `viewer` lit ou modifie ce qui est réservé à l'`admin` (IDOR, contrôle d'accès cassé) | Contrôle de rôle sur chaque route, tests pytest dédiés | Sem. 2-3 | ✅ en place |
| T14 | I | postgres (TB3) | Accès direct à la base depuis un autre pod | NetworkPolicy deny-all + allow api/worker, comptes DB distincts | Sem. 6 | prévu |
| T15 | D | api (TB1) | Saturation par requêtes massives ou très gros rapports | Rate limiting, taille max des requêtes, limites CPU/RAM des pods | Sem. 2-3 / 6 | 🟡 partiel |
| T16 | D | worker | Boucle de parsing bloquée sur un rapport piégé | Timeout par rapport, statut `failed`, rapport mis de côté | Sem. 2-3 | ✅ en place |
| T17 | E | conteneurs | Évasion ou élévation via un conteneur root ou privilégié | Images non-root/distroless, Pod Security Standards `restricted`, Kyverno, `readOnlyRootFilesystem` | Sem. 5-6 | prévu |
| T18 | E | cluster | Compte de service avec trop de droits | RBAC au moindre privilège, `automountServiceAccountToken: false` | Sem. 6 | prévu |
| T19 | E | runtime | Shell ouvert dans un pod, binaire inattendu exécuté | Règles Falco, alertes dans Grafana et sur Discord | Sem. 7 | prévu |
| T20 | I | worker (TB2) | Un rapport Gitleaks ou Trivy contient la valeur du secret détecté : VulnBoard deviendrait un second endroit où il fuit | Les parseurs ne lisent jamais `snippet`, `Match` ni `Code` ; message Gitleaks ignoré ; `--redact` recommandé ; rapports bruts non exposés par l'API | Sem. 2-3 | ✅ en place |

Légende : **S**poofing, **T**ampering, **R**epudiation, **I**nformation disclosure, **D**enial of service, **E**levation of privilege.

## Risques résiduels acceptés

- Cluster mono-machine : pas de haute disponibilité (projet de démonstration).
- Le token GitHub du worker reste un secret à longue durée de vie : on limite son impact (lecture seule, un seul repo) et on le renouvelle manuellement.

## Revue

Ce document est revu à la fin de chaque phase : on passe les menaces traitées en `en place` avec le lien vers la PR, et on ajoute les nouvelles menaces découvertes.
