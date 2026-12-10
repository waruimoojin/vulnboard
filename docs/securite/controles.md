# Matrice des contrôles

Cette page relie chaque menace du [threat model](threat-model.md) à son implémentation réelle : **où** se trouve le contrôle et **comment** il est vérifié. Un contrôle n'est considéré « en place » que s'il est testé automatiquement.

## Contrôles en place

| Menace | Contrôle | Implémentation | Vérification |
|---|---|---|---|
| T01 Bruteforce | Hachage argon2id des mots de passe | `api/app/core/security.py` | — |
| T01 Bruteforce | Verrouillage du compte après 5 échecs pendant 15 min | `api/app/routers/auth.py` | `test_compte_verrouille_apres_trop_d_echecs` |
| T01 Bruteforce | Limitation de débit sur `/auth/login` (10/min par IP) | `api/app/ratelimit.py` | Manuel (désactivé en test) |
| T01 Énumération | Même réponse et temps de calcul similaire pour un compte inconnu ou un mauvais mot de passe | `api/app/core/security.py` (hash factice) | `test_mauvais_mot_de_passe_et_compte_inconnu_ont_la_meme_reponse` |
| T02 JWT forgé | Algorithme imposé côté serveur, `alg: none` refusé | `decode_access_token` | `test_token_alg_none_refuse` |
| T02 JWT forgé | Signature vérifiée avec un secret obligatoire de 32 caractères minimum | `api/app/core/config.py` | `test_token_signe_avec_une_autre_cle_refuse` |
| T02 JWT rejoué | Expiration courte (15 min), `exp`/`iat`/`sub` obligatoires | `create_access_token` | `test_token_expire_refuse` |
| T03 Token d'ingestion volé | Seule l'empreinte SHA-256 est stockée, scope dédié, révocable | `api/app/models.py` (`ApiToken`) | À venir (route d'ingestion) |
| T04 Injection SQL | ORM SQLAlchemy, aucune requête construite par concaténation | `api/app/models.py`, routers | Semgrep en CI (phase 4) |
| T05 Entrées malformées | Validation Pydantic de toutes les entrées, pagination bornée (max 100) | `api/app/schemas.py`, routers | `test_pagination_limitee`, `test_mot_de_passe_trop_court_refuse` |
| T10 Répudiation | Journal d'audit des actions sensibles (connexion, verrouillage, création d'utilisateur, changement de statut) | `api/app/audit.py` | `test_admin_change_un_statut_et_c_est_audite` |
| T11 Secret commité | Gitleaks et détection de clés privées avant chaque commit, `.env` ignoré par Git | `.pre-commit-config.yaml`, `.gitignore` | Hook pre-commit |
| T12 Fuite d'information | Erreurs 500 génériques (détail dans les logs uniquement), `/docs` désactivé hors dev, en-tête `Server` masqué | `api/app/main.py` | `test_vulnerabilite_inexistante_404_sans_detail` |
| T12 Fuite d'information | Le hash du mot de passe n'apparaît jamais dans les réponses | `api/app/schemas.py` (`UserOut`) | `test_me_avec_token` |
| T13 Contrôle d'accès | Rôles `admin`/`viewer` vérifiés sur chaque route sensible | `api/app/deps.py` | `test_viewer_ne_peut_pas_changer_un_statut`, `test_viewer_ne_peut_pas_creer_d_utilisateur` |
| T13 Contrôle d'accès | Rôle relu en base à chaque requête : une rétrogradation est immédiate | `api/app/deps.py` | `test_admin_retrograde_perd_ses_droits_immediatement` |
| T06 XSS / clickjacking | En-têtes `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` | `api/app/main.py` | `test_en_tetes_de_securite_presents` |

## Contrôles prévus

Les menaces T07 à T09 (supply chain, CI), T14 à T19 (réseau, conteneurs, cluster, exécution) sont traitées dans les phases 4 à 7. Cette page est mise à jour à chaque contrôle ajouté.
