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
| T03 Token d'ingestion volé | Seule l'empreinte SHA-256 est stockée, valeur affichée une seule fois | `api/app/routers/tokens.py` | `test_token_affiche_une_seule_fois_et_stocke_hache` |
| T03 Token d'ingestion volé | Révocation immédiate | `api/app/deps.py` (`get_ingest_token`) | `test_token_revoque_refuse` |
| T03 Token d'ingestion volé | Cloisonnement humains / machines : JWT refusé à l'ingestion, token d'ingestion refusé ailleurs | `api/app/deps.py` | `test_jwt_admin_refuse_pour_l_ingestion`, `test_token_d_ingestion_refuse_sur_les_routes_utilisateur` |
| T04 Injection SQL | ORM SQLAlchemy, aucune requête construite par concaténation | `api/app/models.py`, routers | Semgrep en CI (phase 4) |
| T05 Entrées malformées | Validation Pydantic de toutes les entrées, pagination bornée (max 100) | `api/app/schemas.py`, routers | `test_pagination_limitee`, `test_mot_de_passe_trop_court_refuse` |
| T05 Rapport piégé | Profondeur JSON limitée à 32, calcul sans récursion, `RecursionError` interceptée | `api/app/body.py` | `test_json_trop_imbrique`, `test_json_extremement_imbrique_ne_fait_pas_planter_l_api` |
| T05 Rapport piégé | Schéma strict : liste fermée d'outils, aucun champ supplémentaire, `source` filtrée | `api/app/schemas.py` (`ReportIn`) | `test_outil_inconnu_refuse`, `test_champ_inattendu_refuse`, `test_source_avec_caracteres_interdits` |
| T15 Saturation | Taille max 5 Mo, lue par morceaux et coupée dès le dépassement (même si `Content-Length` ment) | `api/app/body.py` | `test_rapport_trop_volumineux` |
| T15 Saturation | Token vérifié avant la lecture du corps, 30 envois/min par IP | `api/app/routers/reports.py` | `test_token_verifie_avant_de_lire_le_corps` |
| T05 Rapport piégé | Parsing défensif : formats vérifiés, types inattendus ignorés, champs texte tronqués | `worker/vulnboard_worker/parsers.py` | `test_format_inattendu_refuse`, `test_types_inattendus_ignores_sans_plantage`, `test_champs_geants_tronques` |
| T05 Rapport piégé | Plus de 10 000 résultats → rapport rejeté, rien n'est écrit | `worker/vulnboard_worker/processor.py` | `test_trop_de_resultats_failed` |
| T16 Worker bloqué | Parsing interrompu au-delà de 30 s, rapport `failed`, les suivants continuent | `worker/vulnboard_worker/processor.py` | `test_parsing_trop_long_interrompu`, `test_rapport_malforme_failed_sans_bloquer_les_suivants` |
| T12 Fuite d'information | Erreur inattendue du worker : message générique en base, détail dans les logs | `worker/vulnboard_worker/processor.py` | `test_erreur_inattendue_message_generique` |
| T20 Secret recopié | Aucun `snippet` / `Match` / `Code` lu, message Gitleaks ignoré | `worker/vulnboard_worker/parsers.py` | `test_aucun_secret_stocke`, `test_semgrep_ne_recopie_pas_le_code_source` |
| Moindre privilège | Le worker démarre sans le secret JWT de l'API | `api/app/core/config.py` (`DatabaseSettings`) | Tests du worker lancés sans `VULNBOARD_JWT_SECRET` |
| T10 Répudiation | Journal d'audit des actions sensibles (connexion, verrouillage, création d'utilisateur, changement de statut, création et révocation de token) | `api/app/audit.py` | `test_admin_change_un_statut_et_c_est_audite`, `test_creation_et_revocation_auditees` |
| T11 Secret commité | Gitleaks et détection de clés privées avant chaque commit, `.env` ignoré par Git | `.pre-commit-config.yaml`, `.gitignore` | Hook pre-commit |
| T12 Fuite d'information | Erreurs 500 génériques (détail dans les logs uniquement), `/docs` désactivé hors dev, en-tête `Server` masqué | `api/app/main.py` | `test_vulnerabilite_inexistante_404_sans_detail` |
| T12 Fuite d'information | Le hash du mot de passe n'apparaît jamais dans les réponses | `api/app/schemas.py` (`UserOut`) | `test_me_avec_token` |
| T13 Contrôle d'accès | Rôles `admin`/`viewer` vérifiés sur chaque route sensible | `api/app/deps.py` | `test_viewer_ne_peut_pas_changer_un_statut`, `test_viewer_ne_peut_pas_creer_d_utilisateur` |
| T13 Contrôle d'accès | Rôle relu en base à chaque requête : une rétrogradation est immédiate | `api/app/deps.py` | `test_admin_retrograde_perd_ses_droits_immediatement` |
| T06 XSS / clickjacking | En-têtes `Content-Security-Policy`, `X-Frame-Options`, `X-Content-Type-Options` sur l'API | `api/app/main.py` | `test_en_tetes_de_securite_presents` |
| T06 XSS | Données des rapports toujours affichées comme du texte, aucun `dangerouslySetInnerHTML` | `frontend/src/` | `affiche un titre malveillant comme du texte, sans l'exécuter` |
| T06 XSS | Emplacements jamais transformés en liens (`javascript:` neutralisé) | `frontend/src/pages/Vulnerabilities.tsx` | `n'affiche jamais un emplacement comme un lien cliquable` |
| T06 XSS / clickjacking | CSP stricte sans `unsafe-inline`, `frame-ancestors 'none'`, `connect-src 'self'` sur le frontend | `frontend/vite.config.ts` (puis nginx) | Vérification manuelle : application fonctionnelle sous CSP, aucune violation en console |
| Vol de session | JWT en mémoire uniquement, jamais en `localStorage` / `sessionStorage` / cookie ; `credentials: "omit"` | `frontend/src/auth.tsx`, `frontend/src/api.ts` | `ne stocke jamais le token dans le navigateur`, `envoie le token uniquement dans l'en-tête Authorization` |
| Vol de session | Déconnexion à l'expiration du JWT et au premier `401` | `frontend/src/auth.tsx` | `revient à l'écran de connexion sur un 401` |
| T08 Supply chain | Deux dépendances d'exécution seulement, `npm audit` sans vulnérabilité, `package-lock.json` versionné | `frontend/package.json` | `npm audit` (bloquant en CI en phase 4) |

## Contrôles de la CI

| Menace | Contrôle | Implémentation | Vérification |
|---|---|---|---|
| T04 Injection SQL | Règle Semgrep maison `vulnboard-sql-built-from-string` + `p/owasp-top-ten`, bloquantes | `.semgrep/vulnboard.yml`, job `sast` | `.semgrep/test_rules.py` |
| T06 XSS | Règle maison `vulnboard-react-dangerously-set-inner-html` + `p/react` | idem | idem |
| T02 JWT | Règle maison `vulnboard-jwt-decode-unsafe` | idem | idem |
| T20 Secret recopié | Règle maison `vulnboard-worker-reads-secret-value` | idem | idem |
| Vol de session | Règle maison `vulnboard-token-in-web-storage` | idem | idem |
| T08 Dépendance vulnérable | Trivy (npm), pip-audit (Python), `npm audit`, Dependabot hebdomadaire | jobs `sca` et `frontend`, `.github/dependabot.yml` | Gate CI |
| T09 CI compromise | `pull_request` seulement, `permissions: {}` + minimum par job, actions épinglées par SHA, binaires vérifiés par SHA-256, `persist-credentials: false`, `--ignore-scripts` | `.github/workflows/` | Checkov (260 contrôles), actionlint |
| T11 Secret commité | Gitleaks sur tout l'historique en CI, en plus du pre-commit ; push protection GitHub | job `secrets` | Gate CI |
| Scanner défaillant | Gate « fail closed » : rapport absent ou illisible = échec | `worker/vulnboard_worker/gate.py` | `test_fail_closed_*` |
| Injection dans le runner | Données des rapports échappées avant les commandes `::error::` | `worker/vulnboard_worker/gate.py` | `test_injection_de_commande_github_neutralisee` |

## Contrôles prévus

La menace T07 (signature des images) et T14 à T19 (réseau, conteneurs, cluster, exécution) sont traitées dans les phases 4 à 7. Cette page est mise à jour à chaque contrôle ajouté.
