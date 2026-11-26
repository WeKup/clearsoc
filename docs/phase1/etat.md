# ClearSOC — Phase 1 — État (à lire à la place du plan et de la spec)

> Mis à jour le 2026-11-26, étape 3.7 terminée, **Phase 1 terminée** (tout est commité ; hash par étape ci-dessous). Détails et preuves : `decisions.md` (qui l'emporte sur la spec et le plan). Contrat des connecteurs : `docs/connector-template.md`.

## Où on en est

Faites : 2.1 (Next 16), 2.2 (outillage uv, ruff, mypy strict, pre-commit, gitleaks), 2.3 (base, RLS forcée, journal chaîné), 2.4 (OCSF borné, Redis Streams), 2.5 (webhook signé, `ingest()`), 2.6 (règles, Triage, Analyst, corrélation, attaques, runner), 2.7 (`LLMProvider`, templates, KEV, scénarios). Suite : `uv run pytest` (≈ 870 tests, Docker requis pour les tests marqués `docker`). Textes relus : `docs/phase1/preview-textes.md` (`uv run python -m scripts.preview_texts`).

Faite aussi : **2.8** API (A rôles et auth, B endpoints et contrat, C journal atomique, métriques, SSE). Suite : 1 429 tests verts, 4 xfail (rappel RFC 5737), 2 désélectionnés (`live_*`). Commité en 3 commits : `eaa5f76` (rôles et authentification), `03ccb09` (endpoints et contrat), `e318124` (journal atomique, métriques, SSE).

Faite aussi : **3.1** connecteur GitHub (Dependabot, secret scanning, journal d'audit), création d'une source GitHub par l'API et remplacement de son jeton (`PUT /sources/{id}/credentials`), `ApiSource.notice`, corrélation par empreinte salée calculée avant le masquage, `incidents.cve` (migration 0011). Suite : 1 684 tests verts, 4 xfail, 3 désélectionnés (`live_*`). Commité : `0b42315`.

Faite aussi : **3.2** connecteur AWS (GuardDuty, CloudTrail en écriture), création d'une source AWS par l'API, remplacement de ses clés par `PUT /sources/{id}/credentials`, migration 0012 (`account` masqué, entité `finding`), lecture des événements globaux en us-east-1, notifications des findings réémis. Suite : 1 891 tests verts, 4 xfail, 4 désélectionnés (`live_*`). Commité : `85e78f8`.

Faite aussi : **3.3** géolocalisation locale (DB-IP Lite, mmdb en mémoire projetée, `clearsoc_agents/geoip.py`, `scripts/refresh_geoip.py`). Suite : 1 964 tests verts, 4 xfail, 4 désélectionnés (`live_*`). Commité : `3ac04ff`.

Faite aussi : **3.4** simulateur (`python -m scripts.simulate <scénario> [--speed N] [--reset]`), client de l'API publique et du webhook signé, source de démo créée par `POST /sources` (`demo: true`, mode `DEMO_MODE`), migration 0013 (`is_demo` écrit à la création seulement et immuable, `purge_demo_data`, remise à 1000 du compteur). Suite : 2 102 tests verts, 4 xfail, 4 désélectionnés (`live_*`). Commité : `aa0f51e`.

Faite aussi : **3.5** front. **Partie A faite** (client API, auth, sécurité ; détails : decisions.md, « Étape 3.5 — Partie A ») : `lib/api/` (`client.ts` navigateur, `server.ts` écrans serveur, `refresh.ts` refresh sérialisé Web Locks + repli BroadcastChannel, `csrf.ts` seul lecteur de cookie), `src/proxy.ts` (CSP à nonce, webhook en 404, `/login` ou `/resume`), réécritures en liste blanche dans `next.config.mjs`, groupes `app/(app)` et `app/(auth)` (`/login`, `/register`, `/resume`). Tests front : `npm test` dans `apps/web` (Vitest, 115 verts) ; bout en bout contre la vraie API : `e2e/live/` (`npx playwright test -c playwright.live.config.ts`, 7 verts, stack démarrée à part). **3.5 FAITE (A, B, C)**, commitée : `7703d5f` (A, client API et sécurité), `5447c1c` (B, écrans branchés), `6fa1004` (C, temps réel et finitions) : client API et sécurité (A), écrans branchés et Next 16.4.5 (B), temps réel SSE, `--anchor last-night`, `npm audit` à 0 (C). Détails : decisions.md, « Étape 3.5 — Parties A, B, C ». Tests front : `npm test` dans `apps/web` (155) ; bout en bout contre la vraie API : `e2e/live/` (`npx playwright test -c playwright.live.config.ts`, 19). **Écran visuel : les anciens tests `e2e/visual` et `e2e/dev` sont en attente de la 3.7** (`test.fixme`, références conservées) : la 3.7 reconstruira la référence sur le scénario `night` avec une horloge figée.

Faite aussi : **3.6 Docker** (commité : `066d0b1` ; détails : decisions.md, « Étape 3.6 ») : `uv run python scripts/init_env.py` puis `docker compose up -d --build` (http://localhost:3000) ; démo : `docker compose --profile demo up -d --build`. Tests de configuration : `uv run pytest tests/deploy` ; test de fumée sous Docker : `uv run pytest tests/deploy/test_stack.py -m stack -s` (10 verts). Suite : 2 230 tests verts, 4 xfail, 14 désélectionnés (`live_*`, `timing`, `stack`) ; front : 161.

Faite aussi : **3.7 e2e** (commité : `74cfdc0`, `ee9b0c9`, CI `f87cb5b` ; détails : decisions.md, « Étape 3.7 »). **La Phase 1 est terminée** : 3.8 (Gemini) est supprimée, `LLMProvider` reste tel quel (`gemini.py` et `anthropic.py` lèvent `NotImplementedError`).
- Carte des attaques vide corrigée : `POST /sources` accepte `region` (démo seulement), le simulateur envoie celle du scénario. `night` = **6 attaques**.
- `scripts/init_env.py` vérifie la version de Python ; commande du README : `uv run python scripts/init_env.py`.
- Scénario `hostile` (valeurs hostiles partout), dans `SCENARIOS`.
- E2E sur la stack Docker : `cd e2e && npm run stack` (≈ 12 min, 78 tests, 3 exécutions d'affilée vertes) ; captures de référence : `e2e/stack/__screenshots__/` (39), `npm run stack:update` après relecture. `e2e/live` reste pour le développement rapide ; `e2e/visual` et `e2e/dev` n'existent plus.
- CI : `.github/workflows/ci.yml` (jamais exécuté sur GitHub). Stack Docker et e2e restent en local.
- Aucune attaque perdue en silence : une source sans région (GitHub, webhook réel) donne une attaque sans position de cible (migration 0014, `coords: null`, point sans ligne sur la carte) ; une attaque sans position d'origine produit un WARNING et incrémente `attacks.UNPLACED` (compteur du processus).
- **À faire au passage à l'heure d'été** (dernier dimanche de mars) : régénérer la référence visuelle (`cd e2e && npm run stack:update`, après relecture du diff) : les heures UTC des textes de `night` bougent d'une heure.
- **À faire après le premier push** : vérifier la première exécution de la CI sur GitHub (`.github/workflows/ci.yml` n'a jamais tourné ; en particulier la suite Python avec Docker du runner et la durée des 45 min allouées).
- Suite Python (mesurée le 2026-11-26, `uv run pytest`, 12 min 42 s) : **2 260 tests verts**, 4 xfail, 14 désélectionnés (`live_*`, `timing`, `stack`), soit 2 278 collectés ; front : 164 (Vitest) ; test de fumée Docker : 10.

## Décisions qui comptent pour la suite

- **2.8 API, fait en partie A** (détails : decisions.md, « Étape 2.8 — Partie A ») :
  - deux rôles : `clearsoc_api` (`DATABASE_API_URL`) et `clearsoc_agents` (`DATABASE_AGENTS_URL`) ; `clearsoc_app` n'a plus aucun droit. L'API ne peut ni appeler `poller_list_sources`, ni relire les credentials, ni modifier autre chose que le statut d'un incident ; les agents ne touchent jamais au statut. Droits figés par `packages/db/tests/test_roles.py` ;
  - en test : `api_sessions` / `agent_sessions` pour vérifier, `seed_sessions` (superuser) pour préparer seulement ;
  - auth : argon2id, JWT 15 min (`sub`, `org`, `sid`), refresh opaque rotatif avec révocation de famille, CSRF signé lié à la session (`X-CSRF-Token`), Origin obligatoire sur les mutations, verrouillage progressif e-mail saisi + IP, journal `auth_events` ;
  - toute route : `CsrfPrincipal` (mutation) ou `CurrentPrincipal` (lecture), organisation = `principal.organization_id`, ressource absente ou d'une autre organisation = `errors.not_found()`, et un cas dans `test_idor.py` ET dans `contract/test_contract.py` (sinon la suite échoue).
- **2.8 API, fait en partie B** (détails : decisions.md, « Étape 2.8 — Partie B ») :
  - contrat = `apps/web/src/lib/types.ts` → `apps/api/tests/contract/api-schema.json` (commande `npx` en tête de `test_contract.py`, puis mettre à jour `api-schema.sha256`) ;
  - toute mutation écrit son journal par `services/journal.record`, dans sa transaction : `incident_activity` pour un incident, `organization_activity` (0010, ajout seulement) sinon ;
  - entrées : `StrictModel` (strict, champs inconnus refusés), `Name` / `SearchQuery` (textes imprimables bornés), `deps.query_whitelist` par route, curseurs signés (`services/cursor.py`, 400 `invalid_cursor`), 64 Ko par corps, débit par utilisateur (`ApiLimits`) ;
  - transitions : `open → acknowledged | escalated | resolved`, `acknowledged → escalated | resolved`, `escalated → resolved`, rien depuis `resolved` (409 `invalid_transition`) ;
  - `POST /incidents/{id}/actions` : 3 actions en liste blanche, préparées et journalisées (`action_prepared`), **jamais exécutées** ;
  - `TRUSTED_PROXY_HOPS` (défaut 0 : `X-Forwarded-For` ignoré) ;
  - **invitations hors périmètre de la Phase 1** : `GET /team` en lecture seule, pas de `POST /team/invitations` ; pas de vérification d'e-mail à l'inscription (limite connue).
- **2.8 API, fait en partie C** (détails : decisions.md, « Étape 2.8 — Partie C ») :
  - toute route qui modifie ouvre sa transaction par `services/realtime.mutation(deps, org)` ; `journal.record` y inscrit la notification (`NOTIFIES`), publiée après la validation seulement. Une nouvelle route qui modifie doit être ajoutée à `test_journal_transactions.py` (sinon la suite échoue) ;
  - `GET /incidents/{id}` écrit `viewed` au mieux (`services/views.py`) : au plus 1 ligne par utilisateur, incident et heure glissante ; jamais dans les métriques ;
  - métriques = une requête SQL sur `created` / `acknowledged` / `escalated` / `resolved` ; temps de réponse = première décision d'un utilisateur ;
  - lignes de journal datées en test : `apps/api/tests/journal_support.py` (triggers coupés, chaîne recalculée avec `activity_row_hash`) ;
  - SSE : journal Redis plafonné par organisation (`clearsoc_queue.notifications`, `notify` / `read` / `window`), et non plus pub/sub ; messages `{type, id}` avec identifiant public ; `reset` et `session.ended` ; types `ApiStreamEvent` / `ApiStreamControl` dans `types.ts` ;
  - réglages `StreamSettings` (heartbeat 15 s, 5 connexions par utilisateur, 100 événements rejoués, 1 000 gardés) ;
  - l'incident porte `title` (rédigé, ≤ 80), `summary_json`, `reasoning`, `playbook_json` et `text_source` ; le titre brut est dans `alerts.title` et `incident_timeline.title` ;
  - `public_id` = `inc-{number}`. Ne jamais lire `incident.public_id` après un flush en async (colonne calculée, `MissingGreenlet`) ;
  - sessions uniquement par `tenant_session(org)` (ou `mutation`) ; IDOR → 404.
- **3.5 front, conditions venues de 2.8** :
  - un 409 `invalid_transition` (statut déjà atteint, souvent par un collègue) = « déjà fait » : relire l'incident, ne pas afficher d'erreur ;
  - SSE : sur un événement, relire la ressource par l'API ; sur `reset`, tout recharger ; sur `session.ended`, rafraîchir la session puis se reconnecter ; relire `/attacks` sur `incident.created` (pas d'événement d'attaque) ;
  - `lastSyncAt` peut être `null` ; sérialiser le refresh entre onglets.
- **3.1 GitHub, fait** (détails : decisions.md, « Étape 3.1 ») :
  - `clearsoc_connectors/github.py` : contrôle du jeton (`GET /orgs/{org}`), puis Dependabot (socle : un refus = erreur de source), secret scanning et journal d'audit (facultatifs : un refus = fonctionnalité indisponible, source en ligne, autres flux continués) ;
  - **fonctionnalité indisponible** : `BaseConnector.report_feature` → `sync_state.features` → `feature_notice` → `ApiSource.notice` (nouveau champ de `types.ts`) ;
  - jeton fin (`github_pat_`) ou classique (`ghp_`, portées d'écriture refusées), chiffré par `insert_github_source`, jamais renvoyé ni logué ; `POST /sources` GitHub crée la source `syncing`, **l'API n'appelle jamais GitHub** ;
  - un seul hôte, pas de redirection, `Link` jamais suivi (curseur seul), délais, 8 Mo, 40 pages par flux ;
  - `raw_record` réduit chaque élément aux champs utilisés, nettoie les textes, masque les secrets ; le secret détecté n'est conservé que masqué (`secret_masked`) ;
  - nouveau champ OCSF `vulnerabilities[].cve.uid` (absent quand vide), rempli avec `finding.cve_uids` ;
  - alerte fermée = info (pas de CVSS, pas de `secret-exposed`) ; dépôt rendu public = `public-exposure` ;
  - tests HTTP par `httpx.MockTransport` (`github_support.FakeGithub`) ; `-m live_github` avec `GITHUB_TOKEN` et `GITHUB_ORG`.
- **Corrélation sur une credential (3.1, corrigé)** : `clearsoc_shared.fingerprint.protect_credential(valeur_complète, entity_salt)` AVANT tout masquage → `credential_uid` masqué (affichage) + `credential_fingerprint` (HMAC salé, seule clé de corrélation de l'Analyst). Un masque seul ne corrèle jamais. Le sel arrive dans `ConnectorContext.entity_salt` (lu par `load_connector`, rôle des agents).
- **3.2 AWS, fait** (détails : decisions.md, « Étape 3.2 ») :
  - `clearsoc_connectors/aws.py` : STS `GetCallerIdentity` (clé root refusée), puis GuardDuty (socle ; sans détecteur : notice `GUARDDUTY_DISABLED`, source en ligne) et CloudTrail `LookupEvents` `ReadOnly=false` (accès refusé : notice) ;
  - région en liste blanche (`clearsoc_shared.regions.AWS_REGIONS`), endpoints officiels vérifiés, aucun endpoint de l'environnement ; `total_max_attempts: 1` ; loggers botocore à WARNING ;
  - politique IAM minimale : `docs/aws-iam-policy.json` (testée contre les appels réels du connecteur) ;
  - corrélation : `protect_credential(accessKeyId, entity_salt)`, même empreinte que GitHub pour la même clé ;
  - **la lecture massive S3 vient de GuardDuty (protection S3), jamais de CloudTrail** ;
  - **événements de services globaux** (IAM, STS global, CloudFront, connexions console par l'endpoint global) : la même source les lit en **us-east-1** (une lecture par `EventSource`, écritures seulement), sauf si elle y est déjà ; doublons absorbés par la déduplication (même `original_event_id`) ;
  - ni proxy ni `AWS_CA_BUNDLE` de l'environnement (`proxies={}`, `verify=True`) ; un proxy d'entreprise sera un réglage explicite commun à tous les connecteurs ;
  - **`finding.uid`** (OCSF) + entité `finding` non corrélante : la réémission d'un même finding est rattachée sans nouvelle notification si la sévérité de l'incident ne monte pas ;
  - outils communs des connecteurs : `clearsoc_connectors/sanitize.py`.
- **3.2 AWS, conditions venues de 3.1 (faites)** :
  - **`protect_credential(accessKeyId, self.context.entity_salt)`** pour `actor.credential_uid` / `actor.credential_fingerprint` : même empreinte que GitHub pour la même clé ;
  - fonctionnalité facultative absente (GuardDuty non activé dans une région…) : `report_feature`, pas une erreur de source ;
  - réduire les réponses aux champs utilisés avant `ingest()` (bornes du payload brut) ;
- **3.1 / 3.2 connecteurs (contrat commun)** :
  - fournir la **CVE explicitement** dans `vulnerabilities[].cve.uid` : l'Analyst la recopie dans `incidents.cve` (0011), que le feed lit (plus jamais le titre) ;
  - remplir les champs lus par les règles et les templates (tableaux de `connector-template.md`) : `finding.credential_uid`, `validity`, `file_path`, `commit_uid`, `package`, `resource.visibility`, `count` / `start_time` / `end_time`, `actor.credential_uid` ;
  - titres de finding **en français** pour les types connus ;
  - pour corréler une clé exposée et son usage, **le même identifiant des deux côtés** (ID de clé, jamais le secret) ;
  - les noms de fournisseurs vivent dans `clearsoc_shared` (`regions.py`, `redact.py`, `credentials.py`), jamais dans les agents (test d'architecture).
- **3.3 géolocalisation, fait** (détails : decisions.md, « Étape 3.3 ») :
  - **le pays sert UNIQUEMENT à l'affichage** (carte, textes) : jamais la sévérité ni une règle (`tests/rules/test_country_never_decides.py`, test de structure sur `rules.py`, `triage.py`, `correlation.py`, `analyst.py`) ;
  - source de démo : la position du scénario (`src_endpoint.geo`) ; **source réelle : la base locale seulement**, le `geo` déclaré par la source est écarté (`attacks.localize_event`) ;
  - base : `GEOIP_DATABASE` (défaut `data/geoip/dbip-city-lite.mmdb`, hors git), installée par `uv run python -m scripts.refresh_geoip` (seul appel réseau, à la main), **agents à redémarrer après une mise à jour** ; absente = produit fonctionnel, attaques sans position ;
  - IP non publiques (privées, bouclage, lien local, CGNAT, multicast, RFC 5737) : aucun pays, base non interrogée ;
  - licence CC BY 4.0 : « IP Geolocation by DB-IP » en pied de la carte, `docs/NOTICE.md`, README. **Reprendre l'attribution quand le front lira l'API (3.5).**
- **3.6 Docker, condition venue de 3.3** : la base DB-IP Lite est téléchargée **pendant la construction de l'image** par `uv run python -m scripts.refresh_geoip` (mêmes vérifications), **jamais au démarrage** : ClearSOC démarre sans réseau. Mise à jour : reconstruire l'image, ou monter une base plus récente dans un volume et la désigner par `GEOIP_DATABASE`. **Fait en 3.6** (`--build-arg GEOIP_REFRESH=…`).
- **3.6 Docker, exploitation** : ne pas activer `pgaudit.log_parameter` ni une journalisation des paramètres : le webhook envoie des valeurs de clés en paramètre lié (les réglages `log_parameter_max_length` du rôle de l'API sont à 0). **Fait en 3.6** (et réglé aussi au niveau du serveur).
- **3.5 front, fait en partie A** :
  - le front ne lit que `__Host-clearsoc_csrf` ; aucun stockage navigateur (ESLint + test d'architecture) ; `react/no-danger` en erreur ;
  - pas de refresh dans le proxy (le cookie de refresh ne lui est jamais envoyé) : `/resume` rafraîchit depuis le navigateur ;
  - toutes les pages sont rendues à la demande (nonce de CSP) ; `style-src 'unsafe-inline'` assumé ;
  - écrans serveur : `serverGet` (cookie d'accès seul, 401 → `/resume`, 404 → page 404) ; navigateur : `api` de `lib/api/browser.ts`.
- **3.6 Docker, conditions venues de 3.5 A** : `API_INTERNAL_URL` fixé **au `next build`** (réécritures figées dans le build) et à l'exécution ; `APP_ORIGIN` = origine publique du front ; `TRUSTED_PROXY_HOPS=1` ; webhook exposé hors de Next ; en HTTPS, ajouter `upgrade-insecure-requests` et HSTS. **Fait en 3.6**, avec une correction : `TRUSTED_PROXY_HOPS=1` n'est sûr que parce qu'edge remplace `X-Forwarded-For` (Next le recopie).
- **3.5 front, à regarder** : les **8 vulnérabilités moyennes** de `npm audit` (`apps/web`, paquet `next` signalé) : dépendance de développement ou d'exécution, correctif disponible ou non.
- **3.4 simulateur, fait** (détails : decisions.md, « Étape 3.4 ») :
  - **client** : API publique + webhook signé, jamais la base (sauf `--reset`, rôle de maintenance) ; ne contourne aucune protection (429 = il attend, 401 = il s'arrête) ;
  - **source de démo** : `POST /sources` `{service: webhook, demo: true}`, refusé (422 `demo_disabled`) sans `DEMO_MODE=1` côté API ; `is_demo` fixé à l'INSERT (0013), immuable pour tous les rôles ; webhook d'une source de démo = corps OCSF validé par `parse_ocsf`, jamais pour une source réelle ;
  - **les scénarios fournissent leur géoloc** (`src_endpoint.geo`) : seul cas où le pays déclaré est utilisé ;
  - mot de passe de démo : `CLEARSOC_DEMO_PASSWORD` (aucun défaut) ; secret du webhook : renouvelé par `rotate-secret` à chaque lancement, jamais stocké  ;
  - rejouer sans `--reset` est refusé si des incidents existent ; `--reset` = `purge_demo_data` (journal de démo, incidents, sources, dans l'organisation du compte) + compteur remis à 1000 s'il n'y a plus aucun incident ;
  - `night` = 2 critiques / 5 warnings, `exposed-key` = 1 critique, `quiet` = 0 incident (vérifié de bout en bout : `apps/api/tests/test_simulator_e2e.py`) ;
  - **empreinte de credential d'un webhook : calculée côté serveur** (`credential_guard.protect_payload` + fonction SQL `webhook_protect_credential`, sel de l'organisation, `clearsoc_api` ne le lit jamais), toute empreinte reçue est supprimée, aucune valeur complète stockée (`raw_events` comprise) ; le simulateur envoie les valeurs complètes et ne calcule rien ;
  - `ApiSource.demo?: true` exposé (le front l'affichera en 3.5) ;
  - **3.6 Docker** : **la configuration hors démo ne doit JAMAIS activer `DEMO_MODE`** (l'API écrit un WARNING au démarrage quand il l'est) ; `DEMO_MODE=1` pour l'API de la démo seulement, `DATABASE_MAINTENANCE_URL` dans le conteneur des agents (`--reset`), `CLEARSOC_DEMO_PASSWORD` dans l'environnement de l'exécution du simulateur (**fait en 3.6** : service `simulate` à part, qui a lui-même `DATABASE_MAINTENANCE_URL`) ; **3.5 front** : `ApiSource` n'a pas de champ `demo` (contrat inchangé).
- **LLM (ex-3.8, hors Phase 1)** : `TextGenerator` (repli, disjoncteur, politique `allowed`) et `masking.py` sont prêts et testés ; `gemini.py` lève `NotImplementedError` et `LLM_PROVIDER=gemini` est refusé au démarrage. Les textes restent ceux des templates.
- **3.4 simulateur, condition venue de 3.1, remplacée** : le simulateur charge avec `protect=False` et envoie la valeur complète ; c'est le serveur qui la masque et calcule l'empreinte (voir 3.4). `load_scenario(name)` (aperçu, golden) garde `protect=True` avec `OFFLINE_SALT`.
- **3.5 front, conditions venues de 3.1** :
  - afficher `notice` sur une source `online` (sans état d'erreur), en texte secondaire ;
  - formulaire GitHub : organisation + jeton à granularité fine en lecture seule, avec la liste des permissions de `GET /connectors` ; le jeton n'est jamais réaffiché ;
  - remplacer les credentials : `PUT /sources/{id}/credentials`, `{token}` (GitHub) ou `{accessKeyId, secretAccessKey}` (AWS) → `{source}` (`syncing`), rien n'est jamais réaffiché ;
  - formulaire AWS : identifiant de clé, secret, région (liste fermée), lien vers la politique IAM minimale ; jamais de champ d'URL ;
  - lien proxy : `trust_env=False` (proxy d'entreprise ignoré) est une limite assumée, à dire dans l'aide du formulaire.

- **3.6 Docker, fait** (détails : decisions.md, « Étape 3.6 ») :
  - `compose.yml` à la racine (D-21), Dockerfiles dans `apps/{api,agents,web,edge}` ; images de base épinglées par version ET digest ;
  - **edge** (nginx) : seul port publié (`127.0.0.1:3000`) ; `/api/v1/ingest/webhook/<id>` → API directement, le reste → web ; il **remplace** `X-Forwarded-For` (`$remote_addr`) → `TRUSTED_PROXY_HOPS=1` exact sur les deux chemins ;
  - `migrate` seul à recevoir `DATABASE_ADMIN_URL` ; chaque conteneur ne reçoit que ses variables (`tests/deploy/deploy_support.py` : `VARIABLE_RECIPIENTS`, `SECRET_RECIPIENTS`, vérifiés aussi dans les conteneurs) ;
  - secrets dans `.env` (`scripts/init_env.py`, jamais écrasé, jamais commité), compose exige chacun (`:?`) ;
  - démo : profil `demo` = `api-demo` (`DEMO_MODE=1`, joignable par le seul simulateur) + `simulate` (ponctuel, `night --anchor last-night --reset`) ;
  - `CLEARSOC_HTTPS=1` : HSTS + `upgrade-insecure-requests` (désactivés par défaut).
  - agents : pulsation (`clearsoc_agents/heartbeat.py`) ; un job qui travaille depuis plus de 15 min ou une boucle figée → plus de pulsation → `unhealthy` puis fin du processus par le chien de garde (60 s) et relance par Docker. Un nouveau job du runner doit signaler ses phases de travail (`activity=heartbeat.activity(nom)`), sinon il n'est pas surveillé.
- **3.7 e2e, conditions venues de 3.6 (faites)** :
  - **décision de Maxime** : les e2e visent la stack Docker ; `e2e/live` reste pour le développement rapide ;
  - viser la stack Docker (`clearsoc-smoke` dans `test_stack.py` montre comment : projet séparé, port 3390, `.env` temporaire) ou la stack locale de `e2e/live` ; la démo est `docker compose --profile demo run --rm simulate` ;
  - un test qui enchaîne beaucoup de connexions depuis l'hôte atteint la limite par IP (30 par minute) : tous les navigateurs de l'hôte ont la même adresse vue par l'API (passerelle Docker).

## Pièges connus

- **Variantes de texte liées au numéro d'incident** : deux lancements du simulateur ne donnent les mêmes textes que si les numéros sont les mêmes : `--reset` remet le compteur à 1000 (seulement si l'organisation n'a plus aucun incident).
- **Brute force** : une alerte porte un minimum (« au moins N échecs en 5 min »), pas un total. Le texte n'est régénéré qu'au rattachement d'une nouvelle alerte.
- **KEV** : instantané local (`llm/data/cisa_kev.json`, 2026.11.06). Le rafraîchir (`python -m scripts.refresh_kev`) peut changer les golden : c'est voulu, relire le diff.
- **Golden** : après une modification voulue d'un template, `--snapshot-update` puis relire le diff et l'aperçu.
- **Échappements sous Windows** : écrire les espaces insécables en ` ` dans le code ; un caractère invisible littéral fait échouer le test d'architecture (Trojan Source).
- **`X-Forwarded-For` et Next (corrigé en 3.6)** : Next RECOPIE l'en-tête du client lors d'une réécriture (il n'en pose un que s'il est absent). Next seul devant l'API : `TRUSTED_PROXY_HOPS=0`, sinon le client choisit son IP. Sous Docker, edge remplace l'en-tête : 1.
- **FastAPI 0.162** : `app.routes` ne liste plus les routes des routeurs inclus (`_IncludedRouter`) ; parcourir avec `fastapi.routing.iter_route_contexts`.
- **Échappements** : un `\u202e` écrit dans un fichier peut devenir le caractère lui-même selon l'outil d'écriture ; relancer `test_architecture.py` (caractères cachés) après avoir écrit des tests Unicode.
- **Exceptions** : `UnexpectedErrors` (middleware) les transforme en 500 sans détail ; ne jamais journaliser le message d'une exception, seulement son type.
- **Deux refresh simultanés** (deux onglets) = réutilisation détectée, session révoquée : le front (3.5) doit sérialiser le refresh.
- **Simulateur (3.4), tranché** : il tourne dans le conteneur agents (D-19) mais n'utilise PAS le rôle des agents : c'est un client HTTP de l'API. Seul `--reset` ouvre une connexion, avec `DATABASE_MAINTENANCE_URL`.
- **`seed_sessions` et la RLS** : le superuser de test ignore la RLS, un `select(Modèle)` sans filtre d'organisation voit TOUTES les organisations du conteneur partagé : toujours filtrer `organization_id` dans un test qui compte.
- **Reset de la démo** : `incident_activity` n'est PAS en cascade depuis `incidents` : supprimer le journal de démo d'abord (c'est ce que fait `purge_demo_data`).
- **Tests** : préparer les données avec `seed_sessions`, jamais avec le rôle vérifié (aucun rôle n'a tous les droits).
- **Actions de réponse (Phase 3)** : à l'exécution réelle, refuser les plages RFC 5737 hors démo ; le test `xfail(strict=True)` `test_documentation_ranges_are_refused_outside_the_demo` le rappelle.
- **Tester un flux SSE** : `httpx.ASGITransport` attend la fin du corps ; utiliser `apps/api/tests/sse_support.py` (client ASGI direct).
- **Redis Streams** : `max-deleted-entry-id` ne bouge pas quand `MAXLEN` tronque ; comparer `entries-added` et `length`.
- **Annulation et nettoyage** : dans un générateur de `StreamingResponse`, un `await` du `finally` doit être protégé (`anyio.CancelScope(shield=True)`), sinon il est annulé lui aussi.
- **gitleaks** : binaire du hook pre-commit (`~/.cache/pre-commit/*/golangenv-default/bin/gitleaks.exe`) ; scanner une copie des fichiers du dépôt (`git ls-files -co --exclude-standard`), pas le dossier entier (`.venv`, `node_modules`).
- `uv` doit être dans le PATH pour le hook mypy de pre-commit.
- **Jetons de test GitHub** : toujours assemblés à l'exécution (`github_support.FINE_GRAINED_TOKEN`), sinon gitleaks les signale dans le code.
- **Un test qui lance `subprocess`** doit être ajouté à `SUBPROCESS_ALLOWED` (`test_architecture.py`), avec sa justification.
- **Heredoc dans l'outil Bash** : un texte français contenant `'` peut casser un heredoc ; écrire les fichiers avec l'outil d'écriture.
- **botocore** : `max_attempts` compte les reprises (2 tentatives pour 1) ; écrire `total_max_attempts`. En DEBUG, botocore journalise l'en-tête `Authorization` (identifiant de clé complet).
- **`next build` et l'avis de sécurité de Next** : le build s'arrête une fois sur deux sur un avis (next ≤ 16.4.4) ; relancer. Correctif en partie C.
- **Captures Playwright (3.7)** : `e2e/stack/visual.spec.ts`, horloge figée, `<time>` masqués, valables en heure d'hiver (CET) ; régénérer après relecture si les textes UTC bougent d'une heure.
- **Démo** : `uv run python -m scripts.simulate night --anchor last-night --reset` (widget : 2 critiques, 5 alertes). Le widget compte un incident si `first_seen` (événement) OU `created_at` (réception) tombe dans la nuit ; heure future ramenée à la réception à l ingestion. `WEBHOOK_BASE_URL` (front, serveur) = origine publique du webhook : sous Docker, `APP_ORIGIN` (edge sert le webhook sur la même origine).
- **Stack locale pour `e2e/live`** : Postgres (`pgvector/pgvector:pg16`) et Redis en conteneurs liés à 127.0.0.1, migrations, `python -m clearsoc_db.roles`, API avec `APP_ORIGIN=http://localhost:3100` et `DEMO_MODE=1`.
- **Erreurs 422 d'une union discriminée** : le champ est nommé `body.<service>.<champ>` (`body.github.token`), et un champ inconnu `body.github.<inconnu>` (la clé reçue n'est pas recopiée).
- **Docker Hub et 429** : sans compte, Docker Hub limite les requêtes (constaté en 3.6). Contournement : `docker pull mirror.gcr.io/library/<image>@<digest>` puis `docker tag` sous le nom Docker Hub (même digest) ; ou `docker login`.
- **`docker compose … run simulate`** relance `migrate` (dépendance) : sans effet (migrations idempotentes, mots de passe des rôles réappliqués).
- **Heredoc Bash et apostrophes** : rencontré de nouveau en 3.6 ; écrire le texte français avec l'outil d'écriture.
- **uv et images Docker** : le wheel d'un paquet du workspace est mis en cache tant que son `pyproject.toml` ne change pas ; la dernière `uv sync` des Dockerfiles est donc en `--no-cache` (sinon l'image garde l'ancien code).
