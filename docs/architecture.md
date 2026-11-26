# ClearSOC — Carte du projet

> Pour qui : Maxime, pour comprendre et défendre tout le code en entretien.
> Ce document décrit ce qui **existe dans le dépôt** au 2026-11-26 (Phase 1 terminée). Tous les chemins cités existent.
> Les numéros de ligne sont indicatifs : ils bougent. Cherchez plutôt le **nom de la fonction**.
> Pour le détail des décisions : `docs/phase1/decisions.md`. Pour l'état : `docs/phase1/etat.md`.

## Mini-glossaire (les mots qui reviennent)

| Mot | Sens en une phrase |
|---|---|
| **SOC** | Centre qui surveille la sécurité et trie les alertes. ClearSOC le fait pour de petites équipes. |
| **Source** | Un compte branché sur ClearSOC : une organisation GitHub, un compte AWS, ou un webhook. |
| **Connecteur** | Code qui lit une source (GitHub, AWS) et la traduit dans notre format. |
| **OCSF** | Format ouvert pour décrire un événement de sécurité. Nous en utilisons un sous-ensemble borné (`packages/shared/clearsoc_shared/ocsf.py`). |
| **Alerte** | Un événement jugé intéressant par le Triage. |
| **Incident** | Un groupe d'alertes liées, avec un texte lisible. C'est ce que voit l'utilisateur. |
| **Organisation** (tenant) | Un client de ClearSOC. Ses données ne doivent jamais être vues par une autre. |
| **RLS** (Row-Level Security) | Mécanisme PostgreSQL : la base elle-même filtre les lignes selon l'organisation. |
| **Redis Streams** | Files de messages dans Redis. Un producteur écrit, des consommateurs lisent et accusent réception. |
| **HMAC** | Signature calculée avec un secret partagé. Prouve qu'un message vient bien de l'expéditeur. |
| **SSE** | Server-Sent Events : le serveur pousse des événements au navigateur sur une connexion HTTP longue. |
| **CSRF / XSS / SSRF** | Trois attaques web : faire agir un utilisateur à son insu / injecter du script dans une page / faire appeler une adresse interne par le serveur. |
| **CSP** | En-tête qui dit au navigateur quels scripts il a le droit d'exécuter. |
| **Empreinte** | Résultat d'un calcul à sens unique (HMAC salé) : permet de comparer deux clés sans jamais stocker la clé. |

---

## 1. Vue d'ensemble

ClearSOC tourne dans **Docker** : 7 conteneurs en usage normal, 2 de plus pour la démo (`compose.yml`).

Le principe : une source envoie des événements, ils passent par **une seule porte** (`ingest()`), puis par deux agents en chaîne (Triage, puis Analyst), et le front est prévenu en temps réel.

```mermaid
flowchart LR
    subgraph Internet
        NAV["Navigateur"]
        WH["Outil externe<br/>(webhook signé)"]
        GH["API GitHub"]
        AWS["API AWS<br/>(GuardDuty, CloudTrail)"]
    end

    subgraph "Réseau public"
        EDGE["edge (nginx)<br/>seul port publié :<br/>127.0.0.1:3000"]
    end

    subgraph "Réseau app (interne)"
        WEB["web (Next.js)<br/>pages + proxy CSP"]
        API["api (FastAPI)<br/>rôle SQL clearsoc_api"]
    end

    subgraph "Réseau data (interne)"
        PG[("postgres 16<br/>+ pgvector<br/>RLS forcée")]
        RD[("redis 7<br/>Streams")]
        MIG["migrate<br/>(ponctuel)"]
    end

    AG["agents<br/>Triage · Analyst · poller · purge<br/>rôle SQL clearsoc_agents"]

    NAV -- "HTTP pages + /api/v1/*" --> EDGE
    WH -- "POST /api/v1/ingest/webhook/id<br/>(HMAC)" --> EDGE
    EDGE -- "tout sauf le webhook" --> WEB
    EDGE -- "webhook, directement" --> API
    WEB -- "réécriture liste blanche<br/>+ rendu serveur" --> API
    NAV -. "SSE /api/v1/stream" .-> EDGE

    API -- "SQL (RLS)" --> PG
    API -- "limites de débit, anti-rejeu,<br/>journal SSE" --> RD
    API -- "ingest() : raw_events" --> PG
    API -- "ingest() : message d'identifiants" --> RD

    AG -- "lit raw_events, écrit alertes,<br/>incidents, attaques" --> PG
    AG -- "consomme raw_events,<br/>publie alerts_classified,<br/>notifie" --> RD
    AG -- "sortie Internet (réseau egress)" --> GH
    AG -- "sortie Internet (réseau egress)" --> AWS

    MIG -- "migrations Alembic<br/>+ activation des rôles" --> PG
```

**Ce qui circule**

| De → vers | Quoi |
|---|---|
| navigateur → edge → web | Pages et `/api/v1/*` (le front réécrit vers l'API selon une liste blanche : `apps/web/next.config.mjs`). |
| outil externe → edge → api | Webhook signé (HMAC). Il ne passe **jamais** par le front (`apps/edge/nginx.conf`). |
| api / agents → postgres | Les données, toujours sous RLS, avec un rôle SQL différent par processus. |
| api / agents → redis | Messages d'identifiants (jamais de contenu), journal des notifications, compteurs de débit. |
| agents → GitHub / AWS | Lecture des alertes (connecteurs). L'API, elle, **n'appelle jamais** GitHub ni AWS. |
| api → navigateur | Flux SSE : `{type, id}` seulement. Le front relit ensuite la donnée par l'API. |

**Démo** (profil `demo` de `compose.yml`) : `api-demo` (l'API avec `DEMO_MODE=1`, que seul le simulateur peut joindre) et `simulate` (ponctuel : rejoue un scénario via l'API publique et le webhook signé).

**Les deux files Redis** (dans `packages/queue/clearsoc_queue/streams.py`) :

- `raw_events` : écrit par `ingest()`, lu par **Triage** (groupe `triage`).
- `alerts_classified` : écrit par Triage, lu par **Analyst** (groupe `analyst`).
- Un message qui échoue trop souvent va dans une file « lettre morte » : `<flux>:dead`.

### À savoir dire honnêtement (limites assumées)

- Les **textes d'incident viennent de gabarits** (`apps/agents/clearsoc_agents/llm/templates/`), pas d'un modèle de langage. `apps/agents/clearsoc_agents/llm/gemini.py` et `anthropic.py` (même dossier) lèvent `NotImplementedError` ; `LLM_PROVIDER=gemini` est refusé au démarrage.
- Les **actions de réponse** (bloquer une IP…) sont **préparées et journalisées, jamais exécutées**.
- Pas d'invitation d'équipe (`GET /team` en lecture seule) ni de vérification d'e-mail à l'inscription.
- La CI GitHub (`.github/workflows/ci.yml`) n'a **jamais tourné sur GitHub** ; la stack Docker et les e2e se lancent en local.
- Les agents Veille, Réponse et Briefing sont des **coquilles désactivées** (`enabled = False`).

---

## 2. Arborescence commentée

### Racine

| Chemin | Rôle |
|---|---|
| `apps/` | Les 4 programmes qui tournent (un conteneur chacun). |
| `packages/` | Les 4 bibliothèques Python partagées. |
| `scripts/` | Outils de développement : simulateur, scénarios, mise à jour de bases, audit. |
| `tests/` | Tests transverses : configuration Docker, espace de travail, simulateur. |
| `e2e/` | Tests de bout en bout Playwright (navigateur réel). |
| `docs/` | Documentation : spec, décisions, état, gabarit de connecteur. |
| `config/` | Gabarit de variables d'environnement (`config.env.example`). |
| `data/` | Données locales hors Git : base de géolocalisation `data/geoip/`. |
| `skills/` | Guides de référence du design (bento, animation, accessibilité). |
| `.github/` | Workflow CI (`workflows/ci.yml`). |
| `compose.yml` | Définition de toute la stack Docker. |
| `pyproject.toml`, `uv.lock` | Espace de travail Python (uv), réglages pytest, ruff, mypy. |
| `conftest.py`, `infra_types.py` | Fixtures de test partagées (conteneurs Postgres/Redis jetables). |
| `spec.md` | Document de passation du **front** (écrit avant le backend, donc partiellement dépassé). |
| `CLAUDE.md`, `README.md` | Règles de travail et identité visuelle ; mode d'emploi. |
| `.env` | Secrets locaux, générés par `scripts/init_env.py`, **jamais commités**. |

### `apps/`

| Dossier | Rôle |
|---|---|
| `apps/api/` | API FastAPI. `clearsoc_api/` = code, `tests/` = tests de l'API. |
| `apps/api/clearsoc_api/routers/` | Les routes : `auth`, `incidents`, `sources`, `overview`, `dashboard` (métriques + flux SSE), `me`, `webhook`. |
| `apps/api/clearsoc_api/security/` | Sécurité : mots de passe, jetons, CSRF, verrouillage, débit, IP du client, en-têtes. |
| `apps/api/clearsoc_api/services/` | Logique métier : incidents, journal, actions, SSE, sessions, curseurs. |
| `apps/agents/` | Le processus de fond. `clearsoc_agents/` = code, `tests/` = tests. |
| `apps/agents/clearsoc_agents/llm/` | Génération des textes : gabarits (`templates/`), masquage, catalogue CISA KEV. |
| `apps/web/` | Front Next.js 16 (React 19, Tailwind 3). |
| `apps/web/src/app/` | Pages (App Router) : `(app)` = écrans connectés, `(auth)` = login, register, resume. |
| `apps/web/src/components/` | Composants, un fichier chacun : `atoms`, `molecules`, `dashboard`, `incident`, `sources`, `map`, `layout`, `auth`, `settings`. |
| `apps/web/src/lib/` | Client d'API (`api/`), temps réel (`realtime/`), types du contrat (`types.ts`), adaptateurs. |
| `apps/web/src/utils/` | `motion.ts` : les presets d'animation. |
| `apps/web/src/proxy.ts` | Le proxy Next : CSP à nonce, redirections vers `/login`. |
| `apps/web/tests/` | Tests Vitest (dont `security/` : CSP, XSS, CSRF, refresh). |
| `apps/edge/` | nginx : point d'entrée unique (`nginx.conf`, `Dockerfile`). |

### `packages/`

| Dossier | Rôle |
|---|---|
| `packages/shared/` | Briques communes sans base ni réseau : OCSF, empreintes, masquage, chiffrement, énumérations, régions AWS. |
| `packages/db/` | Modèles SQLAlchemy, **migrations 0001 → 0014**, rôles SQL, `tenant_session`, vérification du journal. |
| `packages/queue/` | Redis Streams (`streams.py`), journal de notifications (`notifications.py`), rejeu (`replay.py`). |
| `packages/connectors/` | `ingest()`, classe de base des connecteurs, GitHub, AWS, webhook, registre. |

### `scripts/`, `tests/`, `e2e/`, `docs/`

| Dossier | Rôle |
|---|---|
| `scripts/scenarios/` | Les scénarios rejoués : `night`, `quiet`, `exposed-key`, `ssh-bruteforce`, `mass-download`, `cve-critical`, `hostile`. |
| `scripts/simulate.py` | Le simulateur (client HTTP de l'API). |
| `scripts/init_env.py` | Génère `.env` avec tous les secrets. |
| `scripts/preview_texts.py` | Affiche les textes d'incident de chaque scénario, sans infrastructure. |
| `scripts/refresh_geoip.py`, `refresh_kev.py` | Mises à jour manuelles (géolocalisation, catalogue de vulnérabilités exploitées). |
| `scripts/audit.py` | Audit des **dépendances** (pip-audit, npm audit). À ne pas confondre avec `packages/db/clearsoc_db/audit.py` (intégrité du **journal**). |
| `tests/deploy/` | Vérifie `compose.yml`, les images, nginx, `init_env.py` ; `test_stack.py` démarre toute la stack. |
| `e2e/live/` | Tests rapides contre une stack locale démarrée à part. |
| `e2e/stack/` | Tests contre la vraie stack Docker + captures de référence `__screenshots__/`. |
| `docs/phase1/` | `phase1-spec.md` (spec), `plan.md`, `decisions.md` (**fait foi**), `etat.md` (point d'entrée), `preview-textes.md`. |

---

## 3. Le parcours d'une alerte, de bout en bout (scénario `exposed-key`)

**Le scénario** (`scripts/scenarios/exposed-key.json`) : une clé d'accès AWS (`AKIA…MPLE`) est poussée dans un commit public de `acme-corp/api-gateway` (GitHub, 03:41). Sept minutes plus tard, la même clé est utilisée depuis `198.51.100.23` (AWS GuardDuty, 03:47). Résultat attendu : **un seul** incident critique, « Clé d'accès AWS exposée … puis utilisée ».

> **Deux chemins vers la même porte.**
> **Chemin réel** (décrit ci-dessous) : les connecteurs GitHub et AWS lisent les vraies API.
> **Chemin démo** : le simulateur envoie les mêmes événements **par le webhook signé**. Les deux sources du scénario sont alors des sources webhook de démo. Le chemin démo est détaillé à la fin de cette section.
> À partir de `ingest()`, c'est **exactement le même code**.

L'ordre ci-dessous est l'ordre **réel dans le temps** : l'Analyst crée l'incident dès la 1re alerte (GitHub), puis la corrélation rattache la 2e (AWS) sept minutes plus tard.

### Phase A — GitHub : de la lecture à l'alerte (03:41)

| # | Étape | Fichier → fonction | Ce qui se passe |
|---|---|---|---|
| A1 | Création de la source | `apps/api/clearsoc_api/routers/sources.py` → `packages/connectors/clearsoc_connectors/github.py` → `insert_github_source` | Le jeton GitHub est **chiffré** (`packages/shared/clearsoc_shared/crypto.py`, `CredentialCipher`) et stocké. L'API ne rappelle jamais GitHub. |
| A2 | Planification | `apps/agents/clearsoc_agents/poller.py` → `Poller.tick` → `Poller.poll_source` | Toutes les sources à interroger sont listées ; un verrou Redis (`SourceLock`) évite que deux pollers lisent la même source. |
| A3 | Chargement du connecteur | `packages/connectors/clearsoc_connectors/registry.py` → `load_connector` | Sous RLS de l'organisation : déchiffre les credentials, lit le **sel de l'organisation** (`entity_salt`), construit un `GithubConnector`. |
| A4 | Synchronisation | `packages/connectors/clearsoc_connectors/base.py` → `BaseConnector.poll` → `_sync` | Boucle sur les pages ; le curseur est enregistré **après** l'ingestion de chaque page (au pire on relit une page). |
| A5 | Appel HTTP borné | `github.py` → `GithubConnector.fetch_page` → `_feed_page` → `_get` | Un seul hôte (`api.github.com`, test `_allowed`), pas de redirection, réponse limitée à 8 Mo. Le jeton n'est ajouté qu'**après** la vérification de l'hôte. |
| A6 | **Empreinte** | `github.py` → `raw_record` → `packages/shared/clearsoc_shared/fingerprint.py` → `protect_credential` | La valeur complète du secret est lue **une seule fois**. On en tire : un masque `AKIA••••MPLE` (affichage) et une empreinte `hmac-sha256:…` (HMAC salé, pour corréler). La valeur complète n'est ni stockée ni loguée. |
| A7 | Traduction en OCSF | `github.py` → `GithubConnector.normalize` → `normalize_record` → `_secret` | Produit un `OcsfEvent` : `finding.types = ["secret-exposed"]`, sévérité critique si la clé est active, `credential_uid` (masque) et `credential_fingerprint`. |
| A8 | **La porte unique** | `packages/connectors/clearsoc_connectors/base.py` → `BaseConnector._ingest` → `packages/connectors/clearsoc_connectors/ingest.py` → `ingest` | Vérifie les bornes (`check_raw_payload`), ramène une heure future à l'heure de réception (`clamp_future`), écrit `raw_events` **sous RLS** (`tenant_session`), puis publie. L'organisation vient de la source en base, **jamais** du contenu reçu. |
| A9 | File Redis | `packages/queue/clearsoc_queue/streams.py` → `publish` | Un message `{organisation, raw_event_id}` sur le flux `raw_events`. **Jamais de contenu**, seulement des identifiants. Si Redis est en panne, l'événement reste en base et `python -m clearsoc_queue.replay` le republie. |
| A10 | Consommation | `streams.py` → `Consumer.run` → `_handle` → `_run_handler` ; `apps/agents/clearsoc_agents/base.py` → `BaseAgent.handle` | Marqueur « déjà traité », verrou par message, nouvel essai sur erreur passagère, lettre morte après trop d'échecs. Un message n'est traité qu'une fois (idempotence). |
| A11 | **Triage** | `apps/agents/clearsoc_agents/triage.py` → `TriageAgent.process` | Relit l'événement sous RLS (`_load`), calcule les signaux (compteur d'échecs de connexion, sans objet ici), puis classe. |
| A12 | **Règles** | `apps/agents/clearsoc_agents/rules.py` → `classify` | Parcourt `RULES` dans l'ordre de priorité. `secret_exposed` correspond → **R-SECRET-EXPOSED**, critique. Le pays n'entre jamais dans une règle (test `test_country_never_decides.py`). |
| A13 | Alerte | `triage.py` → `_emit` → `dedupe_hash` | Calcule l'empreinte de dédoublonnage (organisation, source, classe, activité, IP, ressource, tranche de 5 min) et insère l'alerte (`ON CONFLICT DO NOTHING`). Un doublon ne crée rien. |
| A14 | Relais | `triage.py` → `TriageAgent.process` → `publish` | Un message `{…, alert_id}` sur le flux `alerts_classified`. |

### Phase B — L'Analyst crée l'incident (quelques secondes plus tard)

| # | Étape | Fichier → fonction | Ce qui se passe |
|---|---|---|---|
| B1 | **Analyst** | `apps/agents/clearsoc_agents/analyst.py` → `AnalystAgent.process` → `analyze` | Tout se fait dans **une transaction** sous RLS. Un verrou d'organisation (`_lock_organization`) évite deux analyses simultanées. |
| B2 | Position | `analyst.py` → `_localize` → `apps/agents/clearsoc_agents/attacks.py` → `localize_event` | Pays et coordonnées pour l'affichage seulement. Source réelle : base locale DB-IP (`geoip.py`). Source de démo : la position fournie par le scénario. |
| B3 | Entités | `apps/agents/clearsoc_agents/correlation.py` → `entities_of` | Extrait ce qui peut relier des alertes : IP, ressource, **empreinte de credential**. |
| B4 | Corrélation | `correlation.py` → `find_correlated_incident` | Cherche un incident **non résolu** de la même organisation qui partage une entité, dans une fenêtre de 15 min (`CORRELATION_WINDOW`). Aucun pour l'instant. |
| B5 | Création | `analyst.py` → `_create` | Numéro d'incident par verrou de ligne (`allocate_incident_number`, jamais `max()+1`), puis insertion de l'incident, de son lien à l'alerte, de la chronologie, des entités. |
| B6 | **Texte** | `_create` → `apps/agents/clearsoc_agents/llm/template.py` → `TemplateProvider.render` → `llm/templates/__init__.py` → `render_text` → `choose` → `llm/templates/exposed_secret.py` → `render` | Le gabarit `exposed_secret` s'applique car la règle principale est R-SECRET-EXPOSED. Il écrit le titre, le résumé, les raisons et le playbook. Si un gabarit échoue, repli sur `generic`, puis `minimal` : un incident se crée **toujours**. |
| B7 | **Journal** | `analyst.py` → `_insert_activity` | Ligne `created` dans `incident_activity`. Un **trigger** SQL (`incident_activity_before_insert`, migration `0002_activity_journal.py`) ajoute le numéro de séquence et le hachage chaîné : chaque ligne contient le hachage de la précédente. |
| B8 | Attaque pour la carte | `analyst.py` → `_record_attack` | Si l'événement a une IP publique et une gravité suffisante, une ligne `attacks` (point sur la carte). |
| B9 | **Notification** | `analyst.py` → `_notify` → `packages/queue/clearsoc_queue/notifications.py` → `notify` | Ajoute `{type: "incident.created", entity_id}` au journal Redis `notifications:<organisation>` (plafonné). Aucun contenu métier dedans. |
| B10 | **SSE** | `apps/api/clearsoc_api/routers/dashboard.py` → `stream` → `apps/api/clearsoc_api/services/sse.py` → `events` | Le navigateur est déjà connecté. `events` lit le journal Redis **de son organisation seulement** (la clé est construite à partir de l'organisation de la session), traduit l'identifiant en identifiant public (`inc-1000`) et envoie la trame. Max 5 connexions par utilisateur ; battement de cœur toutes les 15 s ; reprise par `Last-Event-ID`. |
| B11 | **Front** | `apps/web/src/lib/realtime/live.tsx` → `RealtimeProvider` → `apps/web/src/lib/realtime/stream.ts` → `createStream` ; puis `useLive` | Le navigateur reçoit `{type, id}`, regroupe les messages (150 ms), puis **relit** par l'API (`apps/web/src/lib/api/loaders.ts`, via `api` de `browser.ts`). Les écrans `Dashboard.tsx`, `IncidentsPage.tsx`, `AttackMap.tsx` se mettent à jour. |

> Au premier affichage d'une page, c'est le serveur Next qui lit l'API : `apps/web/src/lib/api/server.ts` (`serverGet`), appelé par `apps/web/src/lib/api/server-data.ts`.

### Phase C — AWS : l'usage de la clé, et la corrélation (03:47)

| # | Étape | Fichier → fonction | Ce qui se passe |
|---|---|---|---|
| C1 | Connecteur AWS | `packages/connectors/clearsoc_connectors/aws.py` → `AwsConnector.fetch_page` → `_guardduty_page` | Lecture de GuardDuty par SDK. Points d'entrée **officiels seulement**, région en liste blanche (`packages/shared/clearsoc_shared/regions.py`), proxys de l'environnement ignorés. |
| C2 | **Même empreinte** | `aws.py` → `raw_record` → `_protect_key` → `protect_credential` | L'identifiant de clé reçoit **le même calcul**, avec **le même sel d'organisation** → la même empreinte que côté GitHub. C'est ce qui permet de relier les deux sources. |
| C3 | Traduction | `aws.py` → `normalize_record` → `_guardduty` → `_credential` | `OcsfEvent` : sévérité haute (4), `actor.credential_fingerprint`, `src_endpoint.ip`. |
| C4 | `ingest()` puis file | Comme A8–A10 | Même porte, même flux `raw_events`. |
| C5 | Triage et règles | `rules.py` → `classify` | Aucune règle de secret ici ; **R-SOURCE-HIGH** (la source juge l'événement « High » ou plus) → critique. |
| C6 | Analyst : corrélation | `analyst.py` → `analyze` → `correlation.py` → `find_correlated_incident` | L'entité `credential` porte la même empreinte que celle de l'incident existant, et l'événement est dans la fenêtre → **cet incident est trouvé** (et verrouillé `FOR UPDATE`). |
| C7 | Rattachement | `analyst.py` → `_attach` | `alert_count` passe à 2, une ligne de chronologie est ajoutée, la sévérité monte seulement si elle est plus haute (ici déjà critique). |
| C8 | **Texte recalculé** | `_attach` → `_incident_alerts` → `build_context` → `render` → `_apply_text` | Le texte est régénéré à partir de **toutes** les alertes. `exposed_secret.py` détecte l'usage de la clé : le titre devient « … exposée … puis utilisée » et l'impact dit de la **révoquer**. |
| C9 | Journal et notification | `_notify` | `incident.updated` (la notification part sauf si c'est la réémission d'un même finding sans hausse de gravité). Même chaîne SSE → front qu'en B9–B11. |

**Résultat** : un incident `inc-1000`, critique, 2 alertes, 2 sources, texte complet (voir `docs/phase1/preview-textes.md`, section `exposed-key`).

### Et quand l'utilisateur agit ?

`apps/api/clearsoc_api/routers/incidents.py` → `apps/api/clearsoc_api/services/realtime.py` → `mutation` (ouvre la transaction) → `apps/api/clearsoc_api/services/journal.py` → `record` (écrit le journal **dans la même transaction**) → après validation seulement, `publish` envoie la notification. Une mutation annulée ne prévient personne.

### Variante démo : le webhook

`scripts/simulate.py` (`plan`, `_signature`) → `POST /api/v1/ingest/webhook/<id>` → `apps/api/clearsoc_api/routers/webhook.py` → `receive_webhook` → `WebhookReceiver` : limite de débit → type de contenu → taille → **signature HMAC** (`hmac.compare_digest`) → **anti-rejeu** → JSON strict → `protect_payload` (`packages/connectors/clearsoc_connectors/credential_guard.py`, qui calcule l'empreinte **dans la base** avec le sel que l'API ne lit jamais) → `ingest()`. Ensuite : A9 et suivants, à l'identique.

---

## 4. Contrôles de sécurité → fichiers → tests

> Les noms de tests sont ceux des fonctions. Pour en lancer un : `uv run pytest <fichier> -k <nom>` (Docker doit tourner pour les tests `docker`).

| Contrôle | Ce qu'il garantit | Fichier(s) | Test(s) qui le prouvent |
|---|---|---|---|
| **RLS** (isolation par organisation) | Une requête ne voit que son organisation, même sans `WHERE`. Sans organisation fixée : zéro ligne. | `packages/db/clearsoc_db/migrations/versions/0003_tenant_isolation.py` ; `packages/db/clearsoc_db/tenancy.py` (`tenant_session`) | `packages/db/tests/test_isolation.py` : `test_row_level_security_is_enabled_and_forced`, `test_reads_only_its_own_organization`, `test_cannot_update_another_organization`, `test_cannot_insert_into_another_organization`, `test_without_organization_nothing_is_visible`, `test_organization_does_not_leak_through_the_connection_pool` ; `apps/agents/tests/triage/test_isolation.py` ; `apps/api/tests/isolation/test_idor.py` (`test_every_route_has_an_isolation_case`, `test_other_organization_id_gives_a_uniform_404`) |
| **Rôles de base** | L'API et les agents ont chacun **seulement** les droits de leur processus. Aucun n'est superuser ni ne contourne la RLS. | `packages/db/clearsoc_db/roles.py` ; `packages/db/clearsoc_db/migrations/versions/0008_role_split.py` ; `apps/agents/clearsoc_agents/runner.py` (`require_role` au démarrage) | `packages/db/tests/test_roles.py` : `test_each_role_has_exactly_the_privileges_of_its_process`, `test_login_roles_are_not_privileged`, `test_api_cannot_list_the_sources_of_every_organization`, `test_api_cannot_read_the_credential_salt`, `test_processes_refuse_to_start_with_the_other_role` ; `packages/db/tests/test_poller_lookup.py` ; `packages/db/tests/test_webhook_lookup.py` |
| **Webhook : HMAC et anti-rejeu** | Seul qui connaît le secret de la source peut envoyer. Fenêtre de ±5 min. Une signature déjà vue est refusée. Toutes les erreurs de signature renvoient la **même** réponse. | `apps/api/clearsoc_api/routers/webhook.py` ; `packages/connectors/clearsoc_connectors/webhook.py` (génération et lecture du secret) | `apps/api/tests/security/test_webhook.py` : `test_signature_covers_the_timestamp`, `test_timestamp_window_is_five_minutes_either_way`, `test_every_rejection_is_byte_for_byte_identical`, `test_replayed_request_is_rejected`, `test_replay_key_is_never_written_for_an_invalid_signature`, `test_secret_has_at_least_32_random_bytes`, `test_no_secret_signature_or_body_in_logs_or_errors` ; `apps/api/tests/security/test_webhook_timing.py` (marqueur `timing`) |
| **Limites de débit** | Fenêtre glissante dans Redis (script Lua atomique). Webhook : 300/min par IP et 120/min par source, **avant** de lire le corps. Connexion : 30/min par IP. Utilisateur : 600 lectures et 120 écritures/min. | `apps/api/clearsoc_api/security/ratelimit.py` ; `apps/api/clearsoc_api/security/settings.py` (`ApiLimits`, `auth_ip_limit`) ; `apps/api/clearsoc_api/routers/webhook.py` (`WebhookSettings`) ; `apps/api/clearsoc_api/deps.py` (`auth_rate_limit`, `user_rate_limit`) | `test_webhook.py` : `test_rate_limit_per_ip`, `test_rate_limit_per_source`, `test_rate_limit_applies_before_reading_the_body`, `test_rate_limit_keys_always_expire` ; `apps/api/tests/security/test_auth.py` : `test_auth_routes_are_rate_limited_per_ip` ; `apps/api/tests/security/test_inputs.py` : `test_requests_are_rate_limited_per_user`, `test_writes_have_their_own_tighter_limit` |
| **IP du client (edge)** | L'IP vue par l'API est celle du pair réel. nginx **remplace** `X-Forwarded-For` ; l'API lit la N-ième adresse depuis la droite (`TRUSTED_PROXY_HOPS=1`). En cas de doute : l'IP du pair. | `apps/api/clearsoc_api/security/clientip.py` (`client_ip`) ; `apps/edge/nginx.conf` ; `compose.yml` | `apps/api/tests/security/test_proxy.py` : `test_forged_header_does_not_bypass_the_rate_limit`, `test_forged_header_does_not_bypass_the_ip_lockout`, `test_missing_or_malformed_header_falls_back_to_the_peer` ; `tests/deploy/test_edge.py` : `test_every_proxied_location_overwrites_x_forwarded_for`, `test_the_client_value_is_never_appended` ; `tests/deploy/test_stack.py` : `test_a_forged_forwarded_for_bypasses_no_rate_limit` (marqueur `stack`) |
| **Authentification** | Mots de passe **argon2id** (paramètres OWASP, jamais tronqués). Jeton d'accès 15 min. Jeton de refresh opaque **rotatif** : le rejouer révoque toute la famille. Verrouillage progressif par e-mail saisi et par IP. Même réponse et même coût pour e-mail inconnu ou mauvais mot de passe. Cookies `__Host-`, `HttpOnly`. | `apps/api/clearsoc_api/security/passwords.py` ; `security/tokens.py` ; `security/lockout.py` ; `security/cookies.py` ; `apps/api/clearsoc_api/services/sessions.py` ; `apps/api/clearsoc_api/services/auth_journal.py` ; `apps/api/clearsoc_api/routers/auth.py` | `apps/api/tests/security/test_auth.py` : `test_password_is_hashed_with_argon2id_at_least_owasp`, `test_unknown_user_and_wrong_password_get_the_same_response`, `test_account_is_locked_after_repeated_failures`, `test_lock_is_progressive_then_expires`, `test_access_token_lives_15_minutes`, `test_forged_access_tokens_are_refused`, `test_replayed_refresh_revokes_the_whole_family`, `test_login_sets_hardened_cookies` ; `apps/api/tests/security/test_auth_timing.py` (marqueur `timing`) |
| **CSRF** | Une mutation exige : l'en-tête `X-CSRF-Token`, le cookie, et le jeton attendu pour **sa** session (HMAC). Plus un contrôle d'`Origin` obligatoire. CORS limité à l'origine du front. | `apps/api/clearsoc_api/security/csrf.py` ; `security/middleware.py` (`OriginCheck`) ; `apps/api/clearsoc_api/deps.py` (`CsrfPrincipal`) ; côté front `apps/web/src/lib/api/csrf.ts`, `client.ts` | `test_auth.py` : `test_mutations_require_the_csrf_token_of_the_session`, `test_mutations_require_the_front_origin`, `test_cors_allows_only_the_front_origin`, `test_reads_do_not_need_csrf` ; `apps/web/tests/security/client.test.ts` |
| **CSP et XSS** | CSP stricte avec **nonce** neuf à chaque requête, `frame-ancestors 'none'`. Aucun HTML injecté (`react/no-danger` en erreur). Les textes de l'API sont rendus comme du texte. Côté serveur : valeurs bornées, caractères invisibles retirés. | `apps/web/src/proxy.ts` ; `apps/web/eslint.config.mjs` ; `apps/agents/clearsoc_agents/text.py` (`bounded`) | `apps/web/tests/security/proxy.test.ts` (« CSP stricte : nonce… », « un nonce neuf à chaque requête ») ; `apps/web/tests/security/xss.test.ts` + `hostile.ts` ; `apps/web/tests/architecture.test.ts` ; `e2e/stack/security.spec.ts` (valeurs hostiles sur toutes les pages) ; `apps/agents/tests/triage/test_hostile_data.py` (`test_invisible_and_bidi_characters_are_removed`) |
| **Empreintes et masquage des secrets** | Une clé n'existe nulle part en entier : masque 4+4 pour l'affichage, empreinte HMAC **salée par organisation** pour corréler. Un client ne peut pas fournir sa propre empreinte. Les motifs de secrets connus sont masqués partout. | `packages/shared/clearsoc_shared/fingerprint.py` ; `packages/shared/clearsoc_shared/redact.py` ; `packages/connectors/clearsoc_connectors/credential_guard.py` ; `packages/connectors/clearsoc_connectors/sanitize.py` ; `apps/agents/clearsoc_agents/llm/masking.py` | `packages/shared/tests/test_fingerprint.py` (`test_the_same_key_in_two_organizations_has_two_unrelated_fingerprints`, `test_two_keys_with_the_same_mask_have_different_fingerprints`) ; `packages/shared/tests/test_redact.py` ; `packages/db/tests/test_credential_fingerprint.py` ; `apps/api/tests/test_webhook_credentials.py` (`test_a_forged_fingerprint_is_never_stored`, `test_the_full_value_is_stored_nowhere`, `test_the_full_value_is_not_in_the_logs_either`) ; `apps/agents/tests/analyst/test_credential_correlation.py` ; `apps/agents/tests/templates/test_masking.py` |
| **SSRF des connecteurs** | Un connecteur n'appelle qu'**un hôte fixe** : `api.github.com` (HTTPS, sans redirection, l'en-tête `Link` jamais suivi) ou les points d'entrée officiels AWS (région en liste blanche). Aucun point d'entrée ni proxy lu dans l'environnement. L'API n'appelle jamais de source. | `packages/connectors/clearsoc_connectors/github.py` (`_allowed`, `_get`) ; `packages/connectors/clearsoc_connectors/aws.py` (`_boto_clients`) ; `packages/shared/clearsoc_shared/regions.py` | `packages/connectors/tests/test_github_api.py` : `test_a_url_outside_the_allowlist_is_refused_before_any_request`, `test_redirects_are_never_followed`, `test_a_hostile_link_header_is_never_followed` ; `packages/connectors/tests/test_aws_api.py` : `test_region_allowlist_is_the_commercial_partition`, `test_clients_use_the_official_endpoint_even_if_the_environment_says_otherwise`, `test_a_client_pointing_elsewhere_is_refused`, `test_proxy_variables_are_ignored_like_for_github` ; `packages/connectors/tests/test_architecture.py` |
| **Journal chaîné** | `incident_activity` est en ajout seulement : un trigger refuse `UPDATE`, `DELETE` et `TRUNCATE`. Chaque ligne contient le hachage de la précédente : modifier ou supprimer casse la chaîne, et `verify_activity_journal` la localise. Les métadonnées passent par une liste blanche et refusent tout ce qui ressemble à un secret. | `packages/db/clearsoc_db/migrations/versions/0002_activity_journal.py` ; `packages/db/clearsoc_db/audit.py` ; `apps/api/clearsoc_api/services/journal.py` | `packages/db/tests/test_activity_journal.py` : `test_application_cannot_update_or_delete`, `test_truncate_is_refused`, `test_verification_localizes_a_modified_row`, `test_verification_localizes_a_deleted_row`, `test_concurrent_writes_do_not_fork_the_chain` ; `apps/api/tests/test_journal_transactions.py` ; `packages/db/tests/test_organization_activity.py` ; `test_auth.py::test_auth_journal_is_append_only_for_the_api` |
| **Actions en liste blanche** | Le front n'envoie jamais une commande, seulement un identifiant pris dans une liste fermée (3 actions) et des paramètres validés par un schéma strict par action. La cible doit appartenir à l'incident. Rien n'est exécuté. | `apps/api/clearsoc_api/services/actions.py` (`ACTIONS`, `prepare_action`) ; `apps/api/clearsoc_api/routers/incidents.py` | `apps/api/tests/security/test_actions.py` : `test_registry_is_a_closed_whitelist`, `test_unknown_action_is_a_clean_422`, `test_block_ip_refuses_non_public_or_malformed_addresses`, `test_target_outside_the_incident_is_refused`, `test_journal_failure_means_no_prepared_answer` |
| **Docker** | Un seul port publié (`127.0.0.1:3000`). Réseaux `data` et `app` internes ; seuls edge et agents sortent. Conteneurs sans root, sans capacité Linux, système de fichiers en lecture seule. Chaque conteneur ne reçoit que **ses** variables ; seul `migrate` a l'URL d'administration. Images épinglées par version **et** digest. | `compose.yml` ; `apps/api/Dockerfile`, `apps/agents/Dockerfile`, `apps/web/Dockerfile`, `apps/edge/Dockerfile` ; `apps/edge/nginx.conf` ; `scripts/init_env.py` | `tests/deploy/test_compose.py` : `test_only_the_entry_point_publishes_a_port_on_loopback`, `test_each_sensitive_variable_reaches_only_its_containers`, `test_every_container_is_unprivileged`, `test_demo_mode_never_outside_the_demo_profile`, `test_postgres_never_logs_query_parameters` ; `tests/deploy/test_images.py` : `test_base_images_are_pinned_by_version_and_digest`, `test_no_secret_in_an_image` ; `tests/deploy/test_init_env.py` ; `tests/deploy/test_stack.py` (marqueur `stack`) |

**Garde-fous « structurels »** (ils vérifient le code lui-même) :
`apps/agents/tests/test_architecture.py`, `packages/connectors/tests/test_architecture.py` (seul `ingest()` écrit `raw_events` et publie sur le flux), `apps/web/tests/architecture.test.ts`, `apps/api/tests/isolation/test_idor.py` (une route sans cas d'isolation fait échouer la suite), `apps/api/tests/contract/test_contract.py` (chaque route a un contrat).

---

## 5. Les 10 fichiers à lire en premier, dans l'ordre

| # | Fichier | Ce qu'il t'apprend |
|---|---|---|
| 1 | `docs/phase1/etat.md` | Où en est le projet, les décisions qui comptent, les pièges connus. Le sommaire de tout. |
| 2 | `compose.yml` | Les conteneurs, les réseaux, qui reçoit quel secret. La carte physique du produit. |
| 3 | `packages/shared/clearsoc_shared/ocsf.py` | Le format commun des événements et ses **bornes**. Tout le pipeline parle ce langage. |
| 4 | `packages/connectors/clearsoc_connectors/ingest.py` | La porte unique. Court, très commenté : écrire en base, puis publier. |
| 5 | `packages/db/clearsoc_db/tenancy.py` puis `migrations/versions/0003_tenant_isolation.py` | Comment l'isolation par organisation fonctionne **dans la base**. La question d'entretien numéro 1. |
| 6 | `apps/agents/clearsoc_agents/rules.py` | Les 7 règles et leur priorité. Court et lisible : le « cerveau » du tri. |
| 7 | `apps/agents/clearsoc_agents/triage.py` | De l'événement à l'alerte : compteur, classification, déduplication. |
| 8 | `apps/agents/clearsoc_agents/analyst.py` (avec `correlation.py`) | De l'alerte à l'incident : corrélation, création, rattachement, texte, journal, notification. |
| 9 | `apps/api/clearsoc_api/routers/webhook.py` | La surface la plus exposée : les 7 étapes de défense, de la moins chère à la plus chère. |
| 10 | `apps/web/src/proxy.ts` puis `apps/web/src/lib/realtime/live.tsx` | La sécurité du front (CSP à nonce) et comment l'écran se met à jour tout seul. |

Si tu as encore une heure : `packages/shared/clearsoc_shared/fingerprint.py` (empreintes), `apps/api/clearsoc_api/services/journal.py` (journal atomique), `packages/queue/clearsoc_queue/streams.py` (file fiable).

---

## 6. Lancer, tester, déboguer

Toutes les commandes sont pour **PowerShell**, à la racine du dépôt (`C:\Users\maxim\clearsoc`).

### Lancer

```powershell
uv sync                                    # installe les dépendances Python
uv run python scripts/init_env.py          # UNE fois : crée .env avec tous les secrets
docker compose up -d --build              # démarre la stack : http://localhost:3000
docker compose ps                          # état des conteneurs (« healthy » partout)
```

- Ouvre **`http://localhost:3000`** et **pas** `127.0.0.1` : l'API compare l'en-tête `Origin` à `APP_ORIGIN`.
- Crée un compte sur `/register`.
- Arrêter : `docker compose down`. **Attention** : `docker compose down -v` **efface les données**.

**Avec la démo** (compte `demo@clearsoc.example`, scénario `night` ; ≈ 4 min 30) :

```powershell
docker compose --profile demo up -d --build
docker compose logs -f simulate            # « Terminé » quand tout est envoyé
Select-String CLEARSOC_DEMO_PASSWORD .env  # affiche le mot de passe de démo
```

### Rejouer un scénario

```powershell
# Rejouer la démo (efface les données de démo, puis rejoue)
docker compose --profile demo run --rm simulate

# Jouer un autre scénario, par exemple exposed-key
docker compose --profile demo run --rm simulate python -m scripts.simulate exposed-key --anchor last-night --reset
```

- Scénarios disponibles : `night`, `quiet`, `exposed-key`, `ssh-bruteforce`, `mass-download`, `cve-critical` (et `hostile` pour les tests).
- `--reset` supprime **seulement** les données de démo. Sans lui, le simulateur refuse de rejouer s'il existe déjà des incidents.
- `--speed N` accélère (défaut 3 600). Le simulateur respecte les limites de débit : il attend sur un 429.

**Voir les textes sans rien démarrer** (pas de Docker, pas de base) :

```powershell
uv run python -m scripts.preview_texts     # texte de chaque incident de chaque scénario
```

### Tester

```powershell
uv run pytest                              # toute la suite Python (Docker doit tourner)
uv run pytest apps/agents/tests/rules      # un dossier
uv run pytest packages/db/tests/test_isolation.py -x -s    # un fichier ; -x = stop au 1er échec ; -s = affiche les print
uv run pytest -k webhook --lf              # par mot-clé ; --lf = rejouer les échecs précédents
uv run pytest -m timing                    # mesures de temps (exclues par défaut)
uv run pytest tests/deploy                 # configuration Docker (sans lancer la stack)
uv run pytest tests/deploy/test_stack.py -m stack -s       # démarre TOUTE la stack (≈ 10 min)

uv run ruff check .                        # style
uv run ruff format --check .
uv run mypy                                # types stricts

cd apps\web
npm test                                   # Vitest (front)
npm run typecheck
npm run lint
cd ..\..

cd e2e
npm run stack                              # e2e Playwright sur la vraie stack Docker (≈ 12 min)
cd ..
```

> **Piège** : la suite par défaut exclut `timing`, `live_*` et `stack` (réglage `-m` dans `pyproject.toml`). Écrire `-m "not docker"` **remplace** ce réglage au lieu de s'y ajouter : les tests `timing` et `live_*` non marqués `docker` seraient alors sélectionnés. Pour exclure Docker **et** garder le reste de l'exclusion : `-m "not docker and not timing and not live_github and not live_aws and not stack"`.

### Où regarder les logs

| Quoi | Commande |
|---|---|
| Agents (Triage, Analyst, poller) | `docker compose logs -f agents` |
| API | `docker compose logs -f api` (en démo : `api-demo`) |
| Front (Next) | `docker compose logs -f web` |
| Entrée nginx (accès, IP vue) | `docker compose logs -f edge` |
| Migrations | `docker compose logs migrate` |
| Les 100 dernières lignes d'un service | `docker compose logs --tail 100 agents` |

Règles de lecture :

- Les logs **ne contiennent jamais** de secret, de corps de requête ni de message d'exception : seulement le **type** de l'erreur (`erreur=OperationalError`).
- PostgreSQL ne journalise ni requêtes ni paramètres (volontaire).
- Une ligne `Job … en échec, relance dans N s` = un agent a planté et se relance seul.

### Regarder l'état d'un événement

```powershell
# Les flux Redis : taille de la file, des lettres mortes
docker compose exec redis sh -c 'redis-cli -a "$REDIS_PASSWORD" XLEN raw_events'
docker compose exec redis sh -c 'redis-cli -a "$REDIS_PASSWORD" XLEN raw_events:dead'
docker compose exec redis sh -c 'redis-cli -a "$REDIS_PASSWORD" XLEN alerts_classified:dead'

# La base (en superuser du conteneur : voit TOUTES les organisations)
docker compose exec postgres psql -U clearsoc -d clearsoc -c "select number, severity, title, alert_count from incidents order by number"

# Vérifier la chaîne du journal d'une organisation (aucune ligne renvoyée = intègre)
docker compose exec postgres psql -U clearsoc -d clearsoc -c "select * from verify_activity_journal('<uuid-organisation>')"
```

Republier des événements qui n'ont pas été traités (par organisation) :

```powershell
uv run python -m clearsoc_queue.replay --organization-id <uuid> --since 2026-11-06T00:00:00Z --dry-run
```

### Quand ça ne marche pas

| Symptôme | Cause probable |
|---|---|
| Connexion refusée sur `127.0.0.1:3000` | Utilise `localhost`, pas `127.0.0.1` (contrôle d'`Origin`). |
| Un test `docker` **échoue** (au lieu d'être ignoré) | Docker ne tourne pas. C'est voulu : un test d'isolation sauté ne doit pas passer pour réussi. |
| `429` en rafale depuis l'hôte | Limite de 30 connexions/min par IP : tous les navigateurs de l'hôte ont la même adresse vue par l'API. |
| `docker pull` en erreur 429 | Limite de Docker Hub sans compte : `docker login`. |
| `next build` s'arrête une fois sur deux | Avis de sécurité transitoire de Next : relancer. |
| Test golden en échec après une modif de texte | Normal : `uv run pytest apps/agents/tests/templates/test_golden.py --snapshot-update`, **relire le diff**, puis relancer. |
| Test du contrat en échec après une modif de `types.ts` | Régénérer `apps/api/tests/contract/api-schema.json` (la commande est en tête de `apps/api/tests/contract/test_contract.py`), puis mettre à jour `api-schema.sha256`. |

---

## 7. Exercices pour apprendre en modifiant

> Ne sont **pas** réalisés. Pour chacun : fais la modification, lance les tests listés, **lis les échecs** (ils t'apprennent où la valeur est utilisée), puis corrige-les. Annule avec `git restore .` quand tu as fini.

### Exercice 1 — Changer le seuil du brute force *(simple)*

**But** : déclencher l'alerte « brute force » à plus de **5** échecs en 5 minutes, au lieu de plus de 10.

- **Toucher** : `apps/agents/clearsoc_agents/rules.py` — la constante `BRUTEFORCE_THRESHOLD` (10 → 5). Les textes et les règles la **réutilisent** (`llm/templates/ssh_bruteforce.py`, `public_exposure.py`, `_common.py`) : pas besoin de les modifier.
- **À comprendre** : « plus de 10 » signifie 11 et plus (`>` et non `>=`). La valeur écrite en dur dans des **tests** et des **commentaires** ne suit pas toute seule.
- **Tests à faire passer** :
  - `apps/agents/tests/rules/test_r_bruteforce.py` (le test `assert BRUTEFORCE_THRESHOLD == 10` et `test_limit_ten_is_not_more_than_ten` doivent être adaptés) ;
  - `apps/agents/tests/rules/test_r_bruteforce_success.py` ;
  - `apps/agents/tests/triage/test_bruteforce.py` et `test_bruteforce_success.py` ;
  - `apps/agents/tests/templates/test_golden.py` (le texte contient « 10 échecs » : `--snapshot-update` puis relire le diff) ;
  - `apps/api/tests/test_simulator_e2e.py` (scénario complet).
- **Bonus** : mets aussi à jour les commentaires « plus de 10 » dans `rules.py` et le tableau de `docs/connector-template.md`.

### Exercice 2 — Verrouiller le compte plus vite *(simple)*

**But** : verrouiller un e-mail après **3** échecs de connexion au lieu de 5.

- **Toucher** : `apps/api/clearsoc_api/security/settings.py` — `LockoutPolicy.email_threshold` (5 → 3).
- **À comprendre** : le verrouillage est **progressif** (60 s, puis plus long, plafonné à 15 min) et suit l'**e-mail saisi**, même inexistant (sinon on révélerait quels comptes existent). Il existe aussi un verrouillage par IP (`ip_threshold`).
- **Tests à faire passer** : `apps/api/tests/security/test_auth.py` — `test_account_is_locked_after_repeated_failures`, `test_unknown_email_is_locked_exactly_like_a_real_account`, `test_lock_follows_the_email_across_ips`, `test_lock_is_progressive_then_expires`, `test_successful_login_resets_the_email_counter`.

### Exercice 3 — Ajouter une raison dans un texte d'incident *(moyen)*

**But** : dans l'explication « pourquoi cet incident est critique » d'un secret exposé, ajouter si la source a vérifié la clé : « La source indique que la clé est toujours active. »

- **Toucher** :
  - `apps/agents/clearsoc_agents/llm/templates/_common.py` — la raison de `R_SECRET_EXPOSED` (la fonction qui construit une raison par règle, bloc `if rule_id == R_SECRET_EXPOSED:`). Le fait `validity` existe déjà dans les faits (`llm/templates/_facts.py`) et `exposed_secret.py` s'en sert ;
  - éventuellement `llm/templates/_fr.py` pour un accord (« actif / active »).
- **À comprendre** : chaque raison doit avoir un **fondement** (une règle ou un fait réel) ; un test le vérifie. Les textes ne contiennent que des faits présents dans l'événement.
- **Tests à faire passer** :
  - `apps/agents/tests/templates/test_golden.py` (`--snapshot-update`, relire le diff ; l'aperçu se voit aussi avec `uv run python -m scripts.preview_texts`) ;
  - `apps/agents/tests/templates/test_properties.py`, `test_fr.py`, `test_scenarios.py`, `test_schema.py` ;
  - `apps/agents/tests/test_scenarios_pipeline.py`.
- **Piège** : le texte ne change que quand une alerte est **rattachée ou créée** ; il n'est pas régénéré tout seul.

### Exercice 4 — Ajouter une règle simple *(moyen+)*

**But** : une nouvelle règle **R-RECON** : un finding de type `recon` (déjà dans `FindingType`) avec une sévérité source « Medium » ou plus donne une alerte **warning**.

- **Toucher** :
  - `apps/agents/clearsoc_agents/rules.py` : écrire la fonction `recon(event, signals)` (modèle : `public_exposure`), la constante `R_RECON = "R-RECON"`, et l'ajouter à la liste `RULES` **à la bonne place** (l'ordre est la priorité) ;
  - `packages/shared/clearsoc_shared/ocsf.py` : `FindingType.RECON` existe déjà, rien à ajouter ;
  - `docs/connector-template.md` : la ligne du tableau des règles.
- **À comprendre** : une règle est une **fonction pure** (événement + signaux → vrai/faux). La première règle qui correspond fixe la sévérité ; toutes celles qui correspondent sont gardées comme raisons. Une règle qui n'a pas de raison dans `_common.py` ne casse rien (la raison est simplement absente).
- **Tests à faire passer** :
  - `apps/agents/tests/rules/test_priority.py` (`test_priority_order_is_the_one_decided` liste l'ordre exact : à mettre à jour) ;
  - `apps/agents/tests/rules/test_severity_property.py` (la règle gagnante n'est jamais moins grave qu'une autre déclenchée) ;
  - `apps/agents/tests/rules/test_country_never_decides.py` (ta règle ne doit pas lire le pays) ;
  - **à écrire** : `apps/agents/tests/rules/test_r_recon.py`, sur le modèle de `test_r_public_exposure.py` (cas positif, négatif, limites) ;
  - puis `uv run pytest apps/agents` en entier.
- **Bonus** : regarder si `apps/agents/clearsoc_agents/attacks.py` (`attack_type`) place déjà ce type sur la carte.

### Exercice 5 — Ajouter une action de réponse *(complexe)*

**But** : une 4e action en liste blanche, `ACTION_REVOKE_SECRET_SCANNING_ALERT` (par exemple : « marquer l'alerte de secret comme révoquée »), préparée et journalisée, **non exécutée**.

- **Toucher** :
  - `apps/api/clearsoc_api/services/actions.py` : un schéma de paramètres strict (modèle : `ClosePublicAccessParams`, avec `target()`), une classe `actionId` (modèle : `ClosePublicAccess`), l'ajouter à l'union `ActionRequest` et au registre `ACTIONS` (avec la phrase d'aperçu) ;
  - `apps/web/src/lib/types.ts` : `ApiResponseActionId` (le contrat que l'API doit respecter) ;
  - **régénérer le schéma du contrat** : commande en tête de `apps/api/tests/contract/test_contract.py`, puis recopier l'empreinte de `types.ts` dans `apps/api/tests/contract/api-schema.sha256` ;
  - facultatif : `apps/web/src/components/incident/ResponseActions.tsx` pour afficher le bouton.
- **À comprendre** : trois barrières successives — union discriminée (identifiant inconnu → 422), schéma strict par action (champ en trop → 422), cible **appartenant à l'incident** (sinon `target_not_in_incident`). Puis le journal est écrit **dans la même transaction** que la réponse.
- **Tests à faire passer** :
  - `apps/api/tests/security/test_actions.py` : `test_registry_is_a_closed_whitelist` (la liste attendue est écrite en dur : l'étendre), `test_each_action_has_its_own_strict_schema`, `test_valid_action_is_prepared_and_journaled` ;
  - `apps/api/tests/contract/test_contract.py` ;
  - `apps/api/tests/isolation/test_idor.py` (la route est la même, mais lance-le) ;
  - `apps/api/tests/test_journal_transactions.py` ;
  - `npm test` dans `apps/web` (le front lit les types).
- **Question d'entretien à préparer** : pourquoi ne pas simplement laisser le front envoyer la commande à exécuter ? (Réponse : une commande libre est une injection ; une liste fermée de gestes, avec des paramètres typés, se vérifie et se journalise.)
