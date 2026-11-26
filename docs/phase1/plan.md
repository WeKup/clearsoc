# ClearSOC — Phase 1 — Plan d'exécution

> Produit par le prompt 1/3 (lecture et plan). Aucun code n'a été écrit.
> Référence : `docs/phase1/phase1-spec.md` (voir I-1 : le fichier a été déplacé depuis `docs/phase1-spec.md`).
> Les décisions marquées **D-x** attendent ta réponse. Chacune a une recommandation : si tu réponds « OK pour toutes les recos », j'applique les recommandations et je les note dans `docs/phase1/decisions.md`.

---

## 0. Résumé en 10 lignes

1. Monorepo Python géré par **uv** (un seul lockfile) : `packages/shared`, `packages/db`, `packages/queue`, `packages/connectors`, plus `apps/api` et `apps/agents`.
2. PostgreSQL 16 + pgvector. **`organization_id` sur toutes les tables métier**, Row-Level Security et une couche d'accès unique qui fixe l'organisation par transaction.
3. Redis Streams pour `raw_events` et `alerts_classified`, avec consumer groups, reprise des messages en attente et une file des messages en échec (dead letter).
4. Une seule fonction `ingest()`, utilisée par les connecteurs, le webhook et le simulateur : elle écrit `raw_events`, puis publie. Le simulateur ne prend donc aucun raccourci.
5. Agents Triage et Analyst sans aucune logique propre à une source. Les règles vivent dans `rules.py` et chacune a son test.
6. Templates en français, un fichier par type d'incident. Ils sont couverts par des tests golden, des tests de propriétés (Hypothesis) et un test qui relie chaque raison à une règle.
7. Temps réel en **SSE**, via la même origine que le front (Next relaie vers l'API).
8. Front : changements limités au branchement, listés un par un. Une table `lib/services.ts` décrit les services.
9. **Bloquant avant tout le reste** : la version de Next.js installée a 25 avis de sécurité, dont des failles dans les `rewrites`, le mécanisme même qu'on veut utiliser comme proxy. Le correctif demande de passer à Next 16 (D-1).
10. Section 6 : 25 incohérences, 28 décisions à trancher, 12 risques. Les décisions les plus structurantes sont D-1, D-2, D-3, D-4, D-9, D-11 et D-12.

---

## 1. Arborescence cible

```
clearsoc/
├── CLAUDE.md · spec.md · README.md (nouveau : lancement, docker stats)
├── pyproject.toml               racine du workspace uv (membres ci-dessous), config ruff/mypy/pytest
├── uv.lock                      lockfile Python unique
├── .pre-commit-config.yaml      gitleaks, ruff, mypy, fin de ligne LF
├── .gitleaks.toml               règles + exceptions (IP RFC 5737, clés AWS d'exemple documentées)
├── .gitattributes               eol=lf (on développe sous Windows, les conteneurs sont Linux)
├── .gitignore                   + config/config.env, *.mmdb, .pytest_cache, playwright-report
│
├── config/
│   └── config.env.example       placeholders uniquement (« change-me »), commentés
│
├── docker/
│   ├── compose.yml              postgres, redis, migrate (one-shot), api, agents, web
│   └── README.md                commandes, mesures docker stats
│
├── packages/                    code Python partagé (paquets installables du workspace)
│   ├── shared/clearsoc_shared/
│   │   ├── ocsf.py              sous-ensemble OCSF (Pydantic) : OcsfEvent, Actor, Endpoint, Resource, Finding…
│   │   ├── enums.py             Severity, IncidentStatus, Service, AttackType… (miroir des types TS)
│   │   ├── settings.py          pydantic-settings : lecture et validation des variables d'env
│   │   ├── crypto.py            MultiFernet (chiffrement des credentials, rotation)
│   │   ├── logging.py           structlog + filtre de masquage (secrets, Authorization, cookies, bodies)
│   │   ├── geo.py               résolution IP → pays + coordonnées (base .mmdb locale, cache)
│   │   └── timeutil.py          UTC strict, format ISO « Z »
│   ├── db/clearsoc_db/
│   │   ├── models/              SQLAlchemy 2.0 (un fichier par agrégat)
│   │   ├── session.py           moteur async (asyncpg), sessions
│   │   ├── tenancy.py           LA couche d'accès : tenant_session(org_id) → SET LOCAL app.org_id
│   │   ├── repositories/        requêtes métier (incidents, sources, attacks, activity…)
│   │   └── alembic/             migrations (pgvector, tables, RLS, trigger append-only)
│   ├── queue/clearsoc_queue/
│   │   ├── streams.py           publish / subscribe (consumer group, ack, XAUTOCLAIM, dead letter)
│   │   └── notifications.py     notifications:{org_id} → SSE
│   └── connectors/clearsoc_connectors/   (écart D-20 : la spec dit apps/api/services/ingestion/)
│       ├── base.py              BaseConnector, REQUIRED_PERMISSIONS, retry/backoff, rate limit, statut
│       ├── ingest.py            ingest(source, raw, normalized) : écriture raw_events + publication
│       ├── registry.py          service → classe de connecteur (alimente GET /connectors)
│       ├── github.py · aws.py · webhook.py · gcp.py (stub)
│       └── tests/fixtures/      réponses d'API enregistrées (GitHub, GuardDuty), aucun appel réseau en test
│
├── apps/
│   ├── api/clearsoc_api/
│   │   ├── main.py              app FastAPI, middlewares (en-têtes de sécurité, CORS, taille de body)
│   │   ├── deps.py              current_user, current_org, tenant_session, csrf
│   │   ├── security/            passwords (argon2id), tokens (JWT + refresh rotatif), csrf, ratelimit, lockout
│   │   ├── schemas/             contrats JSON exposés au front (camelCase, miroir exact des types TS)
│   │   ├── routers/             auth, me, dashboard, incidents, sources, attacks, search, team,
│   │   │                        connectors, ingest (webhook), stream (SSE ; la spec l'appelle ws.py)
│   │   ├── services/            dashboard (calcul des métriques), search, activity
│   │   ├── Dockerfile
│   │   └── tests/               security/ (webhook, auth), isolation/ (IDOR), contract/, unit/
│   ├── agents/clearsoc_agents/
│   │   ├── base.py              BaseAgent
│   │   ├── rules.py             règles R-… (fonctions pures sur OcsfEvent)
│   │   ├── triage.py · analyst.py · correlation.py
│   │   ├── veille.py · response.py · briefing.py   (stubs)
│   │   ├── poller.py            planifie poll()/backfill() des connecteurs (écart D-20)
│   │   ├── maintenance.py       purge raw_events > 7 j
│   │   ├── runner.py            lance tout en asyncio, arrêt propre (SIGTERM)
│   │   ├── llm/
│   │   │   ├── base.py          LLMProvider, IncidentContext, IncidentText (Pydantic strict)
│   │   │   ├── select.py        choix du provider + fallback + circuit breaker
│   │   │   ├── masking.py       IP_1, KEY_1… et réinjection
│   │   │   ├── template.py      provider par défaut
│   │   │   ├── gemini.py        (prompt 3, dernière étape) · anthropic.py (stub)
│   │   │   └── templates/
│   │   │       ├── _fr.py       pluriels, élisions, nombres « 12 000 », dates UTC, troncature « … »
│   │   │       ├── _variants.py choix déterministe d'une formulation (hash de l'id)
│   │   │       └── ssh_bruteforce.py · exposed_secret.py · mass_download.py · vuln_critical.py ·
│   │   │           suspicious_login.py · generic.py
│   │   ├── Dockerfile
│   │   └── tests/               rules/, triage/, analyst/, templates/ (golden + propriétés)
│   └── web/                     (existant) + lib/api.ts, lib/services.ts, lib/stream.ts,
│                                app/login/page.tsx, middleware.ts (proxy.ts si Next 16), Dockerfile
│
├── scripts/
│   ├── __init__.py
│   ├── scenarios/               scénarios du simulateur (données OCSF), partagés avec preview_texts
│   ├── seed_demo.py             python -m scripts.seed_demo
│   └── preview_texts.py         python -m scripts.preview_texts
│
├── e2e/                         Playwright : un parcours de bout en bout
└── docs/
    ├── phase1-spec.md           (déplacé dans docs/phase1/, cf. I-1)
    ├── connector-template.md
    └── phase1/ plan.md · decisions.md
```

**Ce qui vit où, en une phrase par bloc**
- `packages/` contient tout ce qui sert à plusieurs processus. L'API et les agents ne s'importent jamais l'un l'autre. Ils dépendent tous les deux des paquets.
- `apps/api` est sans état métier long : il ne fait pas de polling, n'appelle pas de LLM et ne tient pas de tâche de fond. Il lit, écrit, valide et diffuse.
- `apps/agents` regroupe tous les travaux de fond : Triage, Analyst, polling des connecteurs, purge et génération LLM asynchrone.
- `scripts/` contient les outils lancés à la main. Ils sont copiés dans l'image `agents`, pour tourner dans le réseau Docker (D-19).

---

## 2. Choix techniques laissés ouverts par la spec

| Sujet | Choix | Pourquoi |
|---|---|---|
| Version de Python | 3.12 | Version stable la plus répandue dans les images slim, et toutes les dépendances visées la supportent. |
| Gestion des paquets Python | **uv workspace** (un `uv.lock` à la racine) | Le lockfile est exigé par la spec. Le workspace permet de partager `packages/*` entre `api` et `agents` sans copier de code ni publier de paquet. uv est aussi très rapide sous Windows comme dans Docker. |
| Structure des paquets partagés | 4 paquets installables (`clearsoc_shared`, `clearsoc_db`, `clearsoc_queue`, `clearsoc_connectors`) | Les frontières sont explicites : un agent ne peut pas importer une route de l'API par accident. Chaque image n'installe que ce dont elle a besoin. |
| Framework API | FastAPI + Pydantic v2 | Imposé par la spec. Pydantic sert à la fois de validation stricte et de contrat. |
| ORM / accès DB | SQLAlchemy 2.0 **async** + asyncpg | La spec impose SQLAlchemy. Le mode async est cohérent avec FastAPI et les agents asyncio. |
| Migrations | Alembic. Tables en autogénération **relue à la main**, RLS, triggers et extension en `op.execute` explicite. Exécution par un service `migrate` one-shot dans compose. | L'autogénération ne connaît ni RLS ni triggers. Ne pas migrer au démarrage de l'API évite les courses si l'API est lancée en plusieurs exemplaires. |
| Identifiants | UUID interne en clé primaire + `public_id` (`inc-4821`) unique **par organisation** | L'URL reste stable et lisible, sans exposer de compteur global entre clients (D-5). |
| Temps réel | **SSE** (`sse-starlette`) | Le flux ne va que dans un sens (serveur → navigateur). L'EventSource envoie les cookies de la même origine tout seul et se reconnecte avec `Last-Event-ID`. Il passe par le proxy Next sans gestion d'upgrade. Les WebSocket n'apporteraient rien ici, et Next a justement un avis SSRF sur les upgrades WebSocket. |
| Diffusion temps réel | Un canal Redis pub/sub par organisation (`notifications:{org_id}`) | L'isolation tient à la structure, sans dépendre d'un filtre qu'on pourrait oublier. |
| Hachage de mot de passe | argon2id (`argon2-cffi`) | Recommandation OWASP actuelle. |
| JWT | PyJWT, HS256, 15 min. Refresh token opaque (256 bits), stocké haché (SHA-256), rotation avec détection de réutilisation par famille | Simple et standard. Le refresh opaque est révocable en base, contrairement à un JWT. |
| Rate limiting | Petit module maison : fenêtre glissante dans Redis (script Lua atomique) | Il faut des clés composites (source + IP, email + IP) et un verrouillage progressif. Une librairie générique comme slowapi s'y prête mal. Le module tiendra en environ 60 lignes et sera testé. |
| Client HTTP (GitHub) | httpx async, hôtes en liste blanche | Le timeout est maîtrisé et le transport est mockable avec respx. La liste blanche est une parade SSRF. |
| AWS | boto3, exécuté via `asyncio.to_thread`. Tests avec le `Stubber` de botocore | boto3 est imposé par la spec. Le Stubber est l'outil officiel et ne fait aucun appel réseau. aioboto3 ajouterait une dépendance fragile. |
| Géolocalisation | Base `.mmdb` locale via `maxminddb`. **DB-IP Lite** par défaut, GeoLite2 en option (D-15) | Gratuit, hors ligne et sans compte. Les IP des clients ne partent pas vers un tiers. |
| Logs | structlog en JSON, filtre de masquage centralisé | Une seule règle s'applique à toutes les sorties. Par défaut, rien de sensible n'est écrit. |
| Tests Python | pytest, pytest-asyncio, **Hypothesis** (propriétés), **syrupy** (golden), **testcontainers** (vrais Postgres+pgvector et Redis) | La RLS, les triggers et les streams ne se testent pas avec des mocks. Il faut le vrai moteur, et testcontainers en lance un jetable par session de tests. |
| Qualité Python | ruff (lint + format), mypy `--strict` | Pendant de « TypeScript strict » côté Python. |
| Tests front | `tsc` + `next build`, plus **Playwright** pour un parcours e2e | La spec ne demande pas de tests unitaires front. Un seul parcours e2e réel vaut plus que des mocks. |
| Sécurité de la chaîne | gitleaks (pre-commit), `pip-audit`, `npm audit` (commande `audit` documentée, échoue si une vuln ≥ high) | Exigés par la spec. Ils sont lancés à la main ou en pre-push, puisqu'il n'y a pas de CI distante pour l'instant. |
| Purge des raw_events | Tâche Python périodique dans le runner des agents | L'image `pgvector/pgvector` n'inclut pas pg_cron. |
| Planification du polling | Boucle asyncio dans les agents : une tâche par source active, intervalle par connecteur, verrou Redis par source | Pas de dépendance supplémentaire (Celery, APScheduler). Le verrou évite deux polls simultanés. |
| Lancement sous Windows | Commandes documentées en `uv run …` et `docker compose …` (pas de Makefile) | `make` n'est pas installé par défaut sous Windows. |

---

## 3. Découpage en étapes

Règle commune : à la fin de chaque étape, je m'arrête, j'explique, je donne les commandes de test et j'attends ton feu vert. Pour le webhook et l'isolation, **les tests de sécurité sont écrits et vus en échec avant le code** : je te montre leur échec, puis leur passage.

### Prompt 2 — Cœur

| # | Étape | Ce qui est produit | Comment tu testes | Dépend de |
|---|---|---|---|---|
| 2.1 | **Vulnérabilités npm** | Analyse avis par avis. Montée de Next (D-1) et adaptation minimale (`params` async, `middleware` → `proxy` en v16, React 19). Aucun changement visuel. | `npm audit` → 0 high/critical. `npm run typecheck`, `npm run build`. Tour manuel des 6 écrans (je fournis une checklist), comparaison visuelle avant/après. | — |
| 2.2 | **Outillage** | Workspace uv, ruff, mypy, pytest + testcontainers, pre-commit (gitleaks, ruff, eol), `.gitattributes`, `.gitignore` corrigé (I-14), `config/config.env.example`, squelettes des 4 paquets et des 2 apps, commande `audit`. | `uv sync` · `uv run pytest` (vert, vide) · `uv run pre-commit run --all-files` · test : un faux secret AWS dans un fichier temporaire est bien bloqué par gitleaks. | — |
| 2.3 | **Base de données et isolation** | Modèles, migration initiale (pgvector, toutes les tables, `organization_id` partout, index, RLS, trigger append-only avec chaînage de hash, D-23), `tenancy.py`, rôles Postgres (`app`, `maintenance`). **Tests d'isolation écrits avant le code.** | `uv run pytest packages/db` : upgrade/downgrade, RLS (une session de l'org A ne voit rien de B, même avec un `WHERE` oublié), UPDATE/DELETE refusés sur `incident_activity`, chaîne de hash vérifiable. | 2.2 |
| 2.4 | **OCSF et file Redis** | `ocsf.py` (sous-ensemble + bornes de taille), `streams.py` (publish, consumer group, ack, reprise des messages orphelins avec XAUTOCLAIM, dead letter après N échecs, MAXLEN), `notifications.py`. | Tests : un message non acquitté est repris par un autre consumer. Un message toxique part en dead letter au lieu de bloquer le flux. Un event OCSF invalide ou trop gros est rejeté. | 2.2 |
| 2.5 | **Socle connecteurs et webhook** | **Tests de sécurité du webhook d'abord** (les 10 cas de la spec + JSON non-objet + doublon d'en-tête). Ensuite `BaseConnector`, `ingest()`, registre, `webhook.py` (mapping), endpoint `/ingest/webhook/{source_id}`, génération, affichage unique et rotation du secret. Premier jet de `docs/connector-template.md`. | `uv run pytest apps/api/tests/security/test_webhook.py`. Script `curl` documenté qui signe un vrai appel. Mesure : l'écart de temps de réponse entre « source inconnue » et « mauvaise signature » est sous un seuil défini. | 2.3, 2.4 |
| 2.6 | **Agents** | `BaseAgent` (consumer group, retry avec backoff, ack, dead letter), `rules.py` (règles + priorité, D-2), `triage.py` (dédup D-3, compteur brute force), `analyst.py` + `correlation.py` (fenêtre de 15 min, même organisation), création des incidents (timeline, trigger, `origin`), attaques (D-16), stubs, `poller.py`, `maintenance.py`, `runner.py`. | Un test par règle (cas positif, négatif, limite). Triage : doublons, compteur 10/5 min. Analyst : deux alertes de sources différentes avec la même IP donnent un seul incident, deux organisations ne fusionnent jamais. Test d'architecture : aucun fichier d'agent ne contient `github`, `aws` ni `gcp`. | 2.4, 2.5 |
| 2.7 | **`LLMProvider` et templates** | `IncidentText` strict, provider `template`, les 6 templates, `_fr.py`, variantes déterministes, sélection, fallback, circuit breaker, masquage (utilisé plus tard par Gemini, testé dès maintenant), stub `anthropic.py`, `scripts/scenarios/` (données), `preview_texts`. | `python -m scripts.preview_texts` : tu relis tous les textes d'un coup. Tests golden (instantanés à valider par toi). Tests de propriétés (motifs interdits, pluriels 0/1/n, longueurs, aucun secret en clair). Test raison ↔ règle. Fallback : un faux provider qui lève une 429 ouvre le disjoncteur. | 2.6 |
| 2.8 | **API** | Auth complète (register, login, refresh, logout, CSRF, verrouillage progressif), toutes les routes, schémas camelCase, calcul du dashboard depuis `incident_activity`, recherche (FTS `french` + `unaccent`), journal d'activité dans la même transaction, SSE, en-têtes de sécurité, CORS. **Tests IDOR écrits avant les routes.** | Swagger sur `127.0.0.1:8000/docs` (dev). `uv run pytest apps/api`. Tests de contrat : chaque réponse est validée contre un schéma JSON généré depuis les types TS du front (D-8). Tests IDOR sur chaque route, y compris `/search` et `/stream`. | 2.3, 2.6, 2.7 |

**Pourquoi l'API vient en dernier alors que le webhook arrive en 2.5** : l'étape 2.5 crée seulement le squelette FastAPI nécessaire au webhook, sans authentification utilisateur, puisque le webhook n'en a pas. En 2.5, les sources sont créées par des fixtures de test, et l'auth complète arrive en 2.8.

### Prompt 3 — Intégration

| # | Étape | Ce qui est produit | Comment tu testes | Dépend de |
|---|---|---|---|---|
| 3.1 | **Connecteur GitHub** | Alertes Dependabot, alertes secret scanning, audit log si l'organisation y a accès (D-12). Normalisation OCSF de 5 types d'events minimum. `REQUIRED_PERMISSIONS`. Backfill reprenable (curseur en base). `validate_permissions`. | Tests sur réponses enregistrées (respx). Test facultatif avec ton `GITHUB_TOKEN` : `uv run pytest -m live_github`. | 2.5, 2.6 |
| 3.2 | **Connecteur AWS** | GuardDuty `ListFindings`/`GetFindings`, région, backfill 90 j, normalisation, `REQUIRED_PERMISSIONS` + politique IAM JSON prête à coller, `validate_permissions` (D-11). Version finale de `docs/connector-template.md`. | Tests avec le Stubber de botocore. Test facultatif `-m live_aws`. | 2.5, 2.6 |
| 3.3 | **Géolocalisation** | `geo.py` (mmdb, cache LRU, IP privées ou réservées marquées « non géolocalisable »), téléchargement de la base au build de l'image, branchement dans la création des attaques. | Tests sur une mini-base `.mmdb` de test. Une IP privée ne produit jamais d'attaque sur la carte. Une IP déjà géolocalisée par l'event (simulateur) n'est pas re-résolue. | 2.6 |
| 3.4 | **Simulateur** | `seed_demo.py` : scénarios `night`, `quiet`, `ssh-bruteforce`, `exposed-key`, `mass-download`, `cve-critical`. Options `--seed`, `--speed`, `--reset`. Source démo `is_demo`. Le simulateur passe par `ingest()`. | `docker compose exec agents python -m scripts.seed_demo --scenario night --seed 42`, puis vérification en SQL et via l'API. Lancé deux fois avec le même seed, il donne des textes identiques. `--reset` ne touche aucune source réelle (test). | 2.7, 2.8, 3.3 |
| 3.5 | **Branchement du front** | `lib/api.ts`, `lib/services.ts` (table unique), `/login`, middleware/proxy (redirection + refresh silencieux), `page.tsx` dynamiques, changements de composants listés en D-9, `AiSummary` (titre selon `textSource`), SSE, `rewrites`. | `npm run dev` + stack Docker : comparaison visuelle avec la démo, écran par écran. Actions persistées après un rechargement. Une nouvelle alerte du simulateur apparaît sans rechargement. | 2.8, 3.4 |
| 3.6 | **Docker** | Dockerfiles multi-étapes non-root (slim), `compose.yml` (aucun port Postgres/Redis publié, `requirepass`, healthchecks, service `migrate`), README avec les chiffres de `docker stats`. | `docker compose -f docker/compose.yml up --build` : tout passe à « healthy ». `docker compose ps` montre que seuls 3000 et 8000 sont publiés, sur 127.0.0.1. | 3.5 |
| 3.7 | **Test de bout en bout** | Playwright : register → seed `night` → widget « 2 critiques / 5 » → détail → Acknowledge → la ligne `acknowledged` est dans `/activity` → `quiet` → « Nuit calme ». | `npx playwright test` sur la stack Docker. | 3.6 |
| 3.8 | **Provider Gemini** | `gemini.py` (modèle lu dans `GEMINI_MODEL`, vérifié dans la doc officielle au moment de l'écrire), masquage, garde-fous, `GEMINI_TIER=free` limité aux sources `is_demo`, mise à jour asynchrone de l'incident et événement SSE `incident.updated`. | Sans clé : rien ne change (test). Avec clé : « Résumé IA » apparaît sur les incidents démo. Une source réelle reste en `template` en mode free (test). Une réponse invalide simulée retombe sur `template`. | 2.7, 3.5 |

---

## 4. Modèle de menace (une page)

Hypothèse : tout ce qui entre est hostile, y compris le contenu des logs. Actifs à protéger : credentials des sources clientes (le plus précieux), données d'incidents de chaque organisation, intégrité du journal d'audit, disponibilité du pipeline.

| Surface | Menaces | Parades prévues |
|---|---|---|
| **Webhook** `/ingest/webhook/{id}` (public, sans JWT) | Faux events, rejeu, énumération des sources, saturation (DoS), JSON piégé (profondeur, taille), injection dans le texte | HMAC-SHA256 sur `timestamp.body` avec `compare_digest`. Fenêtre de ±5 min et signatures vues mémorisées 10 min dans Redis (`SET NX`). Réponse 401 unique et temps comparable : on calcule toujours un HMAC, avec un secret factice si la source est inconnue. Body limité à 256 Ko **avant** lecture complète (streaming), profondeur et nombre de clés bornés, `Content-Type` strict. Rate limit par source et par IP. Body jamais loggé. Secret ≥ 32 octets, chiffré, affiché une seule fois, rotation possible. |
| **Auth / sessions** | Brute force et credential stuffing, vol de session, CSRF, fixation, énumération des comptes | argon2id. Verrouillage progressif par email et par IP. Message identique pour un email inconnu et un mauvais mot de passe, temps égalisé (hachage factice). JWT 15 min dans un cookie `__Host-` httpOnly + Secure. Refresh opaque haché, rotatif, avec détection de réutilisation qui révoque toute la famille. CSRF par double soumission + contrôle d'`Origin` sur toute méthode qui modifie (D-10). Nouveaux tokens à chaque login. |
| **API REST** | IDOR entre organisations, injection SQL, mass assignment, fuite d'information par `/search` ou `/stream`, pagination abusive | Organisation imposée par `tenancy.py` **et** par la RLS Postgres (double barrière). `public_id` par organisation, et un id d'une autre organisation renvoie 404, jamais 403. Uniquement des requêtes paramétrées via SQLAlchemy. Schémas d'entrée Pydantic avec `extra="forbid"`. `limit` plafonné, curseur opaque validé. Canal SSE par organisation. En-têtes : CSP stricte, `frame-ancestors 'none'`, `nosniff`, `Referrer-Policy`. CORS limité à l'origine du front. |
| **Données de logs hostiles** | XSS dans l'UI, injection de prompt vers le LLM, injection de structure dans les templates, SSRF via une URL de log, déni de service par une valeur énorme | React échappe tout et il n'y a aucun `dangerouslySetInnerHTML` (vérifié : aucun aujourd'hui, et le test d'architecture le garde). Liens limités à `http(s)`. Côté templates, les valeurs sont insérées comme texte, bornées et tronquées avec « … ». Le LLM reçoit les logs dans un bloc JSON délimité, ne dispose d'aucun outil, et sa sortie est validée par un schéma strict. Sévérité et statut ne viennent jamais du LLM. Aucun appel sortant vers une URL lue dans un log, et les connecteurs n'appellent que les hôtes de leur liste blanche. Bornes de taille dans `ocsf.py`. |
| **Secrets** | Fuite via logs, réponses API, repo ou image Docker. Clé de chiffrement compromise | MultiFernet avec une clé en variable d'env, et une procédure de rotation documentée et testée (re-chiffrement). Credentials jamais présents dans un schéma de réponse : le test de contrat le vérifie. Filtre de masquage dans les logs. gitleaks en pre-commit. `config/config.env` ignoré par git (I-14). Aucun secret au moment du build Docker. |
| **Credentials des clients** (ce qu'on lit chez eux) | Credentials trop puissants, perte de confiance | `REQUIRED_PERMISSIONS` public via `GET /connectors`. `validate_permissions` refuse une credential qui a des droits d'écriture *détectables*. Limite honnête : voir R-3. Politique IAM et scopes GitHub fournis prêts à copier. |
| **Conteneurs / réseau** | Accès direct à Postgres/Redis, élévation dans un conteneur, dépendance compromise | Aucun port Postgres ou Redis publié, `requirepass` obligatoire. Utilisateur non-root, images slim, système de fichiers en lecture seule quand c'est possible, `cap_drop: ALL`. Ports 3000 et 8000 liés à 127.0.0.1. Lockfiles, `pip-audit`, `npm audit`. Le rôle Postgres de l'application n'est ni superuser ni propriétaire des tables, sinon la RLS ne s'applique pas. |
| **Journal d'audit** | Effacement ou altération des traces | Trigger qui refuse UPDATE et DELETE. Chaînage de hash par organisation (D-23). Seul le rôle `maintenance` peut purger, dans des cas listés (D-22). |
| **Proxy Next.js** | Smuggling et SSRF dans les `rewrites` (avis actifs sur Next 14), cache poisoning du middleware | Montée de version (D-1). Destination de rewrite fixe, lue dans l'env, jamais construite à partir de la requête. `Cache-Control: no-store` sur les réponses authentifiées. |
| **LLM (optionnel)** | Fuite de données vers un tiers, coût, dépendance | Désactivé par défaut. Masquage IP, emails et clés avant envoi. En niveau free, uniquement pour `is_demo`. Disjoncteur sur 429. Le pipeline ne l'attend jamais. |

---

## 5. Plan de tests

| Étape | Tests | Focus |
|---|---|---|
| 2.1 | `npm audit`, `tsc`, `next build`, checklist visuelle | Aucune régression visuelle |
| 2.2 | gitleaks bloque un faux secret ; `uv run pytest` vert | Outillage fiable |
| 2.3 | Migration upgrade/downgrade ; **RLS** (lecture et écriture inter-organisations impossibles même avec une requête brute) ; trigger append-only ; chaîne de hash ; purge par le rôle `maintenance` seulement | **Isolation** |
| 2.4 | Round-trip publish/consume ; reprise après crash d'un consumer ; dead letter ; MAXLEN ; OCSF invalide ou trop gros rejeté | Robustesse |
| 2.5 | **Les 10 cas de sécurité du webhook, écrits en premier** + JSON non-objet, en-têtes dupliqués, encodage non UTF-8, mapping vers un champ absent ; équivalence de temps entre 401 ; rotation du secret (l'ancien est refusé) | **Sécurité** |
| 2.6 | Un fichier de test par règle ; priorité des règles ; dédup (y compris : même IP dans deux organisations = deux alertes) ; corrélation (multi-sources, fenêtre de 15 min, jamais entre organisations) ; un seul trigger par timeline ; test d'architecture (aucun nom de source dans les agents) | Logique métier, isolation |
| 2.7 | **Golden** par scénario (syrupy, relus par toi) ; **propriétés** Hypothesis : aucun `None`/`null`/`undefined`/`{`/`}`/`[]`, ni double espace (y compris insécable), ni phrase vide, ni secret en clair (regex AKIA, ghp_, npm_, etc.), longueurs respectées, pluriels 0/1/n, élisions (« de l'IP », « d'AWS ») ; **raison ↔ règle déclenchée** ; même id → même texte, ids différents → variantes ; champ requis manquant → `generic` ; fallback et disjoncteur | **Qualité des templates** |
| 2.8 | **IDOR** sur chaque route (paramétré : chaque route × chaque verbe × ressource d'une autre organisation → 404) ; `/search` et `/stream` sans fuite ; auth (verrouillage, message identique, réutilisation d'un refresh → révocation de la famille, CSRF absent → 403) ; **contrats** (réponse validée contre les types TS) ; journal d'activité écrit dans la même transaction (rollback = aucune ligne) ; calcul des métriques du dashboard sur des données fixées | **Sécurité, isolation, contrat** |
| 3.1–3.2 | Fixtures enregistrées (≥ 5 types d'events par connecteur) ; normalisation ; backfill interrompu puis repris sans doublon ; `validate_permissions` refuse un jeton en écriture (simulé) ; hôtes hors liste blanche refusés | Connecteurs |
| 3.3 | Résolution, IP privée ou réservée, cache | Géoloc |
| 3.4 | Seed reproductible ; `--reset` n'efface que le démo ; `night` donne 2/5, `quiet` donne « Nuit calme » | Simulateur |
| 3.5 | `tsc`, `build`, vérif visuelle ; actions persistées ; redirection `/login` | Branchement |
| 3.6 | Healthchecks ; ports publiés ; `docker stats` | Déploiement |
| 3.7 | Parcours Playwright complet | Bout en bout |
| 3.8 | Sans clé (inchangé) ; avec clé (Résumé IA) ; réponse invalide et 429 → template ; source réelle en mode free → template ; masquage réinjecté | Garde-fous LLM |

---

## 6. Ce qui cloche

### 6.1 Incohérences constatées

| # | Où | Constat | Ce que je propose |
|---|---|---|---|
| I-1 | Emplacement des docs | Le prompt cite `docs/phase1/phase1-spec.md`, mais le fichier est `docs/phase1-spec.md` (non suivi par git). La spec cite `docs/phase1/prompt-1-plan.md`, `prompt-2-core.md` et `prompt-3-integration.md`, qui n'existent pas. | D-26 |
| I-2 | Contrat `IncidentDetail` | La spec le veut **plat** (`...Incident`). Le front attend **imbriqué** (`IncidentDetailData = { incident, ...body }`). | D-8 |
| I-3 | Statut d'incident | Ni `Incident` ni `IncidentDetail` ne contiennent `status`. `IncidentHeader` part toujours de `"open"`. Sans ce champ, impossible d'afficher le vrai statut. | Ajouter `status` à `IncidentDetail` (D-8) |
| I-4 | `/dashboard` | La spec renvoie des **chaînes formatées** (`"18 min"`, `"2 / 3"`, `"+3 vs hier"`). `MetricCard` attend `value: number`, `unit`, `trend: { direction, label, tone }`. Les valeurs diffèrent aussi : la spec dit 12 incidents actifs et 18 min, le Dashboard 7 et 14 min. | D-7 |
| I-5 | Composants « à ne pas toucher » | `Dashboard`, `SettingsPage`, `SidebarContent` importent leurs données en dur et n'ont pas de props. `IncidentHeader` et `Playbook` n'ont pas d'état initial. `AttackMap` lit `DEMO_NOW` directement. `CommandPalette` filtre une liste locale. Les brancher **demande** de modifier ces composants, au-delà des deux exceptions prévues. | D-9 |
| I-6 | Règles de sévérité vs démo | Avec les règles de la spec : **inc-4809** (secret, dépôt privé) passerait en *critique* au lieu de *warning*. **inc-4811** (CVE-2023-4863, CVSS 8,8) ne déclenche pas R-VULN-CRITICAL (≥ 9) : il serait *info*, ou *critique* via R-SOURCE-HIGH si Dependabot l'a marqué « high ». **inc-4818** (bucket public) et **inc-4813** (pare-feu ouvert) ne correspondent à aucune règle et seraient *info*. **inc-4815** : la démo parle d'un seuil de 300 échecs en 10 min, la règle de 10 en 5 min. **inc-4819** (vuln + rafale) ne correspond à aucune règle unique. Le simulateur ne pourra donc pas « retrouver à peu près » la démo sur les sévérités. | D-2 |
| I-7 | Conflit entre règles | Une alerte Dependabot « critical » (CVSS ≥ 9) déclenche **à la fois** R-SOURCE-HIGH (→ critique) et R-VULN-CRITICAL (→ warning). La spec ne dit pas laquelle l'emporte. | D-2 |
| I-8 | Déduplication | Le hash (source_ip, event_type, timestamp/5 min) : **(a)** ne contient ni l'organisation ni la source, donc l'alerte d'un client peut être absorbée par celle d'un autre (fuite et perte de détection) ; **(b)** quand il n'y a pas d'IP (secret, CVE), tous les findings du même type sur 5 min fusionnent ; **(c)** combiné à l'index unique, il **empêche R-BRUTEFORCE**, qui doit compter plus de 10 échecs de la même IP sur la même fenêtre. | D-3 |
| I-9 | Multi-tenant | `organization_id` n'existe que sur `sources` et `incident_activity`. Il manque sur `raw_events`, `alerts`, `incidents`, `attacks`, `incident_timeline`, etc., donc ni la RLS ni une couche d'accès simple ne sont possibles. `users` n'a pas d'organisation, et rien ne relie un utilisateur à une organisation. Aucune table pour les invitations. | D-4 |
| I-10 | `Incident.source` | Un incident corrélé peut venir de plusieurs sources (inc-4821 : GitHub puis AWS), mais le contrat ne porte qu'**une** source et la table `incidents` n'a pas de `source_id`. | Source de l'événement déclencheur, colonne `trigger_source_id` (pas de question, sauf objection) |
| I-11 | Widget de nuit | « 23h → 8h » sans fuseau. La démo compte 5 warnings alors que 2 d'entre eux (22:30Z, 21:08Z) sont détectés avant 23h UTC. `safeSources = 2` est défini comme « sources sans anomalie », alors que la source AWS porte un incident critique. | D-6 |
| I-12 | Docker et chemins | `compose.yml` est dans `docker/` mais référence `./apps/api` (relatif à `docker/`, donc faux). Le contexte de build `apps/api` ne voit pas `packages/`. | D-21 |
| I-13 | Simulateur et ports | `python -m scripts.seed_demo` est présenté comme une commande hôte, alors que Postgres et Redis ne sont **pas** publiés sur l'hôte. Elle ne peut pas fonctionner telle quelle. | D-19 |
| I-14 | `.gitignore` | Il ignore `.env` et `*.env.local`, **mais pas `config/config.env`**, le fichier réel désigné par `env_file`. Un `git add .` commiterait les secrets. | Correction en 2.2 (pas de question) |
| I-15 | Rewrites et variables d'env | Les `rewrites` de `next.config.mjs` sont évalués **au build**. `API_INTERNAL_URL` passé en `environment:` au runtime ne sera pas pris en compte. | Passer la variable comme argument de build, ou utiliser un route handler proxy. Je tranche en 3.5 et le note. |
| I-16 | AddSourceModal et AWS | Le modal ne demande qu'**une** « Clé d'accès » + une région. Une authentification AWS par clé demande un *access key ID* **et** une *secret access key*. GCP : le placeholder est un email, alors qu'une clé de compte de service est un fichier JSON. | D-11, D-13 |
| I-17 | GCP proposé, non implémenté | Le modal propose GCP alors que le connecteur est un stub (`NotImplementedError`). | D-13 |
| I-18 | Webhook dans le modal | Créer une source webhook demande de saisir un mapping et d'**afficher le secret une seule fois**. Aucun écran ne le prévoit. | D-14 |
| I-19 | Attaques | La table `attacks` existe, mais aucun agent n'est chargé de la remplir. Le mapping alerte → type (brute-force, scan, ddos, api-abuse) et la position de la cible (`target.coords`) ne sont pas définis. | D-16 |
| I-20 | Palette de commandes | `ITEMS` contredit la démo (autres titres, IP `185.220.101.47`, CVE lodash, compte `123456789012`) et pointe vers `/incidents` au lieu du détail. | Résultats de `/search` avec lien vers `/incidents/{id}` (pas de question) |
| I-21 | Liste et pagination | `/incidents` est paginé par curseur, mais `IncidentsPage` affiche un **total** et filtre **côté client** : sur une page partielle, le filtre et le total seraient faux. | Réponse `{ items, nextCursor, total }`. Le front charge jusqu'à 200 items en Phase 1, en gardant son filtre client. Je le note. |
| I-22 | Purge et contraintes | `alerts.raw_event_id` est une FK vers `raw_events`, qui est purgé à 7 jours : la purge échouera, ou effacera des alertes en cascade. | FK `ON DELETE SET NULL` (pas de question) |
| I-23 | Reset démo et append-only | `--reset` doit supprimer les incidents de démo, mais le trigger interdit tout DELETE sur `incident_activity`. | D-22 |
| I-24 | `lastSyncAt` obligatoire | Une source qui vient d'être créée n'a jamais été synchronisée, alors que le type exige une chaîne. | Valeur `created_at` tant qu'il n'y a pas eu de synchro (pas de question) |
| I-25 | CLAUDE.md | « Écrans du projet » indique encore la phase 1 du design comme « EN COURS ». | Cosmétique, à mettre à jour quand tu veux |

### 6.2 Décisions à prendre (avec ma recommandation)

**D-1 — Next.js vulnérable (critique).** `npm audit` : `next@14.2.35` est concerné par 25 avis, dont *request smuggling dans les rewrites*, *SSRF dans les rewrites*, cache poisoning du middleware et plusieurs DoS RSC. La 2ᵉ vulnérabilité (haute) est `postcss`, embarqué par `next`. npm ne propose qu'un correctif : **Next 16** (changement majeur : React 19, `params` asynchrones, `middleware.ts` renommé `proxy.ts`). Or notre architecture repose justement sur les rewrites et le middleware.
→ **Reco** : étape 2.1 = vérifier pour chaque avis la plus petite version corrigée, puis monter à la dernière 16.x, dans un commit à part. L'impact attendu se limite aux `page.tsx` et à la config : les composants ne bougent pas, et je le vérifie. Il faudra mettre à jour `spec.md`, le skill design system et CLAUDE.md, qui mentionnent « Next 14 ». Alternative si tu refuses : rester en 14, sans rewrites (route handler proxy) et accepter les risques résiduels. Je la déconseille.

**D-2 — Règles de sévérité et priorité.**
→ **Reco** : les règles sont évaluées dans un ordre fixe, la première qui correspond l'emporte, et toutes celles qui ont matché sont gardées pour `reasoning`. Ordre : `R-SECRET-EXPOSED` > `R-VULN-CRITICAL` > `R-SOURCE-HIGH` > `R-BRUTEFORCE` > info. Les findings de **vulnérabilité sont exclus de R-SOURCE-HIGH**, sinon R-VULN-CRITICAL ne servirait jamais. J'ajoute deux règles pour couvrir la démo, à valider : `R-PUBLIC-EXPOSURE` (finding de configuration exposant une ressource à Internet → warning ; couvre inc-4818 et 4813) et `R-VULN-HIGH` (CVSS ≥ 7 et < 9 → warning ; inc-4811). Pour inc-4809 (secret dans un dépôt privé), je garde **critique** comme le veut la spec : c'est la démo qui avait tort de le minimiser. Dis-moi si tu préfères l'inverse (règle `R-SECRET-PRIVATE` → warning).

**D-3 — Déduplication.**
→ **Reco** : `dedupe_hash = H(organization_id, source_id, class_uid, activity, src_ip ou "-", resource.uid ou id d'origine, timestamp/5 min)`, avec un index unique sur `(organization_id, dedupe_hash)`. Le comptage de R-BRUTEFORCE se fait **avant** la dédup, sur les raw events, avec un compteur Redis à fenêtre glissante par `(org, ip)`. Une seule alerte « brute force » est créée par fenêtre, avec le compte exact.

**D-4 — Modèle multi-tenant.**
→ **Reco** : `organization_id NOT NULL` sur toutes les tables métier, RLS sur toutes. Table `memberships(user_id, organization_id, role)` avec les rôles `owner` / `member` (préparation de spec.md §9 ; pas d'UI). `register` crée l'utilisateur **et** son organisation. Table `invitations` (token haché, expiration). `sources.user_id` est gardé pour savoir « qui a ajouté », sans servir au contrôle d'accès.

**D-5 — Format des identifiants d'incident.**
→ **Reco** : séquence **par organisation**, à partir de 1000 (`inc-1000`, `inc-1001`…), avec un UUID interne en clé primaire. Une séquence globale révélerait à chaque client le volume d'incidents des autres.

**D-6 — Fenêtre de nuit.**
→ **Reco** : colonne `users.timezone` (défaut `Europe/Paris`). La fenêtre court de 23h à 8h, heure locale, de la dernière nuit écoulée. `critical` et `warning` = incidents **détectés pendant la fenêtre**, quel que soit leur statut actuel, pour que le résumé du matin reste stable dans la journée. `safeSources` = sources `online` ou `syncing` sans incident critique ni warning pendant la fenêtre. `period` est renvoyé formaté (« 23h → 8h »). Conséquence : le scénario `night` est construit pour donner 2/5 avec cette définition.

**D-7 — Contrat des métriques.**
→ **Reco** : l'API renvoie des **nombres bruts** (`activeIncidents: { value: 7, deltaVsYesterday: 3 }`, `avgResponseMinutes: { value: 14, deltaPctVsWeek: -22 }`, `sources: { connected: 2, total: 3 }`, `lastCritical: { at: ISO }`). Un petit adaptateur dans le `page.tsx` construit les props de `MetricCard`, avec la même mise en forme qu'aujourd'hui. Les règles de formatage restent côté front, comme `lib/format.ts`.

**D-8 — Forme de `IncidentDetail`.**
→ **Reco** : l'API suit la spec (forme plate) **et** ajoute `status`. `lib/api.ts` convertit vers `IncidentDetailData` : aucun composant ne change pour ça. Les types TS servent de référence pour les tests de contrat. Je génère un JSON Schema depuis les types TS avec `ts-json-schema-generator`, en dépendance de dev, et l'API est testée contre lui. Ainsi un écart casse un test plutôt que l'écran.

**D-9 — Modifications de composants au-delà des deux exceptions.** Liste exhaustive de ce qui me semble **nécessaire**, sans aucun changement visuel :
- `Dashboard` : reçoit `night`, `metrics` et `incidents` en props au lieu de les importer.
- `IncidentHeader` : props `status` (initial) et `onAction`. Bouton en `loading` pendant l'appel, retour à l'état précédent en cas d'erreur.
- `Playbook` : props `incidentId` et `initialDone`, `PUT` à chaque coche, retour arrière en cas d'erreur.
- `SettingsPage` : props `me` et `preferences`, `PUT` sur les interrupteurs. « Inviter » : voir D-18.
- `SidebarContent` : prop `user`, ou lecture via un petit contexte posé par le layout.
- `CommandPalette` : appel à `/search` avec debounce. Les « Actions » restent statiques. **Affichage toujours instantané.**
- `AttackMap` : prop `now` (heure serveur) au lieu de `DEMO_NOW`.
- `SourcesPage` / `AddSourceModal` : `POST /sources`, erreur serveur affichée dans le `Field`, services lus dans `lib/services.ts`.
- `IncidentDetail` : transmet `status` et `incidentId`.
- Les types `Incident`, `Source`, `Attack` et `PlaybookStep` sont aujourd'hui exportés depuis des composants ou depuis `lib/demo/`. Je les déplace dans `lib/types.ts`, en gardant des réexports pour ne rien casser.
→ **Reco** : tu valides cette liste. Chaque changement sera minimal et expliqué, avec les props inchangées sur tout le reste.

**D-10 — `SameSite=Strict`.** Avec Strict, tout lien ouvert depuis Slack, un e-mail ou un autre site (la vérification « c'était toi ? » de la phase 2, par exemple) arrive **sans cookie**. L'utilisateur atterrit sur `/login` alors qu'il est connecté.
→ **Reco** : `SameSite=Lax` pour les cookies d'accès, `Strict` pour le refresh (limité au chemin `/api/v1/auth/refresh`). CSRF par double soumission et contrôle d'`Origin` sur toutes les mutations. Lax bloque déjà l'envoi des cookies sur un POST venant d'un autre site. Le niveau de sécurité est équivalent et le parcours n'est pas cassé.

**D-11 — Credentials AWS.**
→ **Reco Phase 1** : utilisateur IAM dédié avec la politique en lecture seule que nous fournissons (`guardduty:List*/Get*`, `sts:GetCallerIdentity`, `iam:SimulatePrincipalPolicy` sur lui-même pour l'auto-vérification). Le modal demande *Access key ID*, *Secret access key* et *Région* : un champ de plus, défini dans `lib/services.ts`. Le schéma des credentials sera versionné pour accueillir plus tard le mode `AssumeRole` + external ID, le standard des SaaS, qui suppose que ClearSOC ait sa propre identité AWS, ce qui n'est pas le cas en local.

**D-12 — GitHub Audit Log.** L'API audit log d'organisation est **réservée à GitHub Enterprise Cloud**. La plupart des petites équipes (plans Free et Team) n'y ont pas accès.
→ **Reco** : le connecteur GitHub de Phase 1 couvre les **alertes secret scanning** et les **alertes Dependabot**, disponibles sur tous les plans selon les fonctionnalités activées, plus l'**audit log en option** quand l'API répond. Sinon, un message actionnable s'affiche, sans erreur bloquante. Les 5 types d'events : secret détecté, secret résolu ou révoqué, alerte Dependabot ouverte, alerte Dependabot corrigée ou ignorée, événement d'audit log (membre ajouté, visibilité d'un dépôt changée…).

**D-13 — GCP dans le modal.**
→ **Reco** : GCP reste visible mais **désactivé**, avec un badge « Bientôt », comme les entrées `soon` de la navigation. `POST /sources` avec `gcp` renvoie 422. La table `lib/services.ts` porte un champ `available`.

**D-14 — Création d'une source webhook.**
→ **Reco** : dans le modal, après le choix « Webhook », on saisit un nom et 4 champs de mapping (`time`, `severity`, `ip`, `message`), tous facultatifs, en notation pointée (`event.created_at`). Un écran final affiche l'URL et le secret en champs mono en lecture seule, avec un bouton « Copier » et la mention « Ce secret ne sera plus affiché ». Ces écrans n'utilisent que `Input`, `Button` et les tokens existants. C'est le seul ajout d'UI de la phase.

**D-15 — Géolocalisation.** GeoLite2 demande un compte MaxMind et une clé de licence, et sa licence interdit de l'embarquer dans une image distribuée. ip-api.com en gratuit fonctionne **en HTTP clair**, est **interdit en usage commercial** et enverrait les IP des clients à un tiers.
→ **Reco** : **DB-IP Lite** (format mmdb, licence CC BY 4.0, téléchargeable sans compte, attribution dans le README) par défaut. GeoLite2 si `MAXMIND_LICENSE_KEY` est fourni. **Pas d'ip-api.com**. Écart à la spec, à noter dans `decisions.md`.

**D-16 — Qui crée les attaques, et comment.**
→ **Reco** : l'Analyst crée une `attack` pour chaque alerte warning ou critique qui a une IP source publique (ou du bloc RFC 5737 pour les sources démo) et une classe OCSF correspondant à un type. Mapping : échecs d'authentification → `brute-force`, activité réseau de reconnaissance → `scan`, finding DDoS → `ddos`, abus d'API ou rafale d'appels → `api-abuse`. Les autres alertes ne vont pas sur la carte. `target` = nom de la source + coordonnées de sa région, via une table statique des régions AWS et GCP vers leurs villes. Pour un webhook, la région est un champ facultatif de la source.

**D-17 — Playbook par utilisateur.** La spec dit « par utilisateur ». Dans une équipe, deux personnes verront donc des cases différentes sur le même incident.
→ **Reco** : garder la spec (par utilisateur), puisque chaque coche est de toute façon tracée dans `incident_activity`. À rediscuter quand l'équipe sera réelle. C'est juste à confirmer.

**D-18 — Invitations sans e-mail.** Aucun service d'envoi d'e-mail n'est prévu (budget de 0 €).
→ **Reco** : `POST /team/invitations` crée un lien à usage unique (token haché, 7 jours), renvoyé **une seule fois** et affiché pour être copié. Pas d'envoi d'e-mail en Phase 1. Le bouton « Inviter un membre » ouvre un petit formulaire (e-mail), construit sur le modèle du modal.

**D-19 — Où tournent le simulateur et `preview_texts`.**
→ **Reco** : dans le conteneur `agents` (`docker compose exec agents python -m scripts.seed_demo …`), qui a accès au réseau interne. `preview_texts` n'a besoin ni de DB ni de Redis, puisqu'il appelle directement les templates. Il tourne donc **aussi sur l'hôte** (`uv run python -m scripts.preview_texts`).

**D-20 — Emplacement des connecteurs et du polling.** La spec les place dans `apps/api/services/ingestion/`. Mais le polling et le backfill sont des tâches de fond longues qui n'ont rien à faire dans le processus API, et les agents ne doivent pas importer l'API.
→ **Reco** : `packages/connectors/`. L'API l'importe pour le webhook, `GET /connectors` et la validation à la création. Le runner des agents l'importe pour `poll()` et `backfill()`.

**D-21 — Docker.**
→ **Reco** : `docker/compose.yml` avec `context: ..` et `dockerfile: apps/api/Dockerfile`, etc. Commande : `docker compose -f docker/compose.yml up`. Un `.env` local dans `docker/` fixe `COMPOSE_PROJECT_NAME`. Alternative : `compose.yml` à la racine, plus simple à lancer. Dis-moi si tu préfères.

**D-22 — Purge contrôlée du journal append-only.**
→ **Reco** : le trigger refuse UPDATE et DELETE **sauf** pour le rôle Postgres `clearsoc_maintenance`, utilisé uniquement par `seed_demo --reset` (et seulement sur les incidents issus de sources `is_demo`) et, plus tard, par la suppression d'une organisation. L'application normale n'a jamais ce rôle. Chaque purge est journalisée.

**D-23 — Chaînage de hash du journal.** Pour l'export de preuves (phase 2), un journal « append-only » reste modifiable par quelqu'un qui a les droits sur la base.
→ **Reco** : ajouter **maintenant** `prev_hash` et `row_hash` (SHA-256 de la ligne + hash précédent, par organisation). Coût minime. Ajouté plus tard, il laisserait tout l'historique antérieur non chaîné.

**D-24 — `incidents.embedding VECTOR(1536)`.** La dimension est figée dans le schéma, alors que les modèles d'embedding varient (Gemini : 768, 1536 ou 3072).
→ **Reco** : colonne nullable, aucune génération ni index en Phase 1. On choisira la dimension et l'index HNSW avec le modèle, en phase 2.

**D-25 — Bornes de `reasoning`.** La spec impose 3 à 4 raisons, toutes reliées à une règle ou à un fait observé, sans remplissage. Pour un incident `generic` qui n'a qu'une règle et peu de champs, 3 raisons honnêtes peuvent ne pas exister.
→ **Reco** : 2 à 4 raisons dans le schéma, avec 3 visées par les templates spécialisés. Mieux vaut 2 raisons vraies que 3 dont une inventée.

**D-26 — Documents.**
→ **Reco** : déplacer `docs/phase1-spec.md` vers `docs/phase1/phase1-spec.md`. Les prompts mentionnés n'existent pas : soit tu les ajoutes, soit on retire la référence. Je ne le fais qu'avec ton accord, puisque ce prompt m'interdit de toucher autre chose que `plan.md`.

**D-27 — Ton des textes : vouvoiement.** Les textes de démo vouvoient (« Désactivez… »), le widget tutoie (« Pendant que tu dormais »).
→ **Reco** : vouvoiement ou tournure impersonnelle dans tous les textes générés, comme les démos. Le widget garde son titre.

**D-28 — Réouverture d'un incident.** `reopened` existe dans les actions du journal, mais aucun endpoint ne le permet. Que faire d'une nouvelle alerte liée à un incident résolu ?
→ **Reco** : la corrélation ignore les incidents résolus, donc une nouvelle alerte ouvre un nouvel incident. Pas d'endpoint `reopen` en Phase 1, mais l'action reste réservée dans l'enum.

### 6.3 Risques

| # | Risque | Gravité | Parade |
|---|---|---|---|
| R-1 | **Montée de Next.js** : régressions subtiles (React 19, framer-motion, hydratation) | Haute | Étape isolée, checklist visuelle, commit dédié, retour arrière simple |
| R-2 | **Qualité des templates vs démo** : les textes de démo citent des faits que nos données ne contiennent pas (nœud Tor, « depuis 90 jours », catalogue CISA KEV, MFA absent sur 3 comptes, ticket DATA-212, « scanner Censys »). La règle « ne jamais affirmer un fait absent » interdit de les reproduire sans enrichissement. | Haute (attente produit) | Les templates égaleront la démo sur le **ton, la structure et la précision** des faits présents, pas sur ces faits-là. Enrichissement hors ligne possible et peu coûteux : instantané local du catalogue CISA KEV (JSON public). Liste Tor et threat intel → agent Veille (phase 2). Je propose d'ajouter KEV en 2.7 si tu veux. |
| R-3 | **`validate_permissions` est limité par nature** : on ne peut pas prouver qu'une credential est en lecture seule. AWS ne détecte que les droits que la simulation de politique couvre (et il faut lui donner ce droit). GitHub ne fournit aucune API listant les permissions d'un jeton à granularité fine, et tester une écriture est exclu. | Moyenne (promesse marketing) | Formuler la promesse honnêtement : on vérifie ce qui est vérifiable, et on publie exactement ce qu'on demande. Pour GitHub classique : en-tête `X-OAuth-Scopes`. Pour le fine-grained : vérifier que le jeton n'a accès qu'à ce qu'on attend, via les endpoints de lecture, et documenter la limite. |
| R-4 | **GuardDuty payant** (essai de 30 jours) pour tester en réel ; données CloudTrail (`GetObject`) non couvertes | Moyenne | Tests sur fixtures et simulateur. Test live facultatif. La démo ne dépend pas d'AWS. |
| R-5 | **Taille du prompt 2** (8 étapes, dont 3 lourdes : DB/RLS, agents, templates) | Haute (délais) | Arrêt à chaque étape. Si une étape déborde, je la coupe en deux et je te le dis plutôt que de bâcler. |
| R-6 | **RLS + SQLAlchemy async + pool de connexions** : un `SET` qui fuit d'une requête à l'autre ferait sauter l'isolation | Haute (sécurité) | `SET LOCAL` uniquement (valable pour la transaction), et une session ne s'obtient **que** via `tenant_session(org_id)`. Test : deux requêtes concurrentes de deux organisations sur un pool de 1 connexion. |
| R-7 | **SSE à travers le proxy Next** : la compression ou la mise en tampon peut bloquer le flux | Moyenne | `Cache-Control: no-cache, no-transform`, `X-Accel-Buffering: no`, et test réel en 3.5. Plan B : route handler de streaming. |
| R-8 | **Refresh silencieux concurrent** : plusieurs onglets ou requêtes parallèles réutilisent le même refresh, ce qui fait détecter une réutilisation et déconnecte l'utilisateur | Moyenne | Délai de grâce de 30 s pendant lequel le refresh précédent renvoie le même nouveau couple. Test dédié. |
| R-9 | **Environnement Windows** : fins de ligne CRLF dans les scripts des conteneurs, testcontainers qui exige Docker Desktop démarré | Faible | `.gitattributes` en LF, vérification dans l'outillage (2.2). |
| R-10 | **Cookies `Secure` en http://localhost** : acceptés par Chrome et Firefox, plus capricieux sur Safari | Faible | Démo sur Chrome ou Firefox. Documenté. |
| R-11 | **Mémoire** : la stack doit tenir en 2 à 3 Go | Faible | Next en mode `standalone`, uvicorn avec 1 worker, Postgres `shared_buffers` modéré. Mesure en 3.6. |
| R-12 | **Licences** : DB-IP Lite exige une attribution, GeoLite2 interdit la redistribution | Faible | Attribution dans le README. GeoLite2 téléchargé au runtime avec la clé de l'utilisateur, jamais intégré à l'image. |

### 6.4 Section 13 (« préparer la suite ») : ce que l'architecture rendrait difficile

| Fonctionnalité future | État avec ce plan | Ce que j'ajoute dès maintenant (coût faible) |
|---|---|---|
| « C'était toi ? » (Slack) | **Difficile si rien n'est fait** : l'incident ne garde aucune identité exploitable, seulement du texte. | Table `incident_entities(incident_id, kind: user/ip/resource, value, role)`, remplie par l'Analyst depuis `actor` et `resource` d'OCSF. La réponse Slack deviendra une action `acknowledged`/`resolved` avec `actor_type='user'` et `metadata.channel='slack'`. La correspondance entre l'identité Slack et l'utilisateur ClearSOC est pour plus tard. |
| Règles de suppression | Facile si Triage a une étape prévue pour ça | `rules.py` organisé en pipeline : classification → **suppression (no-op en Phase 1)** → émission. Colonne `alerts.suppressed_by` nullable. Triage connaît déjà l'organisation de chaque event. |
| Export de preuves SOC 2 / ISO / NIS2 | Bon, à condition que le journal soit fiable | Chaînage de hash (D-23). Horodatage par l'horloge de la base. `metadata` structuré par action. La rétention de 7 jours des `raw_events` ne gêne pas, car les preuves viennent du journal. **À trancher plus tard** : rétention du journal (des années) face au droit à l'effacement → pseudonymiser `actor_id` plutôt que supprimer. |
| Kit 72 h CNIL | Facile | Rien à faire maintenant. Une colonne `personal_data_suspected` et un minuteur depuis `first_seen` s'ajouteront sans refonte. |
| Astreinte et escalade | Moyen | `memberships.role` existe (D-4). Le runner des agents sait déjà lancer des tâches périodiques. L'escalade automatique sera une action `escalated` avec `actor_type='system'`. Pas de champ « assigné à » : il se déduit du journal ou s'ajoutera par migration. |
| Posture cloud (Prowler) | Bon | Prowler sort **nativement de l'OCSF** : il passera par `ingest()` comme un connecteur de plus. `R-PUBLIC-EXPOSURE` (D-2) prépare déjà le terrain. |
| Actions de réponse réversibles | **Difficile si rien n'est fait** : `sources.credentials_encrypted` ne contient qu'un seul jeu de credentials. | Credentials stockées sous forme d'un objet versionné et chiffré `{ "v": 1, "read": {...} }`, prêt à recevoir `"response": {...}` plus tard sans migration de données. Les ids d'action prédéfinis viendront avec le Terminal. Le principe « jamais de `subprocess` » est vérifié par un test d'architecture dès la Phase 1. |

---

## 7. Ce que j'attends de toi

1. Tes réponses à **D-1 à D-28**. « OK pour toutes les recos » suffit, en précisant les exceptions.
2. Ton accord pour **D-26** (déplacer la spec), puisque ce prompt m'interdisait de toucher à autre chose que ce fichier.
3. Ton feu vert pour démarrer le prompt 2 par l'étape 2.1.
