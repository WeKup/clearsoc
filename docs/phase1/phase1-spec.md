# ClearSOC — Phase 1 Backend — Spécification de référence

> Ce document est la **référence unique** de la Phase 1. Il est découpé en trois prompts d'exécution (`docs/phase1/prompt-1-plan.md`, `prompt-2-core.md`, `prompt-3-integration.md`). Chaque prompt dit quelles sections réaliser. En cas de doute, ce document fait foi.

## Contexte

Le **front-end est terminé** et tourne sur des données de démo (`apps/web/src/lib/demo/`).
Mission de la Phase 1 : construire le **backend complet** (API, agents, base de données, file de messages, Docker)
pour remplacer toutes les données mockées par de vraies données traitées par un système multi-agents.

**Avant de coder quoi que ce soit**, lis ces fichiers dans l'ordre :
1. `CLAUDE.md` — règles produit, identité visuelle, politique de commits
2. `spec.md` — spécification complète du front (types, écrans, API proposée, points de branchement)
3. `skills/clearsoc-design-system.md` — design system implémenté
4. ce document

Le `spec.md` sections 5 et 7 sont ta bible : les types TypeScript que le front attend et les endpoints à implémenter.

**Positionnement produit (issu de l'étude de marché, à garder en tête pour tes choix)** : ClearSOC est la brique de détection et de réponse pour le cloud et les SaaS d'une équipe de 1 à 50 développeurs, **utilisable sans analyste**, qui **produit automatiquement les preuves d'audit** (SOC 2, ISO 27001, NIS2). Ce qui le fera acheter : voir de la valeur dans les 10 minutes après avoir branché une source, très peu de bruit, une confiance totale (lecture seule vérifiable, permissions publiques), et la trace de qui a traité quoi et quand. Chaque choix technique doit servir l'un de ces points.

---

## Ce que tu dois construire

### 1. API REST — FastAPI (`apps/api/`)

Préfixe : `/api/v1`. Réponses JSON. Authentification JWT sur toutes les routes sauf login/register.
Les dates sont des **chaînes ISO 8601 UTC avec `Z`** (`2026-11-01T03:42:17Z`).

Implémente les endpoints suivants (repris de `spec.md` section 7) :

| Endpoint | Méthode | Description |
|---|---|---|
| `/auth/register` | POST | Création de compte (email + password) |
| `/auth/login` | POST | Login → pose les cookies de session (voir section 11) |
| `/auth/refresh` | POST | Rotation du refresh token |
| `/auth/logout` | POST | Révoque le refresh token et efface les cookies |
| `/me` | GET | Utilisateur courant (name, email, avatar) |
| `/me/notification-preferences` | GET / PUT | Préférences notif (email, slack, criticalOnly) |
| `/dashboard` | GET | Widget de nuit + 4 métriques agrégées (voir détail ci-dessous) |
| `/incidents` | GET | Liste paginée (cursor), filtrable par `severity` et `status` |
| `/incidents/{id}` | GET | Détail complet : résumé IA, timeline, reasoning, playbook |
| `/incidents/{id}/acknowledge` | POST | Passer en acknowledged |
| `/incidents/{id}/resolve` | POST | Passer en resolved |
| `/incidents/{id}/escalate` | POST | Passer en escalated |
| `/incidents/{id}/playbook-progress` | GET / PUT | `{ done: string[] }` — étapes cochées, par utilisateur |
| `/sources` | GET | Liste des sources connectées |
| `/sources` | POST | Ajouter une source (service + credentials) |
| `/sources/{id}/reconnect` | POST | Relancer la synchro d'une source en erreur |
| `/attacks` | GET | Attaques pour la carte, filtrable par `period`, `type`, `severity` |
| `/search` | GET | Recherche full-text (`?q=`) → incidents, sources, actions |
| `/team` | GET | Liste des membres |
| `/team/invitations` | POST | Inviter un membre |
| `/incidents/{id}/activity` | GET | Historique de l'incident (journal `incident_activity`) |
| `/connectors` | GET | Liste des connecteurs disponibles avec leurs `REQUIRED_PERMISSIONS` |
| `/ingest/webhook/{source_id}` | POST | Réception d'events par webhook générique. Pas de JWT : authentifié par signature HMAC propre à la source. Voir section 4 |

#### Détail du endpoint `/dashboard`

Retourne un objet qui alimente le widget "Pendant que tu dormais" et les 4 métriques :

```json
{
  "night": {
    "period": "23h → 8h",
    "critical": 2,
    "warning": 5,
    "safeSources": 2,
    "incidents": [/* incidents critiques/warning de la nuit, format Incident */]
  },
  "metrics": {
    "activeIncidents": { "value": 12, "trend": "+3 vs hier" },
    "avgResponseTime": { "value": "18 min", "trend": "-22% vs semaine" },
    "connectedSources": { "value": "2 / 3" },
    "lastCritical": { "value": "4h 18min", "label": "il y a 4h 18min" }
  }
}
```

#### Contrats de données stricts

Les réponses doivent respecter **exactement** les types TypeScript du front (`spec.md` section 5).

**Incident** (feed) :
```ts
{
  id: string,           // "inc-4821" — stable, URL-safe
  severity: "critical" | "warning" | "safe" | "info",
  title: string,
  detectedAt: string,   // ISO UTC
  source: { service: "aws" | "gcp" | "github" | "webhook", name: string },
  cve?: string,
  ip?: string
}
```

**IncidentDetail** (page détail) :
```ts
{
  ...Incident,
  summary: {
    happened: string,               // 1-2 phrases
    impact: string,                 // 1 ligne, teinte selon severity
    exposed: { heading: string, lines: string[] }  // bloc mono
  },
  timeline: [{
    id: string, at: string, title: string,
    source: { service: Service, name: string },
    trigger?: boolean               // un seul : l'événement déclencheur
  }],
  reasoning: string[],              // 3-4 raisons "Pourquoi c'est suspect"
  playbook: [{ id: string, title: string, description: string }],
  textSource: "template" | "llm"    // le front n'affiche « Résumé IA » que si "llm"
}
```

**Source** :
```ts
{
  id: string,
  service: "aws" | "gcp" | "github" | "webhook",
  name: string,
  account: string,
  status: "online" | "offline" | "syncing" | "error",
  lastSyncAt: string,
  error?: string
}
```

**Attack** (carte) :
```ts
{
  id: string, ip: string,
  country: { name: string, code: string },  // ISO 2 lettres
  origin: [lon, lat],                        // géoloc — le backend DOIT fournir ça
  target: { name: string, coords: [lon, lat] },
  type: "brute-force" | "scan" | "ddos" | "api-abuse",
  label: string,
  severity: "critical" | "warning",
  at: string
}
```

### 2. Base de données — PostgreSQL + pgvector (`packages/db/`)

SQLAlchemy + Alembic. Extension `pgvector` activée dès la migration initiale.

**Tables :**

| Table | Colonnes clés | Notes |
|---|---|---|
| `users` | id, name, email, hashed_password, avatar_url, created_at | |
| `sources` | id, user_id (FK), organization_id, service (aws/gcp/github/webhook), name, account, credentials_encrypted, status, last_sync_at, error, field_mapping (JSONB, utilisé par le webhook), created_at | Credentials chiffrées (Fernet ou similaire), JAMAIS loguées, JAMAIS renvoyées au front. Le secret HMAC d'un webhook est traité comme une credential |
| `raw_events` | id, source_id (FK), event_type, payload (JSONB indexé GIN, brut d'origine), normalized (JSONB, format OCSF), received_at | **Rétention 7 jours** — job de purge auto (pg_cron ou tâche Python) |
| `alerts` | id, source_id (FK), event_type, severity, source_ip, title, description, raw_event_id (FK), dedupe_hash, created_at | |
| `incidents` | id (format "inc-XXXX"), title, summary_json, severity, status (open/acknowledged/escalated/resolved), alert_count, first_seen, last_seen, created_at, embedding VECTOR(1536) nullable, reasoning (text[]), playbook_json, origin (live/backfill), text_source (template/llm) | `summary_json` = structure `{happened, impact, exposed}` |
| `incident_alerts` | incident_id, alert_id | table de liaison |
| `incident_timeline` | id, incident_id, at, title, source_service, source_name, is_trigger | |
| `incident_playbook_progress` | incident_id, user_id, done_step_ids (text[]) | Par utilisateur et par incident |
| `attacks` | id, source_id, ip, country_name, country_code, origin_lon, origin_lat, target_name, target_lon, target_lat, attack_type, label, severity, at | Géoloc fournie par le backend (MaxMind GeoLite2 ou ip-api.com) |
| `notification_preferences` | user_id, email_enabled, slack_enabled, critical_only | |
| `organizations` | id, name, created_at | Isolation multi-tenant |
| `incident_activity` | id, organization_id, incident_id, actor_type (user/agent/system), actor_id, action (created, viewed, acknowledged, escalated, resolved, reopened, playbook_step_checked, playbook_step_unchecked, text_generated), metadata (JSONB), created_at | **Journal append-only** : jamais d'UPDATE ni de DELETE (à faire respecter côté DB, par exemple avec un trigger qui les refuse). C'est la future source des preuves d'audit : qui a vu quoi, quand, quelle décision, en combien de temps |

Index recommandés :
- `raw_events.payload` : GIN
- `alerts.dedupe_hash` : unique
- `alerts.created_at` : pour les requêtes temporelles
- `incidents.severity, incidents.status` : pour le feed trié
- `attacks.at` : pour les filtres de période

### 3. Agents IA — Workers Python async (`apps/agents/`)

Communication inter-agents via **Redis Streams**. Chaque agent est un consumer group.

```
[Sources]  →  raw_events stream  →  [Agent Triage]  →  alerts_classified stream  →  [Agent Analyst]
                                                                                        ↓
                                                                              Crée incident en DB
                                                                              avec summary, timeline,
                                                                              reasoning, playbook
```

**`base.py`** — Classe abstraite `BaseAgent` :
- Subscribe à un stream Redis (consumer group)
- Méthode abstraite `process(event)` 
- Publish vers d'autres streams
- Gestion erreurs + retry avec backoff exponentiel
- Acknowledge des messages traités

**Règle d'or des agents** : ils ne lisent que `raw_events.normalized` (format OCSF). Aucune logique propre à une source (pas de `if source == "github"`). Si une règle a besoin d'une info spécifique, elle doit passer par un champ OCSF.

**`triage.py`** — Agent Triage :
- Écoute : stream `raw_events`
- Déduplique par hash sur (source_ip, event_type, timestamp arrondi 5min)
- Classifie la sévérité avec des **règles déterministes exprimées sur les champs OCSF** (jamais sur le nom de la source). Chaque règle a un identifiant stable (`R-SECRET-EXPOSED`…), réutilisé par les templates pour expliquer pourquoi l'incident existe. Règles de départ :
  - `R-SECRET-EXPOSED` : finding de type secret ou credential exposé → critical
  - `R-SOURCE-HIGH` : sévérité OCSF fournie par la source ≥ High (ex. un finding GuardDuty élevé, une fois normalisé) → critical
  - `R-VULN-CRITICAL` : finding de vulnérabilité avec CVSS ≥ 9 → warning
  - `R-BRUTEFORCE` : plus de 10 échecs d'authentification depuis la même IP en 5 minutes → warning
  - Reste → info
- Les règles vivent dans un fichier dédié, faciles à lire et à tester une par une
- Crée une `alert` en DB
- Publie sur `alerts_classified`

**`analyst.py`** — Agent Analyst :
- Écoute : stream `alerts_classified`
- Groupe les alertes liées (même IP source OU même asset, fenêtre 15 min)
- Crée un `incident` en DB avec :
  - `timeline` : chronologie des alertes, marque le trigger
  - `summary`, `reasoning`, `playbook` : produits par le `LLMProvider` actif, donc par les templates par défaut (voir sections 3 bis et 3 ter)
- Notifie via Redis pub/sub pour le temps réel

**Stubs** (phase 2) — fichiers créés, classes héritant de BaseAgent, `process()` = pass :
- `veille.py` — Agent Veille (CVE monitoring)
- `response.py` — Agent Réponse (playbooks auto)
- `briefing.py` — Agent Briefing (synthèse adaptative)

**`runner.py`** — Lance tous les workers en asyncio.

### 3 bis. Génération de texte — `LLMProvider` (optionnel, désactivé par défaut)

**Principe** : ClearSOC doit fonctionner à 0 € et sans aucune clé API. Le LLM sert uniquement à **rédiger** (`summary.happened / impact / exposed`, `reasoning`, `playbook`) à partir de données déjà structurées. Il ne décide **jamais** de la sévérité, du statut d'un incident ni d'une action.

- **Interface abstraite** `LLMProvider` (`apps/agents/llm/base.py`) : `generate_incident_text(context) -> IncidentText`. `IncidentText` est un modèle Pydantic strict : `happened`, `impact`, `exposed {heading, lines[]}`, `reasoning[3-4]`, `playbook[4-5 étapes {id, title, description}]`, avec des limites de longueur.
- **Providers** :
  - `template.py` — **défaut, cœur de la Phase 1.** Voir les exigences de qualité de la section 3 ter. Rien ne sort de la machine.
  - `gemini.py` — **dernière étape de la Phase 1, réservé à la démo.** Activé si `GEMINI_API_KEY` est défini. Modèle choisi par `GEMINI_MODEL` (un modèle Flash disponible au niveau gratuit, vérifie la documentation officielle au moment de l'implémentation, ne code pas de nom en dur). Avec `GEMINI_TIER=free`, utilisé **uniquement** pour les sources `is_demo` (données fictives du simulateur). Toutes les règles et garde-fous ci-dessous s'appliquent.
  - `anthropic.py` — stub, même principe.
  - **Ollama : ne rien créer.** Le sujet est reporté.
- **Sélection** par la variable `LLM_PROVIDER` (valeur par défaut : `template`).
- **Mode dégradé obligatoire** : si le provider échoue (réseau, erreur 429, quota atteint, sortie invalide), bascule automatiquement sur `template`. Une 429 de type « quota dépassé » ne doit jamais être réessayée en boucle : coupe le provider pendant une durée (circuit breaker) et reste en `template`. Le pipeline ne doit jamais dépendre du LLM pour fonctionner.
- **Appel asynchrone, hors du chemin critique** : l'incident est créé et visible tout de suite avec le texte `template`. Le texte LLM le remplace ensuite s'il arrive. Ajoute la colonne `incidents.text_source` (`template` | `llm`).
- **Garde-fous obligatoires dès que le provider n'est pas `template`** :
  1. Le contenu des logs est transmis comme **donnée délimitée** (bloc JSON), jamais concaténé aux instructions, et les instructions précisent que ce contenu est non fiable (il peut contenir du texte de l'attaquant).
  2. La sortie est validée par le schéma Pydantic strict. Si elle est invalide : rejet et fallback `template`.
  3. Le LLM n'a accès à **aucun outil ni fonction**.
  4. Sévérité, statut et actions ne proviennent jamais du LLM.
  5. **Masquage avant envoi** : IP, emails, clés et tokens sont remplacés par des jetons (`IP_1`, `KEY_1`…), puis réinjectés localement dans la sortie.
  6. **Politique de données** : le niveau gratuit de Gemini peut servir à améliorer les produits Google. Variable `GEMINI_TIER` (`free` | `paid`, défaut `free`). Avec `free`, le provider n'est utilisé que pour les sources marquées `is_demo` (voir simulateur). Pour toute autre source, utilise `template`.
- Ajoute la colonne `sources.is_demo` (booléen, défaut `false`).

### 3 ter. Templates de texte : exigences de qualité

Les templates sont le texte que la plupart des utilisateurs liront. Ils doivent être **impossibles à distinguer d'une note écrite par un bon analyste**, pas « suffisants ». **Référence de ton, de longueur et de précision** : les textes des fichiers `apps/web/src/lib/demo/incidents/inc-XXXX.ts`, écrits pendant la phase de design. Tes templates doivent produire des textes de ce niveau à partir de vraies données.

**Structure**
- Un module de template **par type d'incident** (`apps/agents/llm/templates/`) : au minimum `ssh_bruteforce`, `exposed_secret`, `mass_download`, `vuln_critical`, `suspicious_login`, `generic`. Le type est déduit des règles qui ont déclenché l'incident.
- Chaque template déclare ses **champs requis** et **optionnels**. S'il manque un champ requis, l'incident utilise `generic`. Jamais de plantage, jamais de texte cassé.
- Les textes sont construits par fonctions (pas par concaténation hasardeuse), dans un fichier par type, faciles à relire.

**Contenu : chaque phrase porte un fait**
- `happened` : qui, quoi, où, quand, combien, avec les vraies valeurs (IP, compte, ressource, nombre de tentatives, durée calculée entre `first_seen` et `last_seen`). Interdit : les phrases vides comme « Une activité suspecte a été détectée ».
- `impact` : ce qui est concrètement en jeu, adapté à la sévérité, sans exagérer ni minimiser. Ne jamais affirmer un fait non présent dans les données (par exemple ne pas dire « la clé a des droits administrateur » si on ne le sait pas).
- `exposed` : lignes courtes au format technique (bloc mono). **Les secrets sont toujours masqués** (4 premiers et 4 derniers caractères au plus).
- `reasoning` : 3 à 4 raisons, **chacune reliée à une règle qui a réellement déclenché** (`R-…`) ou à un fait observé. Pas de raison générique ajoutée pour remplir.
- `playbook` : 4 à 5 étapes ordonnées, actionnables et **spécifiques à la ressource concernée** (nom réel de la clé, du dépôt, du bucket). Une commande peut être affichée comme texte à copier, jamais exécutée.

**Langue (français impeccable)**
- Accords et pluriels gérés (« 1 tentative », « 12 tentatives »), élisions (« de l'IP », « d'AWS »), nombres au format français (« 12 000 »).
- Dates et heures en UTC, au même format que le front (`lib/format.ts`).
- Ton : professionnel, direct, sans jargon inutile, sans dramatisation, vouvoiement ou tournure impersonnelle cohérente avec les textes de démo.

**Variété et stabilité**
- 2 à 3 formulations par phrase clé, choisies de façon déterministe à partir d'un hash de l'id de l'incident : deux incidents similaires ne se lisent pas à l'identique, mais un incident donné garde toujours le même texte.

**Robustesse et sécurité**
- Les données venant des logs sont **insérées comme du texte**, jamais interprétées : aucune donnée de log ne change la structure du texte. Longueurs bornées, troncature propre avec « … ».
- Jamais de `None`, `null`, `undefined`, `{}`, `[]`, de champ vide ou d'accolade de gabarit dans le résultat.

**Tests obligatoires**
- Tests « golden » (instantanés) : pour chaque scénario du simulateur, le texte produit est figé et relu.
- Tests de propriétés sur des entrées générées : aucun motif interdit (`None`, `null`, `{`, double espace, phrase vide), longueurs respectées, pluriels corrects pour 0, 1 et plusieurs, aucun secret en clair.
- Un test qui vérifie que chaque raison de `reasoning` correspond à une règle réellement déclenchée.

**Livrable de contrôle** : une commande `python -m scripts.preview_texts` qui affiche les textes générés pour tous les scénarios, pour que je puisse les relire d'un coup.

### 4. Ingestion (`apps/api/services/ingestion/`)

**Principe directeur** : ClearSOC doit à terme supporter beaucoup de sources (voir la feuille de route des connecteurs plus bas). L'objectif de la Phase 1 n'est donc pas seulement de livrer GitHub et AWS, mais de construire un **moule** pour que l'ajout d'un connecteur soit une tâche courte et mécanique. Chaque connecteur ne fait que trois choses : s'authentifier, récupérer des events, les traduire vers le format commun. Tout le reste (déduplication, corrélation, UI) ne doit jamais dépendre d'une source précise.

**Format commun — OCSF (Open Cybersecurity Schema Framework)**
- Tous les events sont normalisés vers un sous-ensemble d'OCSF avant d'être publiés. Définis le schéma Pydantic dans `packages/shared/ocsf.py`.
- Sous-ensemble Phase 1 (n'implémente pas tout OCSF) : `class_uid`, `category_uid`, `activity_id`, `severity_id`, `time`, `message`, `actor` (user, ip), `src_endpoint` (ip, géoloc), `resource` (type, name, uid), `metadata` (source service, produit, event id d'origine).
- Le payload brut d'origine est toujours conservé tel quel dans `raw_events.payload` (JSONB). L'event normalisé est stocké à côté, dans `raw_events.normalized` (JSONB).
- Les agents (Triage, Analyst) ne lisent QUE le format normalisé. Ils ne doivent contenir aucune logique propre à GitHub, AWS ou autre. C'est ce qui rend possible la corrélation entre sources (par exemple une clé AWS testée puis un repo GitHub touché dans la même fenêtre = un seul incident).

**`base.py`** — Classe abstraite `BaseConnector` :
- Interface : `connect()`, `validate_permissions()` (vérifie que les credentials sont bien en lecture seule), `poll()`, `backfill(since)`, `normalize(raw) -> OcsfEvent`, `disconnect()`
- **`REQUIRED_PERMISSIONS`** : chaque connecteur déclare, dans une constante, la liste exacte des permissions qu'il demande (scopes GitHub, actions IAM AWS) avec une phrase expliquant pourquoi. Exposée par `GET /connectors`. C'est la base d'une future page publique « voici exactement ce qu'on lit chez vous » : la confiance est le premier frein à l'achat
- **`backfill(since)`** — scan rétroactif : à la création d'une source, lance automatiquement en tâche de fond la récupération de l'historique disponible via l'API (jusqu'à 90 jours, selon ce que la source permet), qui traverse le pipeline normal. La source reste en `syncing` pendant ce temps. Les incidents issus du backfill portent `incidents.origin = 'backfill'` (sinon `'live'`), pour pouvoir afficher plus tard « voici ce qu'on a trouvé sur tes 90 derniers jours ». Le backfill respecte le rate limiting et est reprenable s'il est interrompu (curseur sauvegardé)
- Méthodes communes dans la classe de base : gestion des erreurs, retry avec backoff, respect des limites de requêtes (rate limiting), mise à jour du statut de la source (`syncing` / `online` / `error` avec message actionnable), publication sur le Redis Stream `raw_events`
- Un connecteur concret ne doit implémenter que ce qui est spécifique à sa source

**`github.py`** — Connecteur GitHub :
- Polling GitHub Audit Log API
- Parse les alertes Dependabot et secret scanning
- Normalise vers OCSF

**`aws.py`** — Connecteur AWS :
- Polling AWS GuardDuty findings via boto3
- Normalise vers OCSF

**`webhook.py`** — Connecteur générique (important) :
- Endpoint `POST /api/v1/ingest/webhook/{source_id}` qui reçoit des events JSON envoyés par n'importe quel outil capable d'émettre un webhook
- Authentification par secret propre à chaque source, vérification de signature HMAC-SHA256 dans un en-tête (comparaison en temps constant), rejet de tout appel non signé
- Limite de taille de body et rate limiting par source
- Mapping configurable : l'utilisateur indique à la création quels champs du JSON correspondent à `time`, `severity`, `ip`, `message`. Les champs non mappés restent dans le payload brut
- Ce connecteur sert aussi de solution de repli pour les outils qui n'ont pas encore de connecteur dédié

**`gcp.py`** — Connecteur GCP (stub) :
- Classe créée, méthodes qui lèvent NotImplementedError

**Gabarit de connecteur** : crée `docs/connector-template.md`, un document court qui décrit comment ajouter un connecteur (fichier à créer, méthodes à implémenter, mapping vers OCSF, 5 types d'events minimum à gérer, tests attendus, entrée à ajouter côté front). Il sera réutilisé tel quel pour chaque futur connecteur.

**Feuille de route des connecteurs (contexte, ne pas implémenter maintenant)** :
- Phase 1 : GitHub, AWS, webhook générique
- Vague 2 : Google Workspace, Microsoft 365, Cloudflare, Vercel
- Vague 3 : GCP, Okta/Auth0, Supabase/Firebase, Stripe
- Vague 4 : Slack, npm/PyPI, Sentry/Datadog, Azure, Kubernetes
- Les identités (Google Workspace, Microsoft 365) passent avant GCP : c'est le vecteur de compromission le plus courant chez les petites équipes.

### 5. Temps réel (`apps/api/routers/ws.py`)

SSE (Server-Sent Events) ou WebSocket sur `/api/v1/stream` :
- Nouveaux incidents → le front ajoute au feed
- Changements de statut de source → mise à jour des cartes source
- Nouvelles attaques → ajout sur la carte

### 6. File de messages — Redis Streams (`packages/queue/`)

Abstraction légère autour de Redis Streams :
- `publish(stream, event)` — sérialise et publie
- `subscribe(stream, group, consumer)` — consumer group avec acknowledge
- Streams : `raw_events`, `alerts_classified`
- Pub/sub channel : `notifications` (pour le temps réel vers le front)

### 7. Docker Compose (`docker/`)

```yaml
services:
  postgres:
    image: pgvector/pgvector:pg16
    # aucun port publié : accessible uniquement depuis le réseau Docker interne
    volumes: [pgdata:/var/lib/postgresql/data]
    environment:
      POSTGRES_DB: clearsoc
      POSTGRES_USER: clearsoc
      POSTGRES_PASSWORD: ${DB_PASSWORD}

  redis:
    image: redis:7-alpine
    # aucun port publié, mot de passe obligatoire (--requirepass)

  api:
    build: ./apps/api
    ports: ["127.0.0.1:8000:8000"]   # local uniquement, pour le debug (Swagger)
    depends_on: [postgres, redis]
    env_file: config/config.env

  agents:
    build: ./apps/agents
    depends_on: [postgres, redis]
    env_file: config/config.env

  web:
    build: ./apps/web
    ports: ["127.0.0.1:3000:3000"]
    depends_on: [api]
    environment:
      API_INTERNAL_URL: http://api:8000   # utilisé côté serveur Next.js uniquement
```

**Point important sur le réseau** : le navigateur ne peut pas résoudre le nom `api` du réseau Docker. Le navigateur appelle donc toujours **la même origine** (`/api/v1/...`), et Next.js relaie vers l'API via une réécriture (`rewrites` dans `next.config.mjs`) vers `API_INTERNAL_URL`. Les composants serveur appellent `API_INTERNAL_URL` directement en transmettant les cookies de la requête. Bénéfices : pas de CORS à ouvrir, et les cookies `SameSite=Strict` fonctionnent.

`config/config.env.example` avec toutes les variables :
- `DB_PASSWORD`, `DATABASE_URL`
- `REDIS_URL`
- `JWT_SECRET`
- `ENCRYPTION_KEY` (pour les credentials des sources)
- `GITHUB_TOKEN` (pour les tests)
- `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY` (pour les tests)
- `REDIS_PASSWORD`
- `LLM_PROVIDER` (défaut `template`), `GEMINI_API_KEY` (vide par défaut), `GEMINI_TIER` (`free` par défaut), `GEMINI_MODEL`
- `API_INTERNAL_URL`

### 8. Brancher le front sur l'API

Le front existe dans `apps/web/`. Tu dois :

1. **Créer `apps/web/src/lib/api.ts`** — client API qui s'appuie sur les cookies de session (`credentials: 'include'` côté navigateur, transmission des cookies côté serveur). Aucun token dans `localStorage` ni dans un en-tête construit en JavaScript
1 bis. **Créer une page `/login`** (connexion et création de compte), absente aujourd'hui, en n'utilisant que les composants existants (`Input`, `Field`, `Button`) et les tokens du design system. Un `middleware.ts` redirige vers `/login` toute page protégée sans session valide, et gère le rafraîchissement silencieux du token
2. **Modifier les `page.tsx`** (composants serveur) pour charger les données depuis l'API au lieu d'importer depuis `lib/demo/`
3. **Ne pas toucher aux composants** (`atoms/`, `molecules/`, `layout/`, etc.) — ils sont terminés et validés. **Une seule exception, minimale** : le type `Service` est aujourd'hui fermé (`"aws" | "gcp" | "github"`). Ajoute `"webhook"` et fais en sorte que l'ajout futur d'un service ne demande de modifier qu'un seul endroit (une table de configuration unique : libellé, logo, champs du formulaire d'ajout, texte d'aide). Adapte `ServiceLogo` et `AddSourceModal` pour lire cette table, en respectant strictement le design system (logo monochrome, aucun accent couleur). **Deuxième exception** : le titre du bloc de résumé (`AiSummary`) affiche « Résumé IA » uniquement si `textSource === "llm"`, et « Résumé » sinon. On ne présente jamais un texte de template comme de l'IA. Explique ce que tu as changé
4. **Remplacer les mocks** fichier par fichier selon la carte de `spec.md` section 8 :
   - `lib/demo/dashboard.ts` → `GET /dashboard` + `GET /incidents`
   - `lib/demo/incidents/` → `GET /incidents/{id}`
   - `lib/demo/sources.ts` → `GET /sources`
   - `lib/demo/attacks.ts` → `GET /attacks`
   - `IncidentHeader.tsx` (useState) → `POST /incidents/{id}/acknowledge|resolve|escalate`
   - `Playbook.tsx` (useState) → `GET/PUT /incidents/{id}/playbook-progress`
   - `SettingsPage.tsx` (valeurs en dur) → `GET/PUT /me/notification-preferences`
   - `CommandPalette.tsx` (ITEMS en dur) → `GET /search?q=`
   - `SidebarContent.tsx` + `SettingsPage.tsx` ("Maxim" en dur) → `GET /me`
5. **Passer `incidents/[id]/page.tsx`** de `generateStaticParams` + `dynamicParams = false` à du rendu dynamique
6. **Remplacer `DEMO_NOW`** (date figée dans `attacks.ts`) par l'heure serveur

**Important** : les pages sont des composants clients alimentés par props. Le plus simple est de charger les données dans les `page.tsx` (composants serveur) et de les passer aux composants existants sans changer leurs props.

### 9. Géolocalisation des IP

Le front affiche les coordonnées des attaques mais ne fait **aucun appel GeoIP**. Le backend doit :
- Résoudre chaque IP en coordonnées (lon, lat) + pays (name, code ISO 2 lettres)
- Utiliser MaxMind GeoLite2 (base locale, gratuite) ou ip-api.com comme fallback
- Stocker le résultat dans la table `attacks`

### 10. Simulateur d'événements (`scripts/seed_demo.py`)

Permet de tester tout le produit sans compte AWS ou GitHub réel, et de faire des démos reproductibles.

- Génère des événements réalistes **déjà normalisés en OCSF** et les publie dans le stream `raw_events`. Ils traversent le **vrai pipeline** : Triage → Analyst → DB → API → front.
- Crée si besoin une source de démo (`is_demo = true`, sans credentials). Les connecteurs ne la sondent jamais.
- **Scénarios** : `night` (nuit mixte : 2 critiques, 5 à surveiller, le reste en info), `quiet` (nuit calme, l'UI doit afficher « Nuit calme »), `ssh-bruteforce`, `exposed-key` (clé AWS exposée dans un commit puis utilisée), `mass-download` (accès massif à un bucket), `cve-critical` (alerte Dependabot critique).
- **La géolocalisation est fournie directement** dans `src_endpoint` (coordonnées et pays), sans dépendre de GeoLite2. Les IP viennent des plages réservées à la documentation (RFC 5737 : `192.0.2.0/24`, `198.51.100.0/24`, `203.0.113.0/24`) pour ne viser aucune vraie machine.
- **Options** : `--scenario`, `--seed` (résultat reproductible), `--speed` (temps réel ou accéléré), `--reset` (supprime uniquement les données de démo, jamais celles d'une vraie source).
- Les données produites doivent permettre de retrouver à peu près le contenu de `lib/demo/`, pour comparer l'affichage avant et après le branchement.

### 11. Sécurité (priorité absolue : c'est un produit de sécurité)

**Principe** : toute donnée entrante est hostile, logs compris.

**Webhook `/ingest/webhook/{source_id}`** (surface la plus exposée, sans JWT)
- Secret propre à chaque source, généré côté serveur (≥ 32 octets aléatoires via `secrets`), affiché une seule fois, stocké chiffré, rotation possible.
- Signature HMAC-SHA256 calculée sur `timestamp + "." + body`, avec les en-têtes `X-ClearSOC-Timestamp` et `X-ClearSOC-Signature`. Comparaison en temps constant (`hmac.compare_digest`).
- **Anti-rejeu** : timestamp accepté à ±5 minutes, et chaque signature vue est mémorisée dans Redis (TTL 10 min) et rejetée si elle revient.
- **Limites** : taille de body max (256 Ko), profondeur et nombre de champs JSON bornés, `Content-Type: application/json` obligatoire, rate limit par source et par IP (Redis).
- **Pas d'énumération** : source inconnue, signature invalide et timestamp expiré renvoient la même réponse 401, avec un temps de réponse comparable. Ne jamais dire lequel a échoué.
- Validation stricte (Pydantic) avant toute écriture. Les champs non reconnus restent dans le brut mais ne sont jamais interprétés.
- Le body n'est jamais loggé tel quel.

**Écris les tests de sécurité EN PREMIER**, avant d'implémenter le webhook : signature absente, signature invalide, timestamp périmé, rejeu, body trop gros, JSON trop profond, mauvais Content-Type, source inconnue (même réponse que signature invalide), rate limit dépassé, accès inter-organisations.

**Authentification et sessions**
- Mots de passe hachés avec argon2id (ou bcrypt avec un coût ≥ 12), jamais loggés.
- JWT d'accès de courte durée (15 min) plus refresh token rotatif, stocké haché en base et révocable. Transport par cookie `httpOnly` + `Secure` + `SameSite=Strict` plutôt que `localStorage`, avec protection CSRF.
- Rate limit et verrouillage progressif sur `/auth/login`. Message d'erreur identique pour un email inconnu et un mauvais mot de passe.
- CORS restreint à l'origine du front. En-têtes de sécurité (CSP stricte, `X-Content-Type-Options`, `frame-ancestors 'none'`, `Referrer-Policy`) côté API et côté Next.js.

**Isolation multi-tenant**
- Chaque requête est filtrée par `organization_id`, appliqué dans **une couche d'accès unique** (pas recopié à la main dans chaque route). Si possible, ajoute le Row-Level Security de PostgreSQL.
- **Tests d'isolation obligatoires** : un utilisateur de l'organisation A ne peut lire ni modifier aucun incident, source, attaque ou préférence de l'organisation B (IDOR), y compris via `/search` et le flux temps réel.

**Données hostiles dans l'interface**
- Les logs contiennent du texte contrôlé par l'attaquant (User-Agent, messages de commit, noms de ressources). Aucun `dangerouslySetInnerHTML`, échappement systématique. Les liens construits à partir de données ne sont acceptés qu'en `http`/`https`.
- Aucune requête sortante vers une URL fournie par un utilisateur ou présente dans un log (SSRF). Les connecteurs n'appellent que les domaines de leur API officielle.

**Secrets**
- Credentials des sources chiffrés avec Fernet, clé fournie par variable d'environnement (jamais dans le repo), jamais loggés, jamais renvoyés au front. Documente un plan de rotation de la clé (`MultiFernet`).
- Vérification des droits en lecture seule à la connexion (`validate_permissions`). Refus avec un message actionnable sinon.
- `.env` dans `.gitignore`, `config.env.example` limité à des placeholders, scan de secrets (gitleaks) en pre-commit.

**Chaîne d'approvisionnement et conteneurs**
- Dépendances verrouillées (lockfiles). `pip-audit` et `npm audit` intégrés au workflow. **Traite d'abord les 2 vulnérabilités (1 haute, 1 critique) signalées par `npm install` sur le front.**
- Conteneurs : utilisateur non-root, images slim, **aucun port Postgres ou Redis publié sur l'hôte**, mot de passe Redis obligatoire même en réseau interne.

**Audit et actions**
- **Journal d'activité** : toute action sur un incident (y compris la consultation et les cases du playbook) écrit une ligne dans `incident_activity`, dans la même transaction que l'action elle-même. La métrique « temps de réponse moyen » du dashboard est calculée depuis ce journal (délai entre `created` et le premier `acknowledged`).
- **Terminal (futur)** : l'API ne doit JAMAIS exécuter de commandes système arbitraires. Le front enverra un ID d'action prédéfini, le backend exécutera via les SDK officiels (boto3 etc.). Jamais `os.system()`, jamais `subprocess` avec input utilisateur.

### 12. Contraintes de coût et d'hébergement

- **Dépense nulle par défaut** : aucun service payant ne doit être nécessaire pour faire tourner le projet.
- La stack sans LLM doit tenir dans environ 2 à 3 Go de RAM. Mesure-le avec `docker stats` et note les chiffres dans le README.
- Aucun hébergement prévu pour l'instant : démo locale via `docker compose up` et le simulateur. Aucune dépendance à un fournisseur cloud pour fonctionner.
- Ollama est hors périmètre pour le moment.

### 13. Préparer la suite (ne PAS implémenter, mais ne rien bloquer)

Ces fonctionnalités arrivent en Phase 2 et 3. Ne les code pas, mais vérifie que ton architecture permettra de les ajouter sans refonte, et signale-moi tout point qui poserait problème :
- **Vérification « c'était toi ? »** : un message Slack envoyé à l'utilisateur concerné par un événement (connexion inhabituelle, nouvelle clé), dont la réponse Oui / Non classe ou escalade l'incident et s'inscrit dans `incident_activity`. L'incident doit donc pouvoir être relié à une identité (email, login GitHub) via les champs OCSF `actor`.
- **Règles de suppression** : un bouton « Faux positif » qui crée une règle propre à l'organisation, avec justification et date d'expiration, appliquée par l'Agent Triage.
- **Export de preuves** : dossier SOC 2 / ISO 27001 / NIS2 généré depuis `incident_activity`, puis envoi vers Vanta / Drata.
- **Kit notification 72 h** : minuteur et brouillon de notification CNIL quand un incident touche des données personnelles.
- **Astreinte et escalade** : une personne de garde par semaine, escalade automatique si un critique n'est pas pris en charge à temps.
- **Posture cloud** : intégration de Prowler (open source) pour afficher la configuration risquée à côté des incidents.
- **Actions de réponse réversibles** : révoquer un token, désactiver une clé, via un rôle « réponse » séparé que le client active volontairement. Le rôle par défaut reste en lecture seule.

---

## Règles de travail

1. **Explications** : à chaque étape terminée (fichier, module, composant), explique ce que tu as fait et comment le code fonctionne — de manière claire et pédagogique
2. **Commits** : les commits sont faits au nom de **Maxime** uniquement. Aucune mention de Claude, ni en co-auteur, ni dans les messages de commit, ni nulle part. Ne commite que quand on te le demande explicitement.
3. **Lis d'abord** : lis `CLAUDE.md`, `spec.md` et le design system avant de coder. Le design system est la source de vérité pour tout choix visuel.
4. **Ne casse pas le front** : les composants dans `components/` sont terminés. Tu les alimentes en données, tu ne les modifies pas (sauf pour brancher les vrais handlers sur l'API).
5. **Découpage** : la Phase 1 est réalisée en trois prompts successifs (plan, cœur, intégration). Ne fais que ce que le prompt en cours demande.
6. **Sécurité d'abord** : les tests de sécurité du webhook et d'isolation multi-organisations sont écrits avant le code qu'ils vérifient. Voir section 11.
7. **Arrêts réguliers** : à la fin de chaque étape d'un prompt, arrête-toi : explique ce que tu as fait, comment le lancer et le tester, et attends mon feu vert avant de passer à la suivante.
8. **Écarts** : si tu dois t'écarter de ce document (incohérence, meilleure solution, contrainte technique), dis-le avant de le faire et note la décision dans `docs/phase1/decisions.md`.

---

## Livrables attendus

À la fin de cette phase, `docker compose up` doit lancer :
- PostgreSQL avec pgvector et toutes les tables
- Redis avec les streams configurés
- L'API FastAPI servant tous les endpoints
- Les agents Triage et Analyst traitant les events
- Le front Next.js connecté à la vraie API, affichant de vraies données
- `python -m scripts.seed_demo --scenario night` qui alimente tout le produit via le vrai pipeline, sans aucune clé API ni compte externe
- `python -m scripts.preview_texts` qui affiche les textes de tous les scénarios
- Optionnel : avec `GEMINI_API_KEY` renseigné, les incidents de démo affichent un « Résumé IA », et tout le reste continue de fonctionner sans la clé
- Aucun port Postgres ou Redis exposé sur l'hôte

Le front doit fonctionner exactement comme avant visuellement, mais alimenté par le backend au lieu des mocks.
