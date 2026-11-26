# ClearSOC

Plateforme SOC cloud-native pour petites équipes tech. Le produit, l'identité visuelle et les règles de travail sont dans
`CLAUDE.md`. Le front est décrit dans `spec.md`, et la Phase 1 (backend) dans `docs/phase1/`.

## Docker : tout ClearSOC en une commande

Prérequis : Docker Desktop (Compose v2) et [uv](https://docs.astral.sh/uv/), qui fournit Python 3.12 pour
le script de premier lancement (le `python` du système est souvent trop ancien : 3.7 sous Windows,
le script le dit clairement et s'arrête).

```bash
uv run python scripts/init_env.py # UNE fois : génère tous les secrets dans .env (jamais commité)
docker compose up -d --build      # http://localhost:3000 → créer un compte sur /register
```

**Démo** (scénario `night` placé dans la nuit dernière) :

```bash
docker compose --profile demo up -d --build
docker compose logs -f simulate     # avancement ; « Terminé » quand tout est envoyé
```

**Voir la démo dans l'interface**

1. Ouvrir **http://localhost:3000** et **pas** `http://127.0.0.1:3000`. L'API compare l'origine
   de chaque requête à `APP_ORIGIN` : depuis 127.0.0.1, la connexion est refusée.
2. Se connecter avec le compte de démo, que le simulateur crée lui-même :
   - identifiant : `demo@clearsoc.example` ;
   - mot de passe : la valeur de `CLEARSOC_DEMO_PASSWORD` dans **votre** fichier `.env`, à la
     racine du dépôt. `scripts/init_env.py` l'a générée au premier lancement ; elle n'est écrite
     nulle part ailleurs et n'est jamais commitée. Pour l'afficher :
     `grep CLEARSOC_DEMO_PASSWORD .env` (PowerShell : `Select-String CLEARSOC_DEMO_PASSWORD .env`).
3. Le tableau de bord se remplit au fil de l'envoi. La démo `night` met **environ 4 min 30** à
   être complète : le simulateur respecte la limite de débit du webhook (300 événements par
   minute et par IP). À la fin, « Pendant que tu dormais » affiche **2 critiques et 5 à
   vérifier**, sur la nuit dernière (23h → 8h, heure de Paris).

Rejouer, ou jouer un autre scénario (le compte de démo est remis à zéro, `--reset`) :

```bash
docker compose --profile demo run --rm simulate
docker compose --profile demo run --rm simulate python -m scripts.simulate quiet --anchor last-night --reset
```

Le mode démo n'existe que dans le profil `demo`, sur une API à part (`api-demo`) que seul le
simulateur peut joindre : le front parle toujours à l'API normale, jamais en mode démo. Revenir au
lancement normal : `docker compose --profile demo down`, puis `docker compose up -d`.

### Ce qui tourne

| Service | Rôle | Réseaux | Mémoire max |
|---|---|---|---|
| `edge` | point d'entrée nginx, **seul port publié** (`127.0.0.1:3000`) | public, app | 48 Mo |
| `web` | front Next.js (serveur autonome) | app | 320 Mo |
| `api` | API FastAPI, rôle `clearsoc_api` | app, data | 320 Mo |
| `agents` | Triage, Analyst, poller, purge ; rôle `clearsoc_agents` | data, egress | 384 Mo |
| `postgres` | PostgreSQL 16 + pgvector, aucun port publié | data | 512 Mo |
| `redis` | Redis 7 avec mot de passe, aucun port publié | data | 192 Mo |
| `migrate` | ponctuel : migrations puis activation des rôles (seul à avoir l'URL d'administration) | data | 192 Mo |
| `api-demo`, `simulate` | profil `demo` seulement | data | 256 + 192 Mo |

`data` et `app` sont des réseaux internes, sans accès à l'extérieur. Seuls les agents sortent, vers
GitHub et AWS (`egress`). Chaque conteneur tourne sans root, sans aucune capacité Linux, avec
`no-new-privileges` et un système de fichiers en lecture seule, et ne reçoit que ses propres
variables (vérifié par `tests/deploy/`).

**Agents bloqués** : les agents n'ont pas de port, ils écrivent une **pulsation** (fichier dans
`/tmp`) tant que chaque job progresse. Un job bloqué sans planter (appel réseau ou base qui ne
répond plus pendant 15 min), ou une boucle figée, arrête la pulsation : le conteneur passe
`unhealthy`, et le chien de garde termine le processus au bout de 60 s. Docker le relance, car
il ne redémarre pas de lui-même un conteneur seulement `unhealthy`.

**Mémoire mesurée** (`docker stats`, Docker Desktop sous Windows, après la démo `night` et le
parcours des écrans) : **≈ 400 Mo** pour toute la stack, démo comprise (api 103, api-demo 102,
agents 74, postgres 64, web 49, redis 4, edge 2). Plafond total des limites : 2,4 Go.

### Chemins et adresse du client

- `http://localhost:3000/api/v1/ingest/webhook/<id>` : edge l'envoie **directement à l'API**. Le
  webhook ne passe jamais par le front. C'est l'URL qu'affiche le formulaire de source webhook
  (`WEBHOOK_BASE_URL`).
- Tout le reste va au front, qui réécrit `/api/v1/<liste blanche>` vers l'API.
- edge **remplace** `X-Forwarded-For` par l'adresse de son pair. Le débit et le verrouillage voient
  donc la vraie adresse du client sur les deux chemins, et un en-tête falsifié ne contourne rien
  (`TRUSTED_PROXY_HOPS=1`, vérifié par le test de fumée). Sous Docker Desktop, cette adresse est
  celle de la passerelle Docker de l'hôte (par exemple 172.x.0.1).
- Ouvrir l'application par `http://localhost:3000`, **pas** `127.0.0.1` : l'API compare l'en-tête
  `Origin` à `APP_ORIGIN`. Autre port : mettre `CLEARSOC_PORT=3100` et
  `APP_ORIGIN=http://localhost:3100` dans `.env`.

### HTTP local et HTTPS

En local, le front est servi en **http** : les cookies `__Host-` / `Secure` sont acceptés sur
`http://localhost` par Chrome et Firefox (pas par Safari). HSTS et `upgrade-insecure-requests`
sont **désactivés**, sinon le navigateur basculerait localhost en https. Pour un déploiement en
HTTPS : `CLEARSOC_HTTPS=1` (HSTS sur toutes les réponses, `upgrade-insecure-requests` dans la CSP)
et `APP_ORIGIN=https://…` dans `.env`. Le TLS se termine dans edge, ce qui garde un seul proxy de
confiance. Cette configuration TLS n'est pas fournie en Phase 1.

### Secrets, données, mises à jour

- `.env` est créé une seule fois, et `init_env.py` refuse de l'écraser. À chaque `up`, `migrate`
  réapplique les mots de passe des rôles depuis `.env`. Changer `JWT_SECRET` déconnecte tout le
  monde. `ENCRYPTION_KEY` se fait tourner en mettant la nouvelle clé en premier, séparée de
  l'ancienne par une virgule. `DB_PASSWORD` n'est lu qu'à la création du volume.
- Les données sont dans les volumes `postgres-data` et `redis-data`. `docker compose down -v`
  **efface tout**.
- La base de géolocalisation est **dans l'image des agents**, téléchargée pendant la construction,
  jamais au démarrage (ClearSOC démarre sans réseau). Pour la mettre à jour :
  `docker compose build --build-arg GEOIP_REFRESH=2026-12 agents`, puis `docker compose up -d`.
  Attribution : « IP Geolocation by DB-IP », CC BY 4.0 (`NOTICE.md` dans l'image).
- PostgreSQL ne journalise ni les requêtes ni leurs paramètres. Ne pas activer pgaudit ni
  `log_parameter` : le webhook envoie des valeurs de clés en paramètre lié.

### Vérifier

```bash
uv run pytest tests/deploy                              # configuration (sans Docker, sauf le contexte de build)
uv run pytest tests/deploy/test_stack.py -m stack -s    # test de fumée : stack complète, démo, IP, mémoire (≈ 10 min)
```

## Prérequis

- Node.js ≥ 20.9 (front, tests e2e)
- [uv](https://docs.astral.sh/uv/) (Python : dépendances, environnement, Python 3.12)
- Docker Desktop (tests d'intégration avec de vrais Postgres et Redis)

## Python (API, agents, paquets partagés)

```bash
uv sync                                   # installe tout le workspace dans .venv (Python 3.12, lockfile uv.lock)
uv run pre-commit install                 # active les contrôles au commit (gitleaks, ruff, mypy, lockfile)

uv run pytest                             # tous les tests (Docker doit tourner)
uv run pytest -m "not docker and not timing and not live_github and not live_aws and not stack"  # sans Docker
# Attention : -m REMPLACE le filtre par défaut (pyproject.toml : sans timing, live_*, stack). Pour garder
# cette exclusion en retirant docker, il faut la répéter, comme ci-dessus.
uv run pytest -m timing                   # mesures de temps (hors suite par défaut)
uv run ruff check .
uv run ruff format --check .
uv run mypy                               # typage strict
uv run pre-commit run --all-files         # tous les contrôles du commit, sur tout le dépôt
uv run python -m scripts.audit            # vulnérabilités : pip-audit + npm audit (seuil high)
uv run python -m scripts.refresh_geoip    # installe / met à jour la base de géolocalisation (DB-IP Lite)
```

### Géolocalisation et licence

La position d'origine des attaques vient d'une base **locale** (DB-IP Lite, ~120 Mo, `data/geoip/`,
non versionnée) : aucune adresse IP de client n'est envoyée à un service externe. Le script
`refresh_geoip` est le seul appel réseau, il télécharge le fichier mensuel public. Sans base, le
produit fonctionne et les attaques n'ont simplement pas de position. Licence **CC BY 4.0** :
l'attribution « IP Geolocation by DB-IP » (lien <https://db-ip.com>) figure sur la carte des
attaques et dans `docs/NOTICE.md`.

## Lancer la démo

Le simulateur rejoue un scénario (`night`, `quiet`, `ssh-bruteforce`, `exposed-key`,
`mass-download`, `cve-critical`) dans le **vrai** pipeline. C'est un client comme un autre : il
passe par l'API publique (compte de démo, source de démo) et par le webhook signé, jamais par la
base. Aucun appel vers GitHub ou AWS. Les adresses IP viennent des plages de documentation
(RFC 5737).

```bash
# 1. Le serveur doit être en mode démo (API) : DEMO_MODE=1. Jamais en production.
# 2. Choisir le mot de passe du compte de démo (il n'est écrit nulle part) :
# bash / zsh :
export CLEARSOC_DEMO_PASSWORD='...'
# PowerShell (pas de `&&` ni de `export`) :
$env:CLEARSOC_DEMO_PASSWORD = '...'
# 3. Commande de démo : la nuit simulée est placée dans la NUIT PRÉCÉDENTE (23h → 8h), pour que
#    « Pendant que tu dormais » affiche 2 critiques et 5 à vérifier, 3 600 fois plus vite :
uv run python -m scripts.simulate night --anchor last-night --reset
# Autres usages :
uv run python -m scripts.simulate exposed-key --speed 60      # événements datés « maintenant »
uv run python -m scripts.simulate night --anchor last-night --timezone America/New_York
```

Se connecter ensuite à l'application avec `demo@clearsoc.example` (ou `CLEARSOC_DEMO_EMAIL`) et le
mot de passe choisi. Résultats attendus (avec `--anchor last-night`, le fuseau du compte étant
Europe/Paris par défaut) : `night` donne 2 incidents critiques et 5 à surveiller,
`exposed-key` un seul incident critique, `quiet` aucun (« Nuit calme »).

- **Rejouer** : sans `--reset`, le simulateur refuse de rejouer si des incidents existent déjà
  (il les doublerait). `--reset` supprime uniquement les sources et incidents **de démo** du
  compte, jamais une donnée réelle ; il demande `DATABASE_MAINTENANCE_URL` (rôle de maintenance)
  et remet les numéros d'incident à 1000, pour retrouver les mêmes textes. Sous Docker :
  `docker compose --profile demo run --rm simulate` (voir « Docker »).
- **Ancrage** : `--anchor now` (défaut de la commande) recale les heures pour que la fin du
  scénario tombe sur « maintenant » ; `--anchor last-night` les place dans la dernière nuit
  écoulée (23h → 8h, fuseau du compte, `--timezone`), à 8h moins 30 minutes pour la fin du
  scénario. Les écarts entre événements sont conservés. Seule l'heure de l'**événement** est dans
  le passé : la signature et l'horodatage du webhook restent ceux de l'envoi (fenêtre de ±5
  minutes inchangée). Le widget compte un incident si l'heure de son événement OU celle de sa réception tombe dans la nuit (une fois) ; une heure d'événement dans le futur est ramenée à la réception.
- **Rythme** : `--speed N` divise les attentes entre deux envois (3 600 par défaut). Sur une
  limite de débit (429), le simulateur attend et renvoie : les limites ne sont jamais relevées
  pour lui.
- **Compte dédié** : utilisez-le pour la démo uniquement. Les sources de démo sont marquées à la
  création (`is_demo`), un drapeau que rien ne peut modifier ensuite.
- Variables : `CLEARSOC_DEMO_PASSWORD` (obligatoire), `CLEARSOC_DEMO_EMAIL`, `CLEARSOC_API_URL`
  (défaut `http://127.0.0.1:8000`), `APP_ORIGIN`.

## Front (`apps/web`)

```bash
cd apps/web
npm install
npm run dev          # http://localhost:3000
npm run typecheck
npm run lint         # ESLint (config officielle Next : core-web-vitals + TypeScript)
npm run build
```

## Tests de bout en bout et référence visuelle (`e2e`)

Les tests Playwright visent la **stack Docker** (le vrai `compose.yml`, dans un projet à part
`clearsoc-e2e`, port 3391, secrets neufs : votre stack locale n'est pas touchée). À chaque lancement
la pile repart de zéro, rejoue la démo `night` (≈ 4 min 30) puis le scénario `hostile` dans un autre
compte, et se supprime à la fin. Docker et [uv](https://docs.astral.sh/uv/) doivent être installés.

```bash
cd e2e
npm install
npx playwright install chromium
npm run stack          # tout : captures bureau + mobile, parcours, sécurité, mobile (≈ 12 min)
npm run stack:update   # régénère les captures de référence, uniquement après relecture du diff
npm run live           # développement rapide contre une stack locale démarrée à part (e2e/live)
```

PowerShell : mêmes commandes. Pour itérer sans reconstruire ni rejouer la démo :
`$env:E2E_KEEP = "1"` (garde la stack allumée) puis `$env:E2E_REUSE = "1"` (ne rejoue pas la démo ;
les statuts déjà changés restent changés, jamais pour une validation). Arrêt :
`docker compose -p clearsoc-e2e --env-file e2e/.stack/stack.env --profile demo down -v`.

Les captures (`e2e/stack/__screenshots__/`) sont prises sur `night` avec l'horloge du navigateur
figée ; les heures d'ingestion, qui dépendent de l'instant du lancement, sont masquées. Elles sont
valables pour l'heure d'hiver (CET) : voir l'en-tête de `e2e/stack/visual.spec.ts`.

## Intégration continue

`.github/workflows/ci.yml` (à chaque push) : ruff, mypy, la suite Python (Docker du runner pour les
tests `docker`), `tsc`, ESLint, Vitest et gitleaks. Actions épinglées par SHA, `contents: read`,
aucun secret. La stack Docker complète (`pytest -m stack`) et les e2e restent **en local** : ils
construisent six images et rejouent la démo, trop lourd à chaque push.

## Configuration

Sous Docker, **seul le fichier `.env`** compte : `uv run python scripts/init_env.py` le génère (secrets
aléatoires, jamais écrasé, jamais commité) et `compose.yml` fixe le reste. Aucun code ne lit
`config/config.env`. Aucun secret n'est versionné : gitleaks bloque le commit sinon.

`config/config.env.example` n'est qu'un **catalogue commenté des variables** (nom, rôle, valeur type) :
à lire, pas à copier.

### Variables pour `e2e/live` (développement rapide, sans Docker pour ClearSOC)

`e2e/live` vise une API lancée à la main sur `:8000` et un front servi par Playwright sur `:3100`.
Il faut un Postgres (`pgvector/pgvector:pg16`) et un Redis liés à 127.0.0.1, puis, dans le shell
(PowerShell : `$env:NOM = "valeur"`) :

| Étape | Variables |
|---|---|
| Migrations (`uv run python -m clearsoc_db.migrate`) | `DATABASE_ADMIN_URL` |
| Activer les rôles (`uv run python -m clearsoc_db.roles`) | `DATABASE_ADMIN_URL`, `DB_API_PASSWORD`, `DB_AGENTS_PASSWORD`, `DB_MAINTENANCE_PASSWORD` (24 à 128 caractères parmi `A-Z a-z 0-9 _ -`) |
| API (`uv run uvicorn clearsoc_api.app:create_app_from_env --factory --port 8000`) | `DATABASE_API_URL` (rôle `clearsoc_api`), `REDIS_URL`, `ENCRYPTION_KEY`, `JWT_SECRET` (≥ 32 octets), `APP_ORIGIN=http://localhost:3100`, `DEMO_MODE=1` |
| Front (`npm run build` dans `apps/web`) | `API_INTERNAL_URL=http://127.0.0.1:8000` (figé **au build**) |
| Tests (`npm run live` dans `e2e`) | `CLEARSOC_DEMO_PASSWORD` (écrans : sans lui ils sont ignorés), `CLEARSOC_DEMO_EMAIL` (défaut `demo@clearsoc.example`), `API_URL` (défaut `http://localhost:8000`), `SHOTS_DIR` (captures, facultatif) |

Les écrans de `e2e/live/screens.spec.ts` supposent le scénario `night` déjà rejoué
(`uv run python -m scripts.simulate night --anchor last-night --reset`, voir « Lancer la démo »).
Les tests d'authentification créent leurs propres comptes.
