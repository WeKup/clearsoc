# ClearSOC

Plateforme SOC cloud-native pour petites équipes tech. Le produit, l'identité visuelle et les règles de travail sont dans
`CLAUDE.md`. Le front est décrit dans `spec.md`, et la Phase 1 (backend) dans `docs/phase1/`.

> Lancement complet (`docker compose up`) : à venir, étape 3.6.

## Prérequis

- Node.js ≥ 20.9 (front, tests e2e)
- [uv](https://docs.astral.sh/uv/) (Python : dépendances, environnement, Python 3.12)
- Docker Desktop (tests d'intégration avec de vrais Postgres et Redis)

## Python (API, agents, paquets partagés)

```bash
uv sync                                   # installe tout le workspace dans .venv (Python 3.12, lockfile uv.lock)
uv run pre-commit install                 # active les contrôles au commit (gitleaks, ruff, mypy, lockfile)

uv run pytest                             # tous les tests (Docker doit tourner)
uv run pytest -m "not docker"             # sans Docker
uv run pytest -m timing                   # mesures de temps (hors suite par défaut)
uv run ruff check . && uv run ruff format --check .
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

## Front (`apps/web`)

```bash
cd apps/web
npm install
npm run dev          # http://localhost:3000
npm run typecheck
npm run lint         # ESLint (config officielle Next : core-web-vitals + TypeScript)
npm run build
```

## Régression visuelle (`e2e`)

```bash
cd e2e
npm install
npx playwright install chromium
npm run visual         # captures de chaque écran comparées aux références, console, comportements
npm run visual:update  # régénère les références, uniquement après relecture des différences
npm run dev-checks     # en `next dev` : aucune erreur d'hydratation ni console (avec et sans reduced motion)
```

## Configuration

Copier `config/config.env.example` en `config/config.env` (ignoré par git) et remplacer chaque `change-me`.
Aucun secret n'est versionné : gitleaks bloque le commit sinon.
