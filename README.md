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

## Lancer la démo

Le simulateur rejoue un scénario (`night`, `quiet`, `ssh-bruteforce`, `exposed-key`,
`mass-download`, `cve-critical`) dans le **vrai** pipeline. C'est un client comme un autre : il
passe par l'API publique (compte de démo, source de démo) et par le webhook signé, jamais par la
base. Aucun appel vers GitHub ou AWS. Les adresses IP viennent des plages de documentation
(RFC 5737).

```bash
# 1. Le serveur doit être en mode démo (API) : DEMO_MODE=1. Jamais en production.
# 2. Choisir le mot de passe du compte de démo (il n'est écrit nulle part) :
export CLEARSOC_DEMO_PASSWORD='...'                 # PowerShell : $env:CLEARSOC_DEMO_PASSWORD = '...'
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
  et remet les numéros d'incident à 1000, pour retrouver les mêmes textes. Dans le conteneur des
  agents : `docker compose exec agents python -m scripts.simulate night --reset`.
- **Ancrage** : `--anchor now` (défaut de la commande) recale les heures pour que la fin du
  scénario tombe sur « maintenant » ; `--anchor last-night` les place dans la dernière nuit
  écoulée (23h → 8h, fuseau du compte, `--timezone`), à 8h moins 30 minutes pour la fin du
  scénario. Les écarts entre événements sont conservés. Seule l'heure de l'**événement** est dans
  le passé : la signature et l'horodatage du webhook restent ceux de l'envoi (fenêtre de ±5
  minutes inchangée). Le widget compte un incident si l'heure de son événement OU celle de sa réception tombe dans la nuit (une fois) ; une heure d'événement dans le futur est ramenée à la réception.
- **Rythme** : `--speed N` divise les attentes entre deux envois ; `--speed N` divise les
  Sur une limite de débit (429), le simulateur attend et renvoie : les
  limites ne sont jamais relevées pour lui.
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
