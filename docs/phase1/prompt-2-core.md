# ClearSOC — Phase 1 — Prompt 2/3 : Le cœur

Tu construis le cœur du backend : tout ce qui touche à la sécurité, aux données et à l'intelligence du produit. C'est la partie où une erreur coûte le plus cher, donc la rigueur passe avant la vitesse.

## Avant de commencer

Relis `docs/phase1/phase1-spec.md` (la référence), `docs/phase1/plan.md` (le plan validé) et `docs/phase1/decisions.md` s'il existe. Si quelque chose a changé depuis le plan, dis-le avant de coder.

## Étapes

Fais-les dans l'ordre. **Arrête-toi à la fin de chacune** : explique ce que tu as fait et comment le code fonctionne, donne les commandes pour le lancer et le tester, puis attends mon feu vert.

**2.1 — Vulnérabilités et outillage**
- Analyse et corrige les 2 vulnérabilités (1 haute, 1 critique) signalées par `npm install` sur `apps/web`. Explique d'où elles venaient et ce que tu as fait. Vérifie que le front fonctionne toujours (`npm run typecheck`, `npm run build`).
- Mets en place l'outillage Python (gestion des dépendances verrouillées, lint, formatage, tests), le scan de secrets en pre-commit (gitleaks), `pip-audit`, et un `.gitignore` complet (aucun `.env`).

**2.2 — Base de données et isolation** (spec sections 2 et 11)
- Modèles SQLAlchemy, migration Alembic initiale avec pgvector, index.
- La **couche d'accès unique** qui impose `organization_id`, et le Row-Level Security PostgreSQL si c'est faisable proprement.
- Le trigger qui rend `incident_activity` append-only.
- Le job de purge des `raw_events` de plus de 7 jours.
- **Écris d'abord les tests d'isolation** entre organisations, puis le code qui les fait passer.

**2.3 — Format commun et file de messages** (spec sections 4 et 6)
- Le schéma Pydantic OCSF (`packages/shared/ocsf.py`).
- L'abstraction Redis Streams (publish, subscribe en consumer group, acknowledge) et le canal de notifications.

**2.4 — Socle des connecteurs et webhook** (spec sections 4 et 11)
- `BaseConnector` complet : interface, `REQUIRED_PERMISSIONS`, contrat de `backfill(since)` reprenable, retry, rate limiting, gestion du statut de la source, publication sur `raw_events`.
- Le connecteur webhook et l'endpoint `/ingest/webhook/{source_id}`. **Écris d'abord tous les tests de sécurité de la section 11**, puis le code.
- Le stub GCP.

**2.5 — Agents** (spec section 3)
- `BaseAgent`, Agent Triage (règles `R-…` exprimées sur OCSF, dans un fichier dédié, testées une par une), Agent Analyst (regroupement, timeline), runner, stubs veille / response / briefing.
- Vérifie la règle d'or : aucune logique propre à une source dans les agents.

**2.6 — Textes des incidents** (spec sections 3 bis et 3 ter)
- L'interface `LLMProvider`, le mode dégradé et le circuit breaker, le provider `template`.
- **Les templates, au niveau d'exigence de la section 3 ter.** C'est l'étape où je serai le plus exigeant à la relecture. Prends les textes de `apps/web/src/lib/demo/incidents/` comme référence de qualité.
- Définis les **scénarios de démo comme données** (événements OCSF de chaque scénario de la section 10) dans un endroit partagé : ils servent ici aux tests golden et seront réutilisés tels quels par le simulateur au prompt 3.
- La commande `python -m scripts.preview_texts`.
- Crée `gemini.py` et `anthropic.py` comme classes vides qui lèvent `NotImplementedError` (Gemini sera implémenté au prompt 3).

**2.7 — API** (spec sections 1, 5 et 11)
- Auth complète (argon2id, access token court, refresh rotatif, cookies httpOnly, CSRF, rate limit et verrouillage sur le login), en-têtes de sécurité.
- Tous les endpoints de la section 1, aux contrats exacts des types du front, avec pagination par curseur.
- Le journal `incident_activity` écrit dans la même transaction que chaque action, et les métriques du dashboard calculées à partir de lui.
- Le flux temps réel (`/api/v1/stream`), filtré par organisation.
- Tests de chaque endpoint, y compris l'isolation (aucune donnée d'une autre organisation, y compris via `/search` et le flux temps réel).

## Fin du prompt

Quand les sept étapes sont validées, fais le point dans `docs/phase1/plan.md` : ce qui est fait, ce qui est prêt pour le prompt 3, les écarts par rapport à la spec (aussi notés dans `docs/phase1/decisions.md`), et les points de vigilance.

## Règles

- Ne fais **que** les étapes de ce prompt. Pas de connecteurs GitHub / AWS, pas de simulateur, pas de branchement du front, pas de Docker : c'est le prompt 3.
- Ne modifie pas le front, sauf pour l'étape 2.1.
- Explications claires et pédagogiques à chaque étape.
- Commits : uniquement quand je le demande, au nom de Maxime, sans aucune mention de Claude (ni co-auteur, ni message, ni nulle part).
- Si tu dois t'écarter de la spec, dis-le avant et note-le dans `docs/phase1/decisions.md`.
