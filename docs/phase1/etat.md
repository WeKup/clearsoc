# ClearSOC — Phase 1 — État (à lire à la place du plan et de la spec)

> Mis à jour le 2026-11-08, fin de l'étape 2.7. Détails et preuves : `decisions.md` (qui l'emporte sur la spec et le plan). Contrat des connecteurs : `docs/connector-template.md`.

## Où on en est

Faites : 2.1 (Next 16), 2.2 (outillage uv, ruff, mypy strict, pre-commit, gitleaks), 2.3 (base, RLS forcée, journal chaîné), 2.4 (OCSF borné, Redis Streams), 2.5 (webhook signé, `ingest()`), 2.6 (règles, Triage, Analyst, corrélation, attaques, runner), 2.7 (`LLMProvider`, templates, KEV, scénarios). Suite : `uv run pytest` (≈ 870 tests, Docker requis pour les tests marqués `docker`). Textes relus : `docs/phase1/preview-textes.md` (`uv run python -m scripts.preview_texts`).

Reste : **2.8** API · 3.1 GitHub · 3.2 AWS · 3.3 géoloc · 3.4 simulateur · 3.5 front · 3.6 Docker · 3.7 e2e · 3.8 Gemini.

## Décisions qui comptent pour la suite

- **2.8 API** :
  - l'incident porte déjà `title` (rédigé, ≤ 80), `summary_json`, `reasoning`, `playbook_json` et `text_source` ; l'API les sert tels quels (D-8 : forme plate + `status`) ;
  - le titre brut est dans `alerts.title` et `incident_timeline.title` ;
  - `public_id` = `inc-{number}`. Ne jamais lire `incident.public_id` après un flush en async (colonne calculée, `MissingGreenlet`) ;
  - sessions uniquement par `tenant_session(org)` ; IDOR → 404 ; tests IDOR écrits avant les routes.
- **3.1 / 3.2 connecteurs** :
  - remplir les champs lus par les règles et les templates (tableaux de `connector-template.md`) : `finding.credential_uid`, `validity`, `file_path`, `commit_uid`, `package`, `resource.visibility`, `count` / `start_time` / `end_time`, `actor.credential_uid` ;
  - titres de finding **en français** pour les types connus ;
  - pour corréler une clé exposée et son usage, **le même identifiant des deux côtés** (ID de clé, jamais le secret) ;
  - les noms de fournisseurs vivent dans `clearsoc_shared` (`regions.py`, `redact.py`, `credentials.py`), jamais dans les agents (test d'architecture).
- **3.4 simulateur** :
  - les scénarios sont `scripts/scenarios/*.json` (OCSF, IP RFC 5737, géoloc fournie), à rejouer tels quels par `ingest()` en décalant les heures sur `anchor` ;
  - `night` = 2 critiques / 5 warnings / 2 sources sans incident, `quiet` = 0 incident (vérifié par le vrai pipeline dans `test_scenarios_pipeline.py`).
- **3.8 Gemini** :
  - `TextGenerator` (repli, disjoncteur, politique `allowed`) et `masking.py` sont prêts et testés ; `gemini.py` lève `NotImplementedError` et `LLM_PROVIDER=gemini` est refusé au démarrage, à lever à cette étape ;
  - la sortie passe par `IncidentText` (même contrôle que les templates) et ne remplace jamais `title`, la sévérité ni le statut ;
  - free tier : sources `is_demo` seulement.

## Pièges connus

- **Variantes de texte liées au numéro d'incident** : deux lancements du simulateur ne donnent les mêmes textes que si les numéros sont les mêmes (3.4, avec `--reset`).
- **Brute force** : une alerte porte un minimum (« au moins N échecs en 5 min »), pas un total. Le texte n'est régénéré qu'au rattachement d'une nouvelle alerte.
- **KEV** : instantané local (`llm/data/cisa_kev.json`, 2026.11.06). Le rafraîchir (`python -m scripts.refresh_kev`) peut changer les golden : c'est voulu, relire le diff.
- **Golden** : après une modification voulue d'un template, `--snapshot-update` puis relire le diff et l'aperçu.
- **Échappements sous Windows** : écrire les espaces insécables en ` ` dans le code ; un caractère invisible littéral fait échouer le test d'architecture (Trojan Source).
- **Webhook derrière le proxy Next** : la limite de débit voit l'IP du proxy (à trancher en 3.5/3.6).
- **Poller** : `poller_list_sources()` expose des UUID de sources à tout le rôle applicatif ; séparer les rôles API et agents en 3.6.
- `uv` doit être dans le PATH pour le hook mypy de pre-commit.
