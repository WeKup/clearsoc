# ClearSOC — Phase 1 — État (à lire à la place du plan et de la spec)

> Mis à jour le 2026-11-10, étape 2.8 terminée (parties A, B et C : rôles, auth, endpoints, journal, métriques, SSE). Détails et preuves : `decisions.md` (qui l'emporte sur la spec et le plan). Contrat des connecteurs : `docs/connector-template.md`.

## Où on en est

Faites : 2.1 (Next 16), 2.2 (outillage uv, ruff, mypy strict, pre-commit, gitleaks), 2.3 (base, RLS forcée, journal chaîné), 2.4 (OCSF borné, Redis Streams), 2.5 (webhook signé, `ingest()`), 2.6 (règles, Triage, Analyst, corrélation, attaques, runner), 2.7 (`LLMProvider`, templates, KEV, scénarios). Suite : `uv run pytest` (≈ 870 tests, Docker requis pour les tests marqués `docker`). Textes relus : `docs/phase1/preview-textes.md` (`uv run python -m scripts.preview_texts`).

Faite aussi : **2.8** API (A rôles et auth, B endpoints et contrat, C journal atomique, métriques, SSE). Suite : 1 429 tests verts, 4 xfail (rappel RFC 5737), 2 désélectionnés (`live_*`). Rien n'est commité : découpage proposé en 3 commits dans le rapport de fin de 2.8.

Reste : 3.1 GitHub · 3.2 AWS · 3.3 géoloc · 3.4 simulateur · 3.5 front · 3.6 Docker · 3.7 e2e · 3.8 Gemini.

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
  - SSE : journal Redis plafonné par organisation (`clearsoc_queue.pubsub`, `notify` / `read` / `window`), et non plus pub/sub ; messages `{type, id}` avec identifiant public ; `reset` et `session.ended` ; types `ApiStreamEvent` / `ApiStreamControl` dans `types.ts` ;
  - réglages `StreamSettings` (heartbeat 15 s, 5 connexions par utilisateur, 100 événements rejoués, 1 000 gardés) ;
  - l'incident porte `title` (rédigé, ≤ 80), `summary_json`, `reasoning`, `playbook_json` et `text_source` ; le titre brut est dans `alerts.title` et `incident_timeline.title` ;
  - `public_id` = `inc-{number}`. Ne jamais lire `incident.public_id` après un flush en async (colonne calculée, `MissingGreenlet`) ;
  - sessions uniquement par `tenant_session(org)` (ou `mutation`) ; IDOR → 404.
- **3.5 front, conditions venues de 2.8** :
  - un 409 `invalid_transition` (statut déjà atteint, souvent par un collègue) = « déjà fait » : relire l'incident, ne pas afficher d'erreur ;
  - SSE : sur un événement, relire la ressource par l'API ; sur `reset`, tout recharger ; sur `session.ended`, rafraîchir la session puis se reconnecter ; relire `/attacks` sur `incident.created` (pas d'événement d'attaque) ;
  - `lastSyncAt` peut être `null` ; sérialiser le refresh entre onglets.
- **3.1 / 3.2 connecteurs** :
  - fournir la **CVE explicitement** dans l'événement normalisé (`vulnerabilities[].cve.uid`) : l'API la tire aujourd'hui du titre, faute de colonne ;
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
- **Derrière le proxy Next** (3.5/3.6) : mettre `TRUSTED_PROXY_HOPS=1`, sinon débit et verrouillage voient l'IP du proxy (jamais plus que le nombre réel de proxys).
- **FastAPI 0.162** : `app.routes` ne liste plus les routes des routeurs inclus (`_IncludedRouter`) ; parcourir avec `fastapi.routing.iter_route_contexts`.
- **Échappements** : un `\u202e` écrit dans un fichier peut devenir le caractère lui-même selon l'outil d'écriture ; relancer `test_architecture.py` (caractères cachés) après avoir écrit des tests Unicode.
- **Exceptions** : `UnexpectedErrors` (middleware) les transforme en 500 sans détail ; ne jamais journaliser le message d'une exception, seulement son type.
- **Deux refresh simultanés** (deux onglets) = réutilisation détectée, session révoquée : le front (3.5) doit sérialiser le refresh.
- **Simulateur (3.4)** : il tourne dans le conteneur agents, dont le rôle ne peut créer ni organisation ni source de démo. Chemin à trancher en 3.4.
- **Tests** : préparer les données avec `seed_sessions`, jamais avec le rôle vérifié (aucun rôle n'a tous les droits).
- **Actions de réponse (Phase 3)** : à l'exécution réelle, refuser les plages RFC 5737 hors démo ; le test `xfail(strict=True)` `test_documentation_ranges_are_refused_outside_the_demo` le rappelle.
- **Tester un flux SSE** : `httpx.ASGITransport` attend la fin du corps ; utiliser `apps/api/tests/sse_support.py` (client ASGI direct).
- **Redis Streams** : `max-deleted-entry-id` ne bouge pas quand `MAXLEN` tronque ; comparer `entries-added` et `length`.
- **Annulation et nettoyage** : dans un générateur de `StreamingResponse`, un `await` du `finally` doit être protégé (`anyio.CancelScope(shield=True)`), sinon il est annulé lui aussi.
- **gitleaks** : binaire du hook pre-commit (`~/.cache/pre-commit/*/golangenv-default/bin/gitleaks.exe`) ; scanner une copie des fichiers du dépôt (`git ls-files -co --exclude-standard`), pas le dossier entier (`.venv`, `node_modules`).
- `uv` doit être dans le PATH pour le hook mypy de pre-commit.
