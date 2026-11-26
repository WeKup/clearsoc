# ClearSOC — Phase 1 — Décisions

Ce fichier note les décisions validées et les écarts par rapport à `docs/phase1/phase1-spec.md`. En cas de conflit, il l'emporte sur la spec et sur le plan.
Toute nouvelle décision y est ajoutée avec sa date.

## Validation du plan — 2026-11-01

Plan `docs/phase1/plan.md` validé. **Toutes les recommandations D-1 à D-28 sont adoptées**, avec les exceptions et ajouts ci-dessous.
La numérotation des étapes du plan (8 étapes par prompt) fait foi. Les fichiers `prompt-2-core.md` et `prompt-3-integration.md` utilisent une numérotation différente : on ne la suit pas.

| Étape du plan | Équivalent dans `prompt-2-core.md` |
|---|---|
| 2.1 Vulnérabilités npm | 2.1, première moitié |
| 2.2 Outillage | 2.1, seconde moitié |
| 2.3 DB et isolation | 2.2 |
| 2.4 OCSF et file Redis | 2.3 |
| 2.5 Connecteurs et webhook | 2.4 |
| 2.6 Agents | 2.5 |
| 2.7 LLMProvider et templates | 2.6 |
| 2.8 API | 2.7 |

## Décisions (rappel bref, détails dans le plan, section 6.2)

| # | Décision |
|---|---|
| D-1 | Montée de Next.js vers la dernière 16.x (correctif des 25 avis `next` + `postcss`). **Ajouts** : vérifier la compatibilité de framer-motion, d3-geo et geist avec React 19 *avant* la montée. Capture Playwright de référence de chaque écran avant la montée, comparaison automatique après, réutilisée en 3.5. Mise à jour de `spec.md`, `CLAUDE.md` (dont la ligne « EN COURS », I-25) et du skill design system. |
| D-2 | Règles évaluées dans un ordre fixe, la première qui correspond l'emporte, et toutes celles qui ont matché sont gardées pour `reasoning`. Ordre : `R-SECRET-EXPOSED` > `R-VULN-CRITICAL` > `R-SOURCE-HIGH` > `R-BRUTEFORCE` > info. Les findings de vulnérabilité sont exclus de `R-SOURCE-HIGH`. Ajout de `R-PUBLIC-EXPOSURE` (warning) et `R-VULN-HIGH` (CVSS ≥ 7 et < 9, warning). Un secret exposé est toujours critique, y compris dans un dépôt privé. |
| D-3 | `dedupe_hash = H(org, source, class_uid, activity, src_ip ou "-", resource.uid ou id d'origine, ts/5 min)`, unique sur `(organization_id, dedupe_hash)`. Le brute force est compté avant la dédup (compteur Redis par org et IP). |
| D-4 | `organization_id NOT NULL` et RLS sur toutes les tables métier. Tables `memberships(user, org, role)` et `invitations`. `register` crée l'utilisateur et son organisation. |
| D-5 | `public_id` `inc-NNNN` par organisation, à partir de 1000, UUID interne en clé primaire. **Ajout** : séquence sans course, par un compteur par organisation verrouillé (`UPDATE … RETURNING` sur une ligne de compteur), jamais `max()+1`. Test avec des créations concurrentes. |
| D-6 | `users.timezone` (défaut `Europe/Paris`). La fenêtre court de 23h à 8h, heure locale, de la dernière nuit. **Règle finale (3.5 C)** : un incident est compté dans la nuit si l'heure de son événement (`first_seen`) OU celle de sa réception (`created_at`) tombe dans la fenêtre, une seule fois ; une heure d'événement dans le futur (au-delà de 5 minutes) est ramenée à la réception à l'ingestion (`clamp_future`). Voir « Étape 3.5 — Partie C ». `safeSources` = sources online/syncing sans incident critique ni warning pendant la fenêtre. |
| D-7 | `/dashboard` renvoie des nombres bruts. La mise en forme se fait côté front. |
| D-8 | `IncidentDetail` plat + `status`. Adaptateur dans `lib/api.ts`. Tests de contrat contre un JSON Schema généré depuis les types TS. |
| D-9 | Modifications de composants autorisées selon la liste du plan (props et branchement uniquement, aucun changement visuel). |
| D-10 | Cookie d'accès `__Host-`, `SameSite=Lax`. Refresh en `SameSite=Strict`, limité au chemin `/api/v1/auth/refresh`. **Correction** : un cookie limité à un chemin ne peut pas porter le préfixe `__Host-` (qui exige `Path=/`), le refresh utilise donc **`__Secure-`**. CSRF par double soumission + contrôle d'`Origin`. |
| D-11 | AWS : utilisateur IAM dédié en lecture seule (Access key ID + Secret + Région). Schéma de credentials versionné pour accueillir `AssumeRole` plus tard. |
| D-12 | Voir la section dédiée ci-dessous. |
| D-13 | GCP visible dans le modal mais désactivé (« Bientôt »). `POST /sources` gcp → 422. |
| D-14 | Création d'une source webhook : mapping facultatif, puis secret affiché une seule fois. |
| D-15 | Géolocalisation par DB-IP Lite (mmdb, CC BY 4.0) par défaut, GeoLite2 si une clé de licence est fournie. **Écart à la spec** : pas d'ip-api.com. |
| D-16 | L'Analyst crée les attaques selon le mapping des classes OCSF. La cible est placée via une table statique des régions vers leurs coordonnées. |
| D-17 | **Exception** : playbook **partagé par incident**, pas par utilisateur. Table `incident_playbook_progress(incident_id, step_id, checked_by, checked_at)` avec une ligne par étape cochée (décocher supprime la ligne). Chaque coche et décoche est tracée dans `incident_activity`. **Écart à la spec**, qui demandait une progression « par utilisateur ». |
| D-18 | Invitations par lien à usage unique (token haché, 7 jours). Pas d'envoi d'e-mail en Phase 1. |
| D-19 | Le simulateur tourne dans le conteneur `agents`. `preview_texts` tourne aussi sur l'hôte. |
| D-20 | **Écart à la spec** : les connecteurs vont dans `packages/connectors/` (et non `apps/api/services/ingestion/`), et le polling tourne dans le runner des agents. |
| D-21 | **Exception** : `compose.yml` **à la racine du dépôt**. Le lancement se fait par un simple `docker compose up`. Les Dockerfiles restent dans `apps/*`, avec la racine comme contexte de build. **Écart à la spec**, qui prévoyait `docker/`. |
| D-22 | Suppression dans le journal possible uniquement par le rôle `clearsoc_maintenance`, et uniquement pour la chaîne de démo (reset du simulateur). Précisé en 2.3 : la suppression d'une organisation est hors Phase 1. |
| D-23 | Chaînage de hash (`prev_hash`, `row_hash`) par organisation sur `incident_activity`. **Ajout** : insertions sérialisées par organisation (`pg_advisory_xact_lock` sur l'organisation, dans la transaction de l'action), sinon la chaîne bifurque. Test avec des écritures concurrentes. |
| D-24 | `embedding` nullable, rien n'est généré en Phase 1. |
| D-25 | `reasoning` : 2 à 4 raisons dans le schéma, 3 visées par les templates spécialisés. |
| D-26 | Fait : la spec est dans `docs/phase1/phase1-spec.md`, les 3 prompts dans `docs/phase1/`. |
| D-27 | Vouvoiement ou tournure impersonnelle dans tous les textes générés. |
| D-28 | Pas de réouverture : une alerte liée à un incident résolu ouvre un nouvel incident. |

## D-12 — GitHub : ce qui est disponible selon le plan (vérifié le 2026-11-01)

Vérifié dans la documentation officielle GitHub :

- **Audit log via API** : « Organizations that use GitHub Enterprise Cloud can interact with the audit log using the GraphQL API and REST API. » Réservé à Enterprise Cloud.
  Source : docs.github.com, *Reviewing the audit log for your organization*.
- **Secret scanning** : gratuit et automatique sur les **dépôts publics**. Sur les dépôts privés et internes d'une organisation, il faut **GitHub Secret Protection** (option payante, sur GitHub Team ou Enterprise Cloud). **Confirmé**.
  Source : docs.github.com, *About secret scanning*.
- **Alertes Dependabot** : disponibles sur tous les plans, y compris pour les dépôts privés, sans Secret Protection ni Code Security. Activation manuelle sur les dépôts privés (dependency graph + alertes).
  Source : docs.github.com, *About Dependabot alerts*.

**Décision Phase 1** — Connecteur GitHub :
- **Socle garanti** : alertes Dependabot. Si elles sont désactivées, le message actionnable explique comment les activer.
- **Optionnel, dégradé proprement** : alertes secret scanning (dépôts publics, ou privés avec Secret Protection) et audit log (Enterprise Cloud). Si l'API répond 403 ou 404 pour une raison de plan ou de fonctionnalité désactivée, le connecteur reste `online`, la fonctionnalité est marquée indisponible et un message actionnable explique pourquoi et comment l'obtenir. Ce n'est pas une erreur de source.

**À prévoir en Phase 2** :
- Un **scan de secrets propre à ClearSOC** (contenu des commits récents, via l'API de contenu en lecture seule) pour couvrir les dépôts privés sans Secret Protection.
- Les **webhooks d'organisation GitHub** (disponibles sur tous les plans), qui fournissent les événements que l'audit log n'expose qu'aux clients Enterprise. Ils exigent une **URL publique** joignable par GitHub, donc un hébergement ou un tunnel.

## R-2 — Catalogue CISA KEV (ajout à l'étape 2.7)

- Un instantané local du catalogue CISA *Known Exploited Vulnerabilities* (JSON public) est versionné dans le dépôt, avec sa date.
- Une commande le rafraîchit : `uv run python -m scripts.refresh_kev`. C'est le seul appel sortant de la fonctionnalité, vers l'URL officielle CISA en dur, lancé à la main.
- Les templates ne peuvent écrire « activement exploitée » (ou une formulation équivalente) **que si la CVE figure dans l'instantané**. Un test de propriété vérifie qu'une CVE absente ne produit jamais cette formulation.

## Étape 2.1 — Constats (2026-11-01)

- **Origine des 2 vulnérabilités** : `next@14.2.35` (critique, 25 avis) et `postcss@8.4.x`, embarqué *dans* `next` (haute, 4 avis). Corrigé par `next@16.4.3` et `react`/`react-dom@19.3.1`. `npm audit` → 0.
- **Alternative écartée** : la ligne `15.5.28` (tag `backport`) corrige aussi les 25 avis, car la plus haute borne vulnérable est `<= 15.5.27`. On garde la 16.x validée en D-1 : ligne principale, avec les correctifs les plus rapides. La 15.x ne reçoit que des rétroportages.
- **Compatibilité React 19 vérifiée avant la montée** (dépendances de pair) : framer-motion 14.9 (`^18 || ^19`), lucide-react 1.66 (`^19` inclus), geist 1.9 (dépend seulement de `next >= 13.2`). d3-geo, topojson-client et world-atlas n'utilisent pas React.
- **Code modifié** : uniquement `app/incidents/[id]/page.tsx` et `app/[section]/page.tsx` (`params` asynchrones). Aucun composant touché. `tsconfig.json` : `jsx: react-jsx` et include `.next/dev/types`, tous deux imposés par Next 16.
- **Vérifications** : `typecheck` OK. `build` OK (17 pages, build propre reproductible). `next dev` (Turbopack) OK. **Captures visuelles : 37/37 identiques** à la référence prise sur Next 14 (desktop 1440×900 et mobile 390×844). **Console sans erreur ni avertissement** sur 8 écrans.
- **`AGENTS.md`** : `next dev` le génère par défaut. Décision : `agentRules: false` dans `next.config.mjs` (option documentée dans `node_modules/next/dist/docs/…/agentRules.md`, ajoutée en 16.3). Vérifié : au lancement, `next dev` affiche « Removed agent rules from AGENTS.md because `agentRules` is disabled » et ne recrée pas le fichier.
- **ESLint** : `apps/web/eslint.config.mjs` référence `eslint-config-next`, qui n'est pas installé. Décision : l'installer en 2.2 avec la config officielle (core-web-vitals + TypeScript), et un script `lint` = `eslint .` (`next lint` n'existe plus en v16). On ne corrige que les erreurs, et on liste les avertissements.

## Étape 2.2 — Constats (2026-11-01)

- **Workspace uv** : racine virtuelle `clearsoc` + 6 membres (`packages/{shared,db,queue,connectors}`, `apps/{api,agents}`), build `uv_build`, Python 3.12 (`.python-version`), un seul `uv.lock`. Dépendances d'exécution ajoutées pour l'instant : `asyncpg` (db) et `redis` (queue). Les autres arriveront avec le code qui les utilise.
- **Tests** : pytest en mode `importlib`, `--strict-markers`, `filterwarnings = error` (toute dépréciation fait échouer, ce qui a déjà servi : testcontainers 4.15 a déplacé ses modules vers `testcontainers.community.*`). Marqueurs `docker`, `timing`, `live_github`, `live_aws`. Les trois derniers sont exclus par défaut. Les tests `docker` **échouent** (et ne sont pas ignorés) si Docker ne tourne pas.
- **Ruff** : règles de sécurité `S` (bandit) et `BLE` (except trop large) activées.
- **gitleaks** : les règles par défaut suffisent. Aucune exception : la clé d'exemple AWS du front et le mot de passe des conteneurs de test ne déclenchent rien. Historique complet scanné : 33 commits, aucune fuite.
- **pre-commit** : gitleaks, détection de clé privée, fichiers > 512 Ko, conflits, TOML/YAML, `uv-lock`, ruff (check + format), mypy strict. Hook installé dans `.git/hooks`. Pas de hooks d'espaces ou de fin de fichier : ils reformateraient le front.
- **`uv` dans le PATH** : nécessaire au hook mypy lors d'un `git commit`. uv est installé dans `%APPDATA%\Python\Python313\Scripts`, qui n'est pas dans le PATH. **Action de Maxime** (non faite automatiquement).
- **ESLint (front)** : ESLint **9** (branche de maintenance 9.39.x) et non 10, car `eslint-plugin-react`, `jsx-a11y` et `import` (dépendances de `eslint-config-next` 16.4.3) ne déclarent pas ESLint 10. Script `lint` = `eslint .`.
  - 3 erreurs, toutes `react-hooks/set-state-in-effect`, corrigées sans changement de rendu : `CommandPalette` (remise à zéro à l'ouverture pendant le rendu, sélection remise en tête dans `onChange`) et `AttackMap` (pause par défaut lue via `useSyncExternalStore` sur `prefers-reduced-motion`, choix de l'utilisateur prioritaire). 0 avertissement.
  - Vérifié : 37/37 captures identiques, console propre, et 4 nouveaux tests de comportement (`e2e/visual/behavior.spec.ts`).
- **npm audit (front)** : 1 vulnérabilité **modérée** (`minimatch` < 11.0.1, ReDoS), uniquement via ESLint, donc un outil de développement jamais livré. `npm audit --omit=dev` → 0. Le correctif proposé par npm casse ESLint, et forcer minimatch 11 casserait l'API utilisée par ESLint 9. Acceptée, sous le seuil `high` de la commande d'audit. À revoir quand `eslint-config-next` supportera ESLint 10.
- **Erreur d'hydratation avec « réduire les animations » (corrigée, validée par Maxime)** :
  - Cause : `useReducedMotion()` de Framer vaut `null` au serveur (preset complet, `translateY(8px)`) et `true` au premier rendu client (preset réduit). React ne corrige pas les attributs qui diffèrent : le widget, la mini-carte et les sections de l'incident **restaient décalés de 8 px** pour ces utilisateurs.
  - Mesures (transform calculé après chargement) : ancien code → `translateY(8px)`, corrigé → `none`, comme sans reduced motion.
  - Correctif : hook `usePrefersReducedMotion()` (`lib/use-prefers-reduced-motion.ts`, `useSyncExternalStore`, `false` au serveur) utilisé par Dashboard, NightSummary, IncidentDetail, ReasoningCard, Sidebar, StatusDot et AttackMap. `useReducedMotion()` de Framer n'est plus utilisé.
  - Preuve : `e2e/dev/hydration.spec.ts` (`npm run dev-checks`, en `next dev`, avec et sans reduced motion). Sur l'ancien code, 3 écrans échouaient (`/`, `/incidents/inc-4821`, `/sources`). Corrigé : 12/12.
  - **Captures** : les 20 références contenant le décalage (Dashboard, 8 détails d'incident, raisonnement déplié, desktop et mobile) ont été régénérées, et elles seules.

## Étape 2.3 — Base de données et isolation (2026-11-01)

**Migrations** (`packages/db/clearsoc_db/migrations/versions/`)
- `0001_schema` : 15 tables, index, extension `vector`, rôles et droits. Généré par autogenerate, puis relu et corrigé à la main. L'autogénération avait produit un index d'unicité sur `lower('email')` (une constante) au lieu de `lower(email)`, et un `BIGSERIAL` implicite sur `incident_activity.seq`.
- `0002_activity_journal` : journal append-only et chaîné (D-22, D-23).
- `0003_tenant_isolation` : RLS activée **et forcée** sur les 14 tables d'organisation (13 tables métier + `organizations`), une politique `tenant_isolation` par table (`USING` + `WITH CHECK` sur `app_current_org()`). Également : RLS sur `users`, fonction `auth_find_user`, politiques du rôle de maintenance (revue de Maxime, voir ci-dessous).
- Un test vérifie que les modèles Python correspondent exactement au schéma migré, et un autre l'aller-retour montée → descente → montée.

**Rôles PostgreSQL**
- `clearsoc_app` (API, agents) : NOSUPERUSER, NOBYPASSRLS, propriétaire d'aucune table. Droits table par table. Pas d'UPDATE ni de DELETE sur `incident_activity`, pas de DELETE sur `raw_events`, UPDATE limité à certaines colonnes sur `organizations`, `users`, `memberships` et `invitations`.
- `clearsoc_maintenance` : **pas de BYPASSRLS**. Il a SELECT et DELETE sur quatre tables seulement (`raw_events`, `sources`, `incidents`, `incident_activity`), et aucun INSERT ni UPDATE nulle part. La base le borne par des politiques RLS :
  - **`raw_events`** : uniquement les lignes de plus de 7 jours. La rétention est inscrite dans la base : même une purge lancée avec une rétention nulle ne touche pas un événement récent ;
  - **`sources`, `incidents`, `incident_activity`** : uniquement les données de démo (`is_demo`). Le trigger du journal ajoute une seconde barrière (DELETE autorisé seulement si `OLD.is_demo`).

  Les tables filles d'un incident ou d'une source de démo suivent par cascade des clés étrangères. La suppression d'une organisation n'est pas couverte en Phase 1 : elle demandera une décision propre (droit à l'effacement face à la conservation des preuves).
  **`DATABASE_MAINTENANCE_URL` ne doit être fournie qu'au conteneur `agents`** (à appliquer en 3.6) : ni l'API ni le front ne la reçoivent.
- `clearsoc_auth` : ne se connecte jamais (NOLOGIN), sans BYPASSRLS. Propriétaire de `auth_find_user`, il ne lit que `users(id, email, hashed_password)`.
- Les migrations créent les rôles **sans LOGIN**. Le mot de passe est donné au déploiement par `python -m clearsoc_db.roles`, jamais dans une migration. Le format est imposé (24 à 128 caractères `[A-Za-z0-9_-]`), ce qui rend toute injection impossible dans `ALTER ROLE`, qui n'accepte pas de paramètre lié.
- Nouvelles variables : `DATABASE_ADMIN_URL` (migrations), `DB_APP_PASSWORD`, `DB_MAINTENANCE_PASSWORD`, `DATABASE_MAINTENANCE_URL`. `DATABASE_URL` utilise désormais `clearsoc_app`.

**Couche d'accès unique** : `clearsoc_db.tenancy.tenant_session(org)` ouvre une transaction et y fixe `app.org_id` par `set_config(…, true)` (équivalent de SET LOCAL, mais avec une valeur liée). Sans organisation, `app_current_org()` vaut NULL, donc aucune ligne n'est visible et toute écriture est refusée.

**Écarts et décisions**
- **Clés étrangères composites** `(organization_id, id)` entre tables d'une même organisation (ajout, non demandé par la spec). La RLS ne contrôle pas les clés étrangères : sans elles, une ligne de A pourrait pointer vers une ligne de B.
- **RLS sur `users`** (revue de Maxime ; le premier jet la laissait sans RLS, ce qui aurait permis à une route mal écrite d'exposer les e-mails de tous les clients). `users` reste une identité globale sans `organization_id`, mais le rôle applicatif :
  - **voit** l'utilisateur courant (`app.user_id`) et les membres de l'organisation courante (via `memberships`, elle-même isolée) ;
  - **ne crée ni ne modifie que lui-même** (`id = app_current_user()`).

  Sans aucun contexte, il ne voit personne. Les outils correspondants sont `tenant_session(org, user_id=…)` et `user_session(user_id)` (inscription, profil).
- **Connexion et inscription** : fonction `auth_find_user(email)`, SECURITY DEFINER minimale. Ses caractéristiques :
  - `search_path = pg_catalog, pg_temp` fixé ;
  - `users` désigné par son nom complet ;
  - elle ne renvoie que `user_id` et `hashed_password`, avec une comparaison d'e-mail insensible à la casse ;
  - son propriétaire est `clearsoc_auth` et non un superuser ;
  - EXECUTE est retiré à PUBLIC et accordé au seul `clearsoc_app`.

  C'est la seule voie de lecture de `users` pour une session sans organisation. À l'inscription, elle sert à vérifier qu'un e-mail est libre, puis l'utilisateur est créé dans une `user_session` à son propre id. Le choix de l'organisation après connexion sera traité en 2.8.
- **Seule table sans RLS : `alembic_version`**, sur laquelle le rôle applicatif n'a aucun droit (testé). Un test garantit que toute table qui porte `organization_id` est protégée.
- **Deux chaînes de journal par organisation** (précision de D-23) : la chaîne est séparée par `(organisation, réelle/démo)`. `is_demo` est recopié depuis l'incident par le trigger. Sans cela, le reset de la démo (D-22), qui supprime des lignes du journal, casserait la chaîne réelle. Avec cette séparation, il supprime une chaîne démo entière et la chaîne réelle reste vérifiable.
- **Journal sérialisé par organisation** (ajout validé) : verrou `pg_advisory_xact_lock` pris dans le trigger, puis attribution de `seq` et de l'heure (`clock_timestamp()`) **après** le verrou, pour que l'ordre des numéros soit celui de la chaîne. Le trigger refuse toute écriture hors READ COMMITTED : à un niveau d'isolation plus élevé, la lecture du maillon précédent pourrait être périmée. Testé avec 40 écritures simultanées : aucune bifurcation.
- **Append-only : ce que ça garantit, et ce que ça ne garantit pas** (formulation corrigée après revue).
  - **Le trigger empêche** :
    - toute réécriture par l'application (qui n'a de toute façon ni UPDATE ni DELETE : double barrière) ;
    - toute suppression hors chaîne démo par la maintenance ;
    - les UPDATE, DELETE et TRUNCATE d'un superuser, **tant que le trigger est actif**.
  - **Il ne protège pas d'un superuser** : celui-ci peut désactiver le trigger. Contre lui, la garantie est la **détection**. `verify_activity_journal(org)` vérifie les deux chaînes d'une organisation et localise chaque rupture (`seq`, chaîne, incident, et nature : `content` si la ligne a été modifiée, `link` si une ligne a été supprimée ou insérée avant elle). Deux tests le prouvent, en désactivant le trigger avec le superuser du test : une modification est détectée sur la ligne exacte, une suppression sur la ligne qui suit.
  - **Limite connue** : supprimer les **dernières** lignes d'une chaîne ne laisse aucune rupture. Il faut un ancrage externe du dernier hachage (export des preuves, phase 2).
- **Numéros d'incident** (ajout validé) : `UPDATE organizations SET next_incident_number = next_incident_number + 1 … RETURNING`, sous verrou de ligne. Testé avec 30 créations simultanées : numéros uniques et contigus. `public_id` est une colonne calculée STORED (`'inc-' || number`).
- **Purge** : `clearsoc_db.maintenance.purge_raw_events`, rétention 7 jours, refusée si elle n'est pas lancée avec le rôle de maintenance. Les alertes survivent : la clé étrangère `ON DELETE SET NULL (raw_event_id)` (PostgreSQL ≥ 15) ne vide que le lien. La planification se fera dans le runner des agents (2.6).
- **Playbook partagé** (D-17) : `incident_playbook_progress(incident_id, step_id, checked_by, checked_at)`, une ligne par étape cochée.
- **Préparation de la phase 2** : table `incident_entities` (identités, IP et ressources liées à un incident, pour la vérification « c'était toi ? »), colonne `alerts.suppressed_by` (règles de suppression).

**Preuve « tests d'abord »** : les tests d'isolation ont été lancés sur les migrations 0001 et 0002, sans RLS. Résultat : **70 échecs** sur de vraies fuites. A voyait les incidents d'une autre organisation, une session sans organisation voyait les sources, un UPDATE de A touchait 2 incidents de B, A pouvait créer une alerte au nom de B, une préférence pouvait être déplacée vers B, et la purge comptait 11 événements visibles au lieu d'1. Avec 0003 : tous passent.

**Risque R-6 (fuite de SET LOCAL par le pool)** : deux tests sur un pool d'**une seule** connexion (même `pg_backend_pid`) :
- **séquentiel** : A, puis une session sans organisation, puis B ;
- **concurrent** : 60 transactions lancées en même temps (A, B ou sans organisation), qui se passent la main en pleine transaction, dont une sur cinq échoue (rollback). Chacune ne voit que son organisation.

Les corrections issues de la revue (RLS sur `users`, bridage du rôle de maintenance, vérification localisée du journal) ont été ajoutées avant le commit de l'étape : 144 tests passent.

## Ajouts de tests

- **2.5** : le test d'équivalence de temps entre les réponses 401 du webhook est marqué `@pytest.mark.timing` et exclu de la suite par défaut (`-m "not timing"`), pour éviter les échecs aléatoires. On le lance avec `uv run pytest -m timing`.
- **2.1 / 3.5** : captures visuelles de référence avec Playwright (viewport fixe, données de démo, animations neutralisées), comparées automatiquement.

## Étape 2.4 — OCSF et file Redis (2026-11-07)

**OCSF** (`clearsoc_shared/ocsf.py`)
- Sous-ensemble de la spec + `finding` (titre, types, CVSS, CVE), que les règles de l'étape 2.6 liront (R-VULN-*). Aucun champ inconnu n'est accepté.
- **Bornes** : 32 Ko par événement, profondeur 6, 64 clés par objet, 512 valeurs, chaînes de 2 048 caractères (2 000 pour `message`, 256 pour les noms), pas de caractère de contrôle dans les identifiants, date ISO avec fuseau obligatoire (pas d'epoch). Le contrôle est itératif : une imbrication de 100 000 niveaux est rejetée proprement, sans `RecursionError`. Pour du JSON brut, la taille est vérifiée avant le décodage.
- **Une erreur ne recopie jamais la valeur fautive, ni même les clés inconnues** (elles viennent de données hostiles et peuvent être un secret). Défaut trouvé par un test : le premier jet nommait la clé dans le chemin d'erreur. `OcsfValidationError.problems` ne cite que des champs du schéma.

**File Redis** (`clearsoc_queue/streams.py`)
- **Un message ne contient que des identifiants** : `organization_id`, `raw_event_id`, `alert_id` (second flux), `schema_version`. Aucun payload, aucune credential. Le consumer relit la donnée dans Postgres sous RLS. Un champ en plus est refusé à la publication comme à la lecture. Un test garde la liste exacte des champs : en ajouter un fait échouer le test et impose une revue.
- **Idempotence** : clé métier `org:raw_event:alert`, indépendante de l'id d'entrée Redis (elle couvre aussi une double publication). Verrou à bail contre deux consumers simultanés, puis marqueur « traité » (TTL 7 jours, comme `raw_events`) posé après le handler et avant l'ACK.
  - **Limite assumée** : Redis et Postgres ne forment pas une transaction. Un crash entre la fin du handler et la pose du marqueur provoque un second passage. Les handlers (2.6) doivent donc être idempotents eux-mêmes, avec `Delivery.idempotency_key` / `dedupe_hash` en clé d'unicité en base. Le marqueur évite le travail inutile, il ne remplace pas la contrainte.
- **Reprise** : XAUTOCLAIM des entrées inactives depuis `min_idle_ms`. Compteur de livraisons de Redis (un message qui fait planter le processus compte aussi). Au-delà de `max_deliveries` : dead letter. Un message mal formé, un `PermanentFailure` ou un `OcsfValidationError` partent en dead letter dès la première fois. La raison conserve le type de l'exception, jamais son texte. Une entrée mal formée n'est pas copiée dans le dead letter (seul son id l'est).
- **MAXLEN** (100 000 par défaut, tronquage approximatif). Un avertissement est émis quand les messages **non lus** atteignent 80 % de la limite (vérifié toutes les 30 s par le consumer), avec la commande de rejeu dans le message. Les entrées en attente tronquées sont signalées puis retirées de la liste d'attente, sans faire planter le consumer.
- **Rejeu** : `python -m clearsoc_queue.replay --organization-id <uuid> --since <date>` (`--until`, `--all`, `--dry-run`). Par défaut, republie les `raw_events` **sans alerte**. Le rejeu attend que le retard du consumer retombe sous 50 % de MAXLEN avant chaque lot, sinon il tronquerait ce qu'il vient de republier. Il s'arrête avec un message clair si le consumer n'avance plus.
  - **Limite** : un rejeu par organisation, car la RLS interdit à l'application de lister plusieurs organisations. C'est voulu. Les identifiants à rejouer se trouvent dans les logs d'ingestion ou en base.
- **Notifications** (`notifications.py`) : un canal par organisation, construit depuis un UUID validé. Types `incident.created`, `incident.updated`, `alert.created`, avec un seul identifiant.

**Tests** : les fixtures de base migrée (`db_urls`, `app_sessions`) passent dans le `conftest.py` racine pour être partagées par les suites db et queue. Les types `RedisTarget` et `DatabaseUrls` sont dans `infra_types.py` : `from conftest import …` devenait ambigu avec plusieurs conftest.

## Étape 2.5 — Socle des connecteurs et webhook (2026-11-07)

**Preuve « tests d'abord »** : les 101 tests de `apps/api/tests/security/test_webhook.py` ont été écrits avant le code, puis lancés contre une route volontairement naïve (décode, ingère, répond 202, sans aucune vérification). Résultat : **86 échecs, 15 succès**. Les 15 succès sont les cas « accepté » (Content-Type valides, body d'exactement 256 Ko, JSON aux bornes) et les tests du stockage du secret, déjà couverts par le socle. Tous les cas d'attaque échouaient. Avec la vraie route : 101/101.

**Base (migration `0004_ingestion`)**
- `sources.enabled` (désactiver une source sans la supprimer) et `raw_events.origin` (`live` / `backfill`, recopié sur l'incident en 2.6).
- **`webhook_find_source(id)`**, fonction SECURITY DEFINER sur le modèle de `auth_find_user` :
  - **pourquoi** : le webhook ne connaît que l'identifiant de la source, et la RLS interdit de lire une source hors de son organisation ;
  - **ce qu'elle renvoie** : uniquement l'organisation et les credentials **chiffrées**, et seulement pour une source `webhook`, active, avec secret. Toute autre source (inconnue, désactivée, GitHub…) donne zéro ligne, sans distinction ;
  - **qui la possède** : le nouveau rôle `clearsoc_ingest` (NOLOGIN, sans BYPASSRLS), qui ne lit que 5 colonnes de `sources`, et seulement pour les lignes `service = 'webhook'`.

  Testé comme `auth_find_user` : propriétaire, `search_path`, EXECUTE retiré à PUBLIC, colonnes renvoyées, droits du propriétaire.

**Vérification de l'appel (ordre des étapes)**

| # | Étape | Refus |
|---|---|---|
| 1 | Limite de débit, IP **et** source, **avant toute lecture du body** | 429 + `Retry-After` |
| 2 | `Content-Type` : exactement `application/json`, seul paramètre admis `charset=utf-8`, en-tête unique | 415 |
| 3 | Taille ≤ 256 Ko, en streaming : un Content-Length annoncé trop grand est refusé sans rien lire, un transfert chunked est coupé à la limite | 413 |
| 4 | Signature et timestamp : chemin constant, détaillé ci-dessous | 401 |
| 5 | Anti-rejeu | 401 |
| 6 | Contenu : UTF-8 strict, objet JSON, bornes | 400 |
| 7 | `ingest()` | 202 `{"id": …}` |

- **Les 415 et 413 sont renvoyés avant l'authentification.** C'est voulu : ils ne dépendent que de la requête, jamais de la source, donc ils ne permettent aucune énumération.
- **Signature** :
  - en-tête `X-ClearSOC-Signature: v1=<64 hex minuscules>`, valeur = HMAC-SHA256(secret, `"<timestamp>.<body>"`) ;
  - timestamp : 1 à 10 chiffres **ASCII** (pas de signe, de décimale, de notation scientifique ni de chiffres Unicode), en secondes, à ±300 s ;
  - en-tête absent, dupliqué ou mal formé : 401.
- **Chemin constant** :
  - la source est toujours cherchée, avec un UUID aléatoire si l'identifiant est mal formé ;
  - un secret est toujours déchiffré : un jeton factice, chiffré au démarrage avec la même clé, si la source n'existe pas ;
  - un HMAC est toujours calculé et comparé par `compare_digest` ;
  - les conditions sont combinées sans court-circuit.

  Les 10 cas de refus (source inconnue, id mal formé, désactivée, mauvaise signature, timestamp périmé, futur ou mal formé, signature absente, en-tête dupliqué, rejeu) renvoient des réponses **identiques octet pour octet** (statut, en-têtes, corps), et un test le vérifie.
- **Mesure de temps** (`-m timing`, 400 tours alternés après 50 de chauffe) : médianes 6,09 ms (source inconnue), 6,12 ms (mauvaise signature), 6,10 ms (source désactivée), soit 0,5 % d'écart. Seuil du test : 10 % ou 0,3 ms.
- **Anti-rejeu** :
  - clé `webhook:replay:{source_id}:{signature}`, `SET NX EX 600` ;
  - écrite **uniquement après** une signature valide, dans la fenêtre, pour une source active (testé : aucune clé après des signatures bidon) ;
  - une requête valide mais au contenu refusé (400) consomme sa signature : la renvoyer telle quelle ne sert à rien.
- **Contenu** : objet JSON uniquement. Sont refusés : clé dupliquée (deux outils en retiendraient deux valeurs différentes), `NaN` et `Infinity`, BOM, UTF-16. Les **bornes de l'OCSF** s'appliquent au brut : profondeur 6 et 64 clés par objet. La taille et le nombre de valeurs suivent ceux du body (256 Ko, 16 384 valeurs), sinon les 32 Ko d'un événement OCSF rendraient la limite de 256 Ko inutile.
  - **Ajout** : `check_raw_payload` refuse aussi ce que PostgreSQL ne peut pas stocker (caractère NUL en JSONB, demi-surrogate isolé, que `json.loads` accepte pourtant). Sans ce contrôle, ces deux cas produisaient une erreur 500.
- **Erreur d'ingestion** (base indisponible) : réponse 503, et seul le **type** de l'exception est logué, jamais son texte (une erreur SQL peut citer une valeur).

**Limite de débit** (`clearsoc_api/security/ratelimit.py`)
- Fenêtre glissante dans Redis, script Lua atomique, plusieurs clés vérifiées et comptées ensemble. Une requête refusée n'est pas comptée. Les requêtes à la signature fausse comptent (testé), sinon deviner un secret serait gratuit.
- Défauts : **300/min par IP, 120/min par source**. Une IP peut servir plusieurs sources (un Grafana partagé), d'où une limite par IP plus large.
- Les identifiants mal formés partagent un même seau. Un identifiant inventé est compté comme un vrai (même 429, testé).
- **Limite connue (à trancher en 3.5/3.6)** : l'IP utilisée est celle du pair TCP. Derrière le proxy Next, tous les appels viendraient de la même IP. Il faudra n'accepter `X-Forwarded-For` que d'un proxy de confiance, ou exposer le webhook sans passer par Next.
- **Risque accepté** : quelqu'un qui connaît l'identifiant d'une source peut épuiser son quota par source. L'identifiant est un UUID aléatoire connu du seul émetteur, et la limite par IP borne une source d'attaque unique.

**Secret**
- Format `whsec_` + 32 octets aléatoires en base64url (`secrets.token_urlsafe(32)`). Le préfixe le rend repérable par gitleaks et le secret scanning de GitHub.
- Il est stocké chiffré dans `{"v": 1, "read": {"hmac_secret": …}}` (`clearsoc_shared/crypto.py`, MultiFernet, rotation de clé testée).
- Il est rendu une seule fois, dans un `RevealedSecret` dont `repr` et `str` sont masqués (testé).
- **Rotation** : remplacement dans une transaction (`SELECT … FOR UPDATE`). Le secret est déchiffré à chaque requête, sans cache : l'ancien est refusé dès le commit (testé). Il n'y a pas de période de grâce pendant laquelle les deux secrets seraient acceptés : l'émetteur doit être mis à jour en même temps. À revoir si un client le demande.
- Test des logs : capture au niveau DEBUG de tous les loggers, sur 9 requêtes (valide, rejeu, mauvais secret, JSON piégé, UTF-8 invalide, trop de clés, trop gros, mauvais Content-Type, après rotation). Ni le secret, ni sa partie aléatoire, ni la signature, ni le corps n'apparaissent dans les logs, les réponses ou leurs en-têtes.

**Mapping** (`clearsoc_connectors/webhook.py`)
- 4 champs facultatifs, en notation pointée. Un segment fait 1 à 64 caractères parmi `[A-Za-z0-9_-]`, et un segment numérique indexe une liste. Un chemin compte 6 segments au plus.
  - **Limite** : une clé JSON contenant un point ou un espace n'est pas adressable.
- Le mapping est validé à la création de la source : un champ inconnu (`organization_id`…) ou un chemin invalide est refusé, et le message d'erreur ne recopie pas la valeur.
- **Valeurs** : un chemin absent ou une valeur inutilisable ne provoque aucune erreur.
  - `time` : ISO 8601 **avec fuseau**. Sinon, l'heure de réception (un epoch est ambigu, secondes ou millisecondes).
  - `severity` : un entier de 0 à 6, ou un nom en anglais ou en français. Sinon 0 (inconnu).
  - `ip` : validée et canonique. Sinon absente.
  - `message` : caractères de contrôle retirés, tronqué à 2 000 caractères avec « … ». Sinon « Événement reçu par webhook ».
- Classe OCSF : *Base Event* (0), activité *Other* (99). Un webhook générique ne dit pas ce qu'il transporte.

**`ingest()`** (`clearsoc_connectors/ingest.py`)
- Seule fonction qui écrit dans `raw_events` et publie sur le flux. L'organisation vient de `SourceRef` (construit depuis la base) et la clé étrangère composite refuse une source d'une autre organisation (testé).
- Un test d'architecture (AST) vérifie qu'aucun autre module ne crée de `RawEvent` ni ne publie sur `raw_events`. Seule exception : `clearsoc_queue/replay.py`, qui republie des événements existants.
- **Limite** : si la publication Redis échoue après l'écriture, l'événement reste en base et l'erreur est loguée avec son identifiant. `clearsoc_queue.replay` le republie.

**`BaseConnector`** (`clearsoc_connectors/base.py`)
- Un connecteur implémente 5 méthodes : `connect`, `validate_permissions`, `fetch_page`, `normalize` et `disconnect`. La base fournit le reste :
  - `poll()` et `backfill(since)` ;
  - le retry (backoff exponentiel, gigue « égale », `retry_after` respecté jusqu'à 15 min) ;
  - la limite de débit côté client (seau à jetons) ;
  - le statut de la source (`syncing`, `online`, `error`).
- **Backfill reprenable** : `sync_state.backfill = {since, cursor, done}`, enregistré **après** l'ingestion de chaque page. Une reprise relit au pire une page (livraison au moins une fois, doublons absorbés par D-3). La période est bornée à `BACKFILL_DAYS`. Un backfill terminé n'est pas relancé.
- Seul `ConnectorError.user_message` est stocké dans `sources.error`. Le texte d'une exception inattendue n'est ni stocké ni logué (testé avec un faux jeton dans une URL).
- Mode `PUSH` (webhook) : `poll()` et `backfill()` sont refusés, et `REQUIRED_PERMISSIONS` est vide (on ne lit rien chez le client).
- **Registre** : `check_connector` est appliqué au démarrage. Il vérifie les méthodes abstraites et les déclarations, impose au moins une permission pour un connecteur en `POLL` et exige que chaque raison fasse 20 caractères au moins. `load_connector` sert au poller de 2.6.
- **GCP (stub)** : indisponible. Les permissions **prévues** sont publiées (`roles/securitycenter.findingsViewer`, `roles/logging.privateLogViewer`).

**Divers**
- Dépendances ajoutées : `fastapi`, `uvicorn` (API), `cryptography` (shared), `httpx` (dev, client ASGI des tests).
- Documentation OpenAPI désactivée tant que l'API n'est pas complète (Swagger en dev en 2.8).
- La fixture `redis` passe dans le `conftest.py` racine (partagée par queue, connecteurs, API).
- Essai manuel : `scripts/webhook_demo.py` (création d'une source de test, envoi signé, options `--replay`, `--wrong-secret`, `--stale`, recette curl + openssl dans la docstring). Vérifié de bout en bout sur une vraie pile (uvicorn + Postgres + Redis) : 202, puis 401 pour le rejeu, le mauvais secret et le timestamp périmé, et la recette curl donne 202.

## Contrôle du webhook avant 2.6 (2026-11-07)

- **Limite par source identique pour toute source.** Une source connue, inventée, désactivée ou un identifiant mal formé reçoivent le 429 à la même requête, et il est **identique octet pour octet** (statut, en-têtes dont `Retry-After`, corps). Le code l'était déjà : la limite est vérifiée avant toute recherche de la source, et un id inventé a son propre seau, comme un vrai.
  - **Trou de couverture comblé** : l'ancien test ne comparait que le corps. Une mutation qui donnait un `Retry-After` différent aux sources inconnues passait inaperçue. Le nouveau test la détecte.
- **Toutes les clés de limite expirent.** Après 200 identifiants inventés, chaque clé `ratelimit:*` a une expiration d'au plus 60 s (la fenêtre), et chaque clé de Redis en a une (anti-rejeu : 10 min), sauf le flux `raw_events`, borné par MAXLEN. Avec une fenêtre de 1 s, il ne reste plus aucune clé après 1,3 s. Une requête refusée par la limite d'IP ne crée **aucune** clé pour l'id inventé : une IP bloquée ne fait plus grossir Redis. Mutation vérifiée : sans `PEXPIRE`, les deux tests échouent.

## Étape 2.6 — découpage (2026-11-07)

L'étape déborde (R-5). Elle est coupée en deux, avec un arrêt entre les deux :
- **2.6a** (faite) : `BaseAgent`, `rules.py`, Triage, déduplication D-3, compteur de brute force, tests d'architecture ;
- **2.6b** (faite) : Analyst, corrélation, incidents (séquence, timeline, `incident_entities`, journal), attaques D-16, stubs, `poller.py`, `maintenance.py`, `runner.py`.

## Étape 2.6a — Règles, Triage, déduplication (2026-11-07)

**Preuve « tests d'abord »** : les tests inter-organisations (`apps/agents/tests/triage/test_isolation.py`) ont été lancés contre un Triage qui appliquait la formule de la spec, `H(source_ip, event_type, ts/5 min)`, avec un compteur de brute force par IP seule. Résultat : **3 échecs sur 4**. Le hash était le même pour deux organisations. 6 échecs chez A plus 6 chez B déclenchaient une alerte brute force, alors qu'aucune n'atteint le seuil. Un seul échec chez B produisait une alerte, à cause de l'activité de A, ce qui révèle à B ce qui se passe chez A. Le 4ᵉ (même IP chez deux organisations = deux alertes) passait déjà, grâce à la contrainte d'unicité `(organization_id, dedupe_hash)` posée en 2.3, une seconde barrière. Avec D-3 : 4/4.

**OCSF** (ajouts compatibles, tous facultatifs)
- `status_id` (0 inconnu, 1 succès, 2 échec). Sans lui, un échec d'authentification ne se distingue pas d'une connexion réussie, et R-BRUTEFORCE ne peut rien compter.
- Vocabulaire dans `clearsoc_shared/ocsf.py` : `OcsfCategory`, `OcsfClass`, `OcsfSeverity`, `OcsfStatus`, et `FindingType` (`secret-exposed`, `public-exposure`). OCSF laisse `finding.types` libre : ClearSOC fixe ces deux valeurs, que chaque connecteur emploie. Le tableau « ce que lisent les règles » est dans `docs/connector-template.md`.

**Règles** (`apps/agents/clearsoc_agents/rules.py`) : des fonctions pures `(OcsfEvent, Signals) → bool`, sans entrée-sortie. `Signals` porte ce qui ne tient pas dans un seul événement (le compte d'échecs d'une IP), calculé avant.
- **Ordre** : R-SECRET-EXPOSED > R-VULN-CRITICAL > **R-VULN-HIGH** > R-SOURCE-HIGH > **R-PUBLIC-EXPOSURE** > R-BRUTEFORCE > info.
  - R-VULN-HIGH suit R-VULN-CRITICAL, puisque les deux s'excluent.
  - R-PUBLIC-EXPOSURE passe après R-SOURCE-HIGH : une exposition que la source juge elle-même élevée reste critique.
  - **Validé par Maxime (2026-11-07)**, avec un test de propriété (voir 2.6b).
- Toutes les règles qui correspondent sont gardées dans `alerts.rule_ids`, par ordre de priorité. Ce seront les **seules** raisons possibles d'un incident.
- Les bornes : CVSS ≥ 9 (R-VULN-CRITICAL), 7 ≤ CVSS < 9 (R-VULN-HIGH), `severity_id` ≥ 4, « plus de 10 » = 11 et plus, fenêtre de 5 minutes **incluse** (un échec à t − 300 s compte, un échec à t − 300,001 s non). Une vulnérabilité sans score reste `info`.
- **Tests** : un fichier par règle (positif, négatif, limite), plus `test_priority.py` (ordre, premier gagnant, toutes gardées, I-7). La **règle d'or est aussi testée par le comportement** : pour chaque événement d'exemple, remplacer le service par chacun des quatre services ne change pas la classification.

**Triage** (`triage.py`) : lecture → signaux → classification → suppression → émission.
- **Lecture** : `raw_events.normalized` uniquement, sous la RLS de l'organisation du message. Un événement introuvable (purgé, ou d'une autre organisation que celle du message) part en dead letter : la RLS le cache, rien n'est créé (testé avec un message forgé « événement de A, organisation B »).
- **Signaux comptés avant la dédup (D-3)** : `AuthFailureCounter`, un ensemble trié Redis par `(organisation, IP)`, toutes sources de l'organisation confondues. Chaque entrée est un événement, horodaté à son heure OCSF, et le compte se fait sur `[t − 5 min, t]`.
  - L'identité d'un événement est son id d'origine, ou à défaut l'id du raw_event. Un backfill qui relit une page ne compte donc pas deux fois le même échec, et un message traité deux fois non plus.
  - Les événements arrivés dans le désordre (backfill du plus récent au plus ancien) sont comptés juste, puisque rien n'est retiré selon l'heure.
  - **Bornes** : 10 000 entrées par IP, expiration de 10 min (horloge réelle). Des IP inventées en masse ne laissent que des clés qui expirent (testé). Le compte est exact jusqu'à 10 000 échecs par IP et par fenêtre.
- **Un échec d'authentification isolé ne crée pas d'alerte** : c'est un signal compté. Sans cela, 10 échecs SSH donneraient 10 alertes `info`. S'il déclenche une autre règle (par exemple une sévérité « High » côté source), il est alerté normalement.
- **Alerte brute force agrégée** : une par `(organisation, IP, tranche de 5 min)`, sans la source, puisque le compteur porte sur l'IP. Elle est créée par l'événement qui franchit le seuil, avec `occurred_at` = son heure.
  - Les échecs suivants de la même tranche mettent à jour `event_count` et `last_occurred_at` par `GREATEST`, jamais par addition : rejouer un événement redonne le même compte.
  - `event_count` = le plus grand compte de la fenêtre glissante observé dans la tranche.
  - Une attaque qui dure donne une alerte par tranche : c'est l'Analyst qui les réunira (2.6b).
  - Sévérité et règles restent celles de la création.
- **Suppression** : un `Suppressor` (organisation, événement, classification) → identifiant de règle ou rien. En Phase 1, `no_suppression`. Une alerte supprimée est écrite avec `suppressed_by` renseigné, mais pas publiée (testé avec un faux suppresseur).
- **Émission** : `INSERT … ON CONFLICT (organization_id, dedupe_hash)`. Un vrai doublon (même fait, autre raw_event) n'est ni réécrit ni republié : il n'y a pas de compteur d'occurrences sur les alertes ordinaires. Les alertes `info` sont écrites et publiées.
  - Une alerte `info` n'ouvre pas d'incident : tranché en 2.6b, voir ci-dessous.
- **D-3** : `dedupe_hash = SHA-256(JSON[version, org, source, class_uid, activity_id, IP ou « - », resource.uid ou id d'origine ou « - », tranche])`. Un tableau JSON évite toute ambiguïté de séparateur. Le numéro de version permettra de changer la formule sans collision avec l'ancienne.

**Idempotence** (limite notée en 2.4)
- Le crash est simulé au point exact : la pose du marqueur « traité » échoue. Le message reste en attente, un second consumer le reprend par XAUTOCLAIM et le traite à nouveau. Résultat : **une seule alerte**, aucune dead letter. Testé sur un finding, sur un événement `info` sans IP et sur le 11ᵉ échec d'un brute force (le compte reste à 11).
- L'alerte n'est republiée que si **cet** événement l'a créée (`alerts.raw_event_id`). Le second passage la republie donc avec la même clé d'idempotence `org:raw_event:alert`, que l'Analyst traitera une fois (consumer idempotent et clé d'unicité en base en 2.6b : `incident_alerts` unique par alerte, `incidents.idempotency_key`).
- Deux consumers qui traitent en même temps 8 doublons ne créent qu'une alerte, publiée une fois.
- Mutation vérifiée : un compteur qui identifie l'événement par un id aléatoire fait échouer 2 tests.

**`BaseAgent`** (`base.py`) : `process()` est la seule méthode à écrire. `handle()` réessaie dans le processus les erreurs passagères (connexion perdue Redis ou Postgres, timeout, SQLSTATE 40001 sérialisation et 40P01 interblocage), 3 essais, backoff exponentiel 0,2 → 2 s avec gigue « égale ». Une erreur définitive (`PermanentFailure`, OCSF invalide) ou un bug (violation d'unicité, `ValueError`…) n'est pas réessayé dans le processus : il remonte au consumer de 2.4, qui reprend puis met en dead letter. Le journal ne garde que le type de l'erreur. Testé : un message toxique part en dead letter et le message suivant est traité.

**Données hostiles** (`text.py`)
- Une valeur lue dans un log n'est jamais interprétée. Les motifs `{0.__class__}`, `%s%n`, `${jndi:…}`, `{{7*7}}`, `__import__(…)` et `<script>` arrivent tels quels dans le titre et la description (testé).
- Titre ≤ 200 caractères, description ≤ 2 000, tronqués avec « … ».
- Les caractères de contrôle et les caractères invisibles ou bidirectionnels sont retirés. Exemple : « facture‹RLO›fdp.exe » s'afficherait « factureexe.pdf ».
- Aucune valeur de log n'est écrite dans les journaux (testé au niveau DEBUG).
- **Défaut trouvé pendant l'étape** : mon premier jet de `text.py` contenait ces caractères bidirectionnels **en clair dans le code source**. C'est l'attaque « Trojan Source » (CVE-2021-42574), où la ligne relue n'est plus celle qui s'exécute. Les plages sont désormais écrites en points de code (`0x202A`…), et un test d'architecture refuse tout caractère invisible dans un fichier `.py` du dépôt.

**Tests d'architecture** (`apps/agents/tests/test_architecture.py`, chaque détecteur a son témoin positif)
- Aucun fichier d'agent ne contient un nom de source (`github`, `aws`, `gcp`, `webhook`, `guardduty`, `dependabot`… sans tenir compte de la casse, commentaires compris), ni ne lit `metadata.service` ou `metadata.product`.
  - Le poller (2.6b) et les libellés des templates (2.7, « d'AWS ») devront avoir une exception explicite et justifiée.
- **Dans tout le dépôt**, aucun fichier ne contient `eval`, `exec`, `compile`, `__import__`, `os.system`, `os.popen`, `os.exec*`, `os.spawn*`, `asyncio.create_subprocess_*`, `pickle`, `marshal` ni `shell=`.
  - Un `EVAL` Redis n'est admis qu'avec un script non construit.
  - `subprocess` n'est permis que dans `scripts/audit.py` (pip-audit et npm audit, commandes fixes, sans shell).
  - Le code produit n'importe jamais un module par son nom (`import_module`).
- Les agents n'utilisent ni `str.format`, ni `format_map`, ni `'…' % valeur`, ni `string.Template`, et chaque appel de log a un message littéral (une valeur en premier argument serait lue comme un format `%`).
- **Test de 2.5 précisé** : « seul `ingest()` publie sur `raw_events` » repérait tout fichier qui *nomme* le flux, donc aussi le Triage qui ne fait que le consommer. Il cherche maintenant les appels `publish` et `xadd` vers ce flux, avec un témoin positif et un négatif.

**Base (migration `0005_triage`)** : `alerts.occurred_at` (heure OCSF de l'événement, et non celle du traitement : la corrélation sur 15 minutes et un backfill de 90 jours en dépendent), `alerts.last_occurred_at`, `alerts.event_count` (≥ 1), contrainte `last_occurred_at ≥ occurred_at`, index `(organization_id, occurred_at)`.

## Étape 2.6b — Analyst, corrélation, attaques, runner, poller, maintenance (2026-11-07)

**Décisions de Maxime avant l'étape**
- **Ordre des règles validé**, avec un test de propriété : sur 2 000 événements générés (Hypothesis, combinaisons improbables comprises), la règle gagnante n'a jamais une sévérité inférieure à une autre règle déclenchée. Le test passe, donc on garde « la première règle gagne ». Mutation vérifiée : sans l'exclusion des vulnérabilités dans R-SOURCE-HIGH, Hypothesis trouve un contre-exemple (vulnérabilité de CVSS 7, sévérité source « High »).
- **Une alerte `info` n'ouvre pas d'incident.** Elle est enregistrée et publiée, et s'ajoute à un incident corrélé s'il existe, sans en relever la sévérité ni en ajouter de raison. Sinon, un backfill de 200 alertes de faible gravité donnerait 200 incidents dans le feed. Conséquence : l'incident `info` de la démo (inc-4806) ne sera pas reproduit tel quel par le simulateur.
  - **Phase 2** : un regroupement des alertes `info` **par source** (une ligne « 37 informations sur acme-corp/infra cette semaine »), pour qu'elles restent consultables sans encombrer le feed.

**Preuve « tests d'abord »** (`apps/agents/tests/analyst/test_guarantees.py`) : les tests ont été lancés contre un premier jet volontairement naïf de l'Analyst (numéro `max() + 1`, pas de verrou, corrélation sans filtre d'organisation ni de statut, pas de contrôle « alerte déjà reliée »). Résultat : **6 échecs sur 7**.
- **Organisations, sans RLS** (Analyst en superuser) : l'alerte de B était rattachée à l'incident de A. La clé étrangère composite de 2.3 l'a bloquée par une erreur d'intégrité, mais la fusion était bien tentée.
- **D-28** : la nouvelle alerte rejoignait l'incident résolu.
- **Concurrence** : 20 créations simultanées donnaient des doublons de numéro (erreur d'unicité), et 10 alertes de la même IP traitées en même temps ouvraient 5 incidents.
- **Double traitement** (crash simulé, puis appels répétés) : le second passage tentait de relier une seconde fois la même alerte.
- **Seul succès** : « organisations, avec RLS ». La RLS suffit à elle seule. C'est pourquoi le test existe en deux versions, et la version sans RLS prouve que le code filtre aussi l'organisation lui-même.

Avec le vrai code : 7/7.

**Analyst** (`analyst.py`) : une transaction par alerte, sous la RLS de l'organisation du message.
1. **Verrou de l'organisation** (`pg_advisory_xact_lock` sur `analyst:<org>`) : les analyses d'une même organisation sont sérialisées, les autres organisations ne sont pas ralenties. Sans ce verrou, deux alertes corrélées traitées en même temps ne se voient pas. Ordre des verrous fixé : celui de l'Analyst, puis celui du journal (0002), jamais l'inverse.
2. **Idempotence en base** : une alerte appartient à un incident au plus (`incident_alerts` unique `(organization_id, alert_id)`), et l'incident ouvert par une alerte porte `idempotency_key = alert:<id>`, unique par organisation. Une alerte déjà reliée ne fait plus rien, ni écriture ni notification. Une alerte supprimée (`suppressed_by`) est ignorée.
3. **Corrélation** (`correlation.py`) : même organisation (filtre explicite en plus de la RLS), même chaîne (réelle ou démo), même IP **ou** même ressource (`resource.uid`, sinon `resource.name`), fenêtre de 15 minutes autour de l'incident, **dans les deux sens** (un événement en retard ou issu d'un backfill rejoint un incident plus récent), jamais un incident résolu (D-28). L'acteur seul ne corrèle pas : deux actions légitimes d'un même développeur ne forment pas un incident. S'il y a plusieurs candidats, le plus récemment actif l'emporte. La ligne trouvée est verrouillée (`FOR UPDATE`).
   - Bornes testées : 15 min pile → même incident, 15 min et 1 s → deux incidents.
4. **Création** : numéro par `allocate_incident_number` (2.3, verrou de ligne), puis incident, lien, chronologie avec le déclencheur, entités et entrée `created` du journal (`actor_type = agent`, `actor_id = analyst`, `metadata` = alerte, règles, origine). L'origine (`live` ou `backfill`) vient du raw_event, `is_demo` de la source, `trigger_source_id` de l'alerte.
5. **Rattachement** : compte, `first_seen` et `last_seen`, sévérité la plus haute, raisons recalculées sur les règles de **toutes** les alertes de l'incident. Ajout d'une ligne de chronologie (non déclencheur) et des entités nouvelles (sans doublon). Pas d'entrée dans le journal : l'énumération des actions (spec) n'en prévoit pas pour un ajout d'alerte.
6. **Entités** (`incident_entities`) : acteur (`user`, rôle `actor`), IP d'origine (`ip`, rôle `source`), ressource (`resource`, rôle `target`). Si l'événement a été purgé avant l'analyse, seule l'IP de l'alerte reste.
7. **Notification** `incident.created` ou `incident.updated` sur le canal de l'organisation, **après** la validation. Une notification perdue ne fait rien perdre : le front relit l'API.

**Tout ou rien** (`test_atomicity.py`) : chaque écriture (lien, chronologie, entités, journal, attaque) est mise en échec tour à tour, **après** avoir eu lieu. Il ne reste rien, pas même le numéro d'incident consommé. Le même message, retraité, donne ensuite exactement un incident `inc-1000`, et la chaîne du journal est vérifiée intacte. La chaîne est aussi vérifiée après les créations concurrentes et dans le test de bout en bout.

**Texte de base** (`incident_text.py`, remplacé en 2.7) : titre = celui de l'alerte déclencheuse ; une raison fixe par règle réellement déclenchée (`RULE_REASONS`, aucune valeur de log), 4 au plus ; résumé = titre, impact fixe par sévérité, entités concernées ; playbook vide. Un playbook générique serait du remplissage : les étapes propres à la ressource arrivent avec les templates.

**Attaques (D-16)** (`attacks.py`) : une attaque par alerte au plus (`attacks.alert_id` unique), seulement si toutes ces conditions sont réunies :
- alerte critique ou warning ;
- type lu dans l'OCSF. Échec d'authentification ou R-BRUTEFORCE → `brute-force`. `finding.types` contenant `recon`, `ddos` ou `api-abuse` → `scan`, `ddos` ou `api-abuse`. Ces trois valeurs sont ajoutées à `FindingType` ; elles ne changent pas la sévérité ;
- IP **publique**. Les blocs RFC 5737 sont admis pour les sources démo seulement. Jamais une IP privée, de bouclage, de lien local (dont 169.254.169.254), CGNAT ni multicast ;
- origine connue : `src_endpoint.geo` de l'événement, qui n'est alors jamais résolue une seconde fois. Sinon, le géolocaliseur branché en 3.3 ;
- région de la source dans la table statique `clearsoc_shared/regions.py` (22 régions AWS, 16 GCP, coordonnées de la ville). Cette table vit hors des agents parce qu'elle nomme les fournisseurs.

Il manque un élément : pas d'attaque, sans erreur. Une ligne fausse sur la carte serait pire qu'une ligne absente.
- **Défaut trouvé par les tests** : `ipaddress.ip_address("224.0.0.1").is_global` vaut `True` en Python, parce que le multicast ne figure pas dans sa liste des réseaux non globaux. Il est exclu explicitement.

**Runner** (`runner.py`, `python -m clearsoc_agents.runner`) : Triage, Analyst, poller, et la purge si `DATABASE_MAINTENANCE_URL` est fournie. Les stubs (`veille.py`, `response.py`, `briefing.py`, `process()` vide, `enabled = False`) ne sont pas lancés.
- Chaque job tourne sous `supervise`. Une exception, ou un arrêt inattendu, le fait relancer après 1 s, 2 s, 4 s… jusqu'à 60 s. Le délai repart à 1 s après une minute sans panne. Les autres jobs continuent (testé).
- SIGTERM et SIGINT déclenchent l'arrêt. Chaque job termine ce qu'il fait, et un message non acquitté sera repris par XAUTOCLAIM. Au-delà de 30 s, les jobs qui traînent sont annulés. Les connexions sont toujours fermées et les gestionnaires de signaux d'avant rétablis (testé avec `signal.raise_signal(SIGTERM)`).
- Le message toxique part en dead letter (2.4, retesté au niveau de l'agent).
- Configuration (`settings.py`) : `DATABASE_URL`, `REDIS_URL`, `ENCRYPTION_KEY` obligatoires, `DATABASE_MAINTENANCE_URL` facultative et forcément différente de `DATABASE_URL`. Les URL et la clé sont masquées dans le `repr`.
- Nommage : le runner manipule des `Job`, et non des `Service`, pour ne pas les confondre avec l'énumération des services cloud (le test d'architecture les aurait d'ailleurs confondus).

**Poller** (`poller.py`)
- **Liste des sources** : `poller_list_sources()`, fonction SECURITY DEFINER sur le modèle de `webhook_find_source` (migration 0006). Elle renvoie uniquement `(organisation, source)` des sources actives et réelles de toutes les organisations. Son propriétaire, `clearsoc_poller`, ne se connecte jamais et ne lit que 4 colonnes (`id`, `organization_id`, `enabled`, `is_demo`). Testé comme les autres fonctions : propriétaire, `search_path`, EXECUTE retiré à PUBLIC, colonnes, droits.
  - **Limite (fermée en 2.8, partie A : rôles séparés, voir plus bas)** : le rôle applicatif, donc aussi l'API, peut obtenir les identifiants de toutes les sources de tous les clients. Ce sont des UUID aléatoires, sans nom ni secret. Un webhook exige en plus la signature HMAC. Séparer le rôle des agents de celui de l'API supprimerait cette exposition : à trancher en 3.6.
- **Verrou par source** dans Redis (`SET NX PX`, 15 min, jeton aléatoire, libération par compare-et-supprime) : deux pollers, dans ce processus ou un autre, n'interrogent jamais la même source en même temps. Le verrou est libéré même en cas d'échec, et seul son propriétaire peut le libérer (testé).
- **Backfill d'abord**, tant qu'il n'est pas terminé, puis poll à chaque `POLL_INTERVAL` du connecteur. La période d'un backfill déjà engagé est reprise telle quelle, sinon il repartirait de zéro à chaque tour (testé).
- **Backoff exponentiel par source** : 1 min, 2, 4… jusqu'à 1 h, avec gigue, et remise à zéro au premier succès. Testé : 60, 120, 240, 300, 300 s avec un plafond de 300 s. Une source en échec ne bloque jamais les autres. Une source en push ou dont le connecteur n'est pas disponible est réexaminée au bout d'une heure.
- Le poller ne lit jamais le service d'une source : le registre choisit le connecteur.

**Maintenance** (`maintenance.py`) : purge horaire des `raw_events` de plus de 7 jours, **uniquement** avec `DATABASE_MAINTENANCE_URL` (rôle `clearsoc_maintenance`). Sans elle, il n'y a pas de purge, un avertissement au démarrage, et jamais de repli sur `DATABASE_URL`. Une purge lancée avec le rôle applicatif est refusée. Une purge en échec ne fait pas tomber la tâche.

**Tests d'architecture** (ajouts)
- Seule exception à la règle « aucun agent ne lit `service` » : `analyst.py`, qui recopie le service de la source dans la chronologie pour l'affichage. Un second test vérifie qu'il ne sert jamais à décider : pas de comparaison, de `match`, de condition ni de clé de dictionnaire portant sur `service`.
- Seul `maintenance.py` appelle la purge, et il n'utilise jamais `database_url`.

**Bout en bout sans API** (`test_pipeline_end_to_end.py`) : deux organisations, des événements injectés par `ingest()`, puis le Triage et l'Analyst lancés comme consumers réels sur les vrais flux. On obtient :
- dans A, 12 échecs SSH plus une détection de la même IP par une autre source, réunis en un incident de brute force passé en critique (2 alertes, chronologie sur deux services, entités, attaque sur la carte vers Paris), et un secret exposé dans un second incident ;
- dans B, son propre `inc-1000` ;
- deux journaux intacts.

**Base (migration `0006_analyst`)** : `incidents.idempotency_key` (unique par organisation), `incident_alerts` unique par alerte, `attacks.alert_id` (clé étrangère composite, unique), index `incident_entities (organization_id, kind, value)` et `incidents (organization_id, last_seen)`, rôle `clearsoc_poller` et fonction `poller_list_sources()`.

## Étape 2.7 — LLMProvider et templates (2026-11-08)

**Ce qui est livré** (`apps/agents/clearsoc_agents/llm/`)
- `IncidentText`, schéma strict commun à tous les providers : 2 à 4 raisons (D-25), 4 ou 5 étapes numérotées, longueurs bornées, texte brut uniquement. Il refuse `None`, `null`, `undefined` (hors d'une valeur citée entre guillemets), accolades, crochets, balisage HTML ou Markdown, retour à la ligne, double espace (insécables comprises), phrase vide, espace avant une virgule ou un point, et tout secret en clair. Une réponse de LLM invalide sera rejetée par le même contrôle (3.8).
- Provider `template` (défaut), 7 templates : les 6 de la spec, plus **`public_exposure`** (ajout : sans lui, le bucket public et le pare-feu ouvert de la nuit de démo tomberaient sur `generic`). `ssh_bruteforce` couvre tout brute force et ne nomme un protocole que si la donnée le dit, ce qu'aucun champ OCSF de la Phase 1 ne fait.
- Choix du template : règle principale de l'incident (la première par priorité parmi les règles de **toutes** ses alertes), puis forme de l'OCSF pour R-SOURCE-HIGH (finding `exfiltration` → `mass_download`, connexion réussie ou usage d'identité → `suspicious_login`). Un champ requis manque → `generic`. Un template qui lève ou produit un texte refusé → `generic`, puis un dernier recours de phrases fixes (`minimal`). Le rendu ne lève jamais : un défaut de template ne doit pas envoyer l'alerte en dead letter.
- Variantes : 2 formulations par phrase clé, choisies par hash de `(phrase, identifiant public de l'incident)`.
- Chaque raison porte un **fondement** (règle déclenchée ou fait observé de `FACTS`), non affiché, vérifié par les tests.
- Sélection (`LLM_PROVIDER`, validé au démarrage des agents), repli sur `template`, disjoncteur (429 quota : ouverture immédiate pour `retry_after` ou 1 h, jamais de nouvel essai en boucle ; 3 échecs consécutifs : 5 min ; un seul essai à l'échéance), politique de données par incident, délai maximal. `gemini.py` et `anthropic.py` lèvent `NotImplementedError` et sont refusés à la configuration.
- Masquage pour LLM (`masking.py`, utilisé en 3.8) : IP, e-mails et secrets → `IP_1`, `EMAIL_1`, `KEY_1`. Un secret revient sous sa forme masquée, jamais en clair. Un jeton inventé par le modèle invalide la réponse.

**Branchement dans l'Analyst** : le texte est produit dans la transaction qui crée l'incident (complet dès sa création), puis **régénéré à chaque rattachement** à partir de toutes ses alertes (le déclencheur et les 99 plus récentes). `incident_text.py` (texte de base de 2.6b) est supprimé. L'appel LLM asynchrone reste pour 3.8.
- **Défaut trouvé par le test de bout en bout** : au rattachement, lire `incident.public_id` (colonne calculée par la base, expirée par le flush) déclenchait un chargement paresseux interdit en async (`MissingGreenlet`) : les alertes rattachées partaient en dead letter. L'identifiant est désormais `f"inc-{number}"`, même formule que la colonne.

**OCSF : champs ajoutés, tous facultatifs** (`clearsoc_shared/ocsf.py`). Sans eux, un template ne peut pas écrire « commit a3f9c1e », « corrigé en 0.32.6 » ou « 214 lectures en 3 minutes » sans inventer. Noms repris d'OCSF quand il existe un équivalent :
- `count`, `start_time`, `end_time` (événement agrégé) ;
- `actor.credential_uid` (clé utilisée) ;
- `resource.visibility` (`public` / `private` / `internal`) ;
- `finding.package` (`name`, `version`, `fixed_in_version`), `finding.file_path`, `finding.commit_uid`, `finding.credential_uid`, `finding.validity` (`active` / `inactive`) ;
- `FindingType.EXFILTRATION`, qui choisit le texte et ne change pas la sévérité.

Le tableau « ce que lisent les templates » est dans `docs/connector-template.md`, pour les connecteurs de 3.1 et 3.2.

**Données sensibles et données hostiles**
- Tables qui nomment des fournisseurs, hors des agents (règle d'or) : `clearsoc_shared/redact.py` (formats de secrets, masquage 4 + 4 au plus, longueur du masque fixe) et `clearsoc_shared/credentials.py` (type de secret → libellé, genre, gestes de révocation). Le test d'architecture a d'ailleurs refusé un « AWS » laissé dans un exemple de docstring.
- Toute valeur lue dans un log passe par `clean()` : secrets masqués, `{}[]<>`, accent grave, astérisque et barre oblique inverse remplacés par un équivalent sans effet (`*` → `✱`, `[x]` → `(x)`), troncature entre deux mots avec « … », valeur sans lettre ni chiffre considérée comme absente.

**CISA KEV** (R-2) : instantané réduit (CVE, date d'ajout, usage par rançongiciel), 127 Ko, versionné avec sa version et sa date (`llm/data/cisa_kev.json`, version 2026.11.06, 1 769 CVE). Rafraîchi par `uv run python -m scripts.refresh_kev` (`--check` pour comparer), seul appel réseau, vers l'URL CISA en dur. Constat : CVE-2023-4863 (libwebp) y figure, **CVE-2024-6387 (regreSSHion) et CVE-2025-29927 (Next.js) non** : leurs textes disent qu'elles n'y figurent pas, à la date de l'instantané.

**Scénarios** (`scripts/scenarios/*.json`) : 6 scénarios OCSF (`night`, `quiet`, `ssh-bruteforce`, `exposed-key`, `mass-download`, `cve-critical`), IP RFC 5737, géolocalisation fournie, rafales décrites par `repeat` (expansion déterministe). `night` donne 2 critiques et 5 à surveiller, et laisse 2 sources sans incident. Rejeu en mémoire (`scripts/scenarios/offline.py`) pour l'aperçu et les golden ; le test `test_scenarios_pipeline.py` vérifie que le vrai pipeline (ingest, Triage, Analyst, base) produit **exactement** les mêmes incidents et textes.

**Limites connues, à trancher plus tard**
- ~~**Clé exposée puis utilisée = deux incidents.**~~ Levée le jour même : corrélation sur l'empreinte de la credential (voir « Corrections après relecture » ci-dessous).
- **Brute force : un minimum, pas un total.** Une alerte porte le plus grand nombre d'échecs vu sur 5 minutes glissantes : le texte écrit « au moins 231 échecs en 5 minutes », jamais « 412 échecs ». Le nombre de comptes visés n'est pas connu (agrégation).
- **Compte figé entre deux alertes** : le Triage met à jour une alerte de brute force sans la republier (2.6a), et le texte n'est régénéré qu'au rattachement d'une nouvelle alerte. Le compte affiché est celui du dernier rattachement, toujours un minimum vrai.
- **Variantes et simulateur** : la formulation dépend du numéro d'incident. Deux lancements du simulateur donnent les mêmes textes seulement si les numéros sont les mêmes (à traiter en 3.4 avec `--reset`).

**Tests** (aucun réseau) : schéma (17 motifs interdits), français (nombres, pluriels 0/1/n, dates au format de `lib/format.ts`, durées, contractions), masquage des secrets et types de credentials, KEV (dont une propriété sur 200 CVE générées : jamais « exploitée » hors instantané), propriétés Hypothesis (400 incidents par propriété, valeurs hostiles et secrets glissés partout : rendu sans repli caché, aucun motif interdit, aucun secret en clair, pas de « 1 échecs », raison ↔ règle ou fait vrai, déterminisme), repli `generic` pour chaque champ requis manquant, disjoncteur et repli, golden syrupy par scénario, bout en bout sur Docker.
- **Défauts trouvés par Hypothesis pendant l'étape** : une IPv6 (`2001:db8::7`) prise pour une phrase vide, un titre réduit à « . » qui faisait écrire « None » dans une raison, un incident d'exposition avec une seule raison, une ligne d'un caractère refusée. Tous corrigés.

### 2.7 — Corrections après relecture de Maxime (2026-11-08)

**Nouvelle règle R-BRUTEFORCE-SUCCESS (critique)**, placée juste après R-SECRET-EXPOSED. Ordre complet : R-SECRET-EXPOSED > **R-BRUTEFORCE-SUCCESS** > R-VULN-CRITICAL > R-VULN-HIGH > R-SOURCE-HIGH > R-PUBLIC-EXPOSURE > R-BRUTEFORCE > info.
- Condition : connexion réussie (`class_uid = 3002`, `status_id = 1`) depuis une IP qui a fait **plus de 10 échecs** dans la **même organisation** sur les 5 minutes qui précèdent (bornes incluses).
- Le Triage lit le compteur existant `(organisation, IP)` par `AuthFailureCounter.count()` : lecture seule (`ZCOUNT`), une connexion réussie n'alimente jamais le compteur.
- Tests : unitaires (positif, négatif, 10 contre 11, sans IP, position dans l'ordre) et sur le vrai compteur Redis (positif, 10 échecs, fenêtre de 5 min pile contre 5 min et 1 ms, autre organisation, autre IP, lecture sans écriture). Le test de propriété sur la sévérité (2 000 événements, connexions réussies et 0 à 40 échecs compris) passe toujours : la règle gagnante n'est jamais moins grave qu'une autre règle déclenchée.
- La connexion réussie rejoint l'incident de brute force (même IP) et le fait passer en critique. Elle place aussi une attaque `brute-force` sur la carte.
- Template `ssh_bruteforce` : niveau Critique et raison propre à la règle (« cela peut indiquer qu'un mot de passe a été trouvé »). Si une connexion réussie est reliée sans que la règle ait déclenché (hors fenêtre), elle est citée comme fait, au niveau Attention. Le template prend l'adresse **du brute force**, pas la première adresse de l'incident : Hypothesis a trouvé un incident à deux adresses où la connexion critique était ignorée.

**Corrélation sur la credential** (migration `0007_credential_entities`).
- Nouveau type d'entité `credential` dans `incident_entities`. La valeur est `hmac-sha256:` + `HMAC-SHA256(organizations.entity_salt, identifiant)`, et **jamais l'identifiant**. Une contrainte CHECK refuse toute autre forme : une valeur en clair est rejetée par la base (testé).
- `organizations.entity_salt` : 64 caractères aléatoires par organisation, tirés à la création (`gen_random_uuid`, natif). La même clé dans deux organisations donne deux empreintes sans rapport. Le rôle applicatif ne peut pas modifier le sel (testé).
- Sources des identifiants : `finding.credential_uid` (secret exposé) et `actor.credential_uid` (clé utilisée). La corrélation garde ses garanties : même organisation (filtre explicite et RLS, testé aussi en superuser avec un sel forcé identique), même chaîne, 15 minutes (bornes testées), jamais un incident résolu. Une autre clé ne corrèle pas.
- L'affichage reste masqué (`AKIA••••MPLE`), lu dans l'événement.
- Contrat pour les connecteurs (3.1, 3.2) : **le même identifiant des deux côtés** (l'ID de la clé d'accès, jamais le secret). Une valeur masquée ne corrèle qu'avec la même valeur masquée. **Remplacé en 3.1** : empreinte de la valeur complète calculée par le connecteur avant le masquage, un masque ne corrèle plus jamais (voir « 3.1 — Corrections »).
- Conséquences sur les scénarios. `exposed-key` donne **un** incident critique à deux alertes. Dans `night`, la clé exposée et la lecture massive du bucket se rejoignent (l'histoire d'inc-4821) ; pour garder 2 critiques et 5 à surveiller, `night` gagne un brute force SSH suivi d'une connexion réussie sur le bastion (02:20 → 02:25 UTC, hors de la fenêtre de 15 min de l'alerte regreSSHion de 01:04, qui vise la même machine).
- La limite « clé exposée puis utilisée = deux incidents » de la section précédente est donc levée.

**Titres rédigés par les templates.**
- `IncidentText.title` : 10 à 80 caractères, mêmes contrôles que le reste du texte. Le titre nomme la ressource, l'adresse ou la CVE (« Bucket acme-prod-exports exposé publiquement », « CVE-2023-4863 : sharp vulnérable dans acme-corp/web-app »), jamais le texte brut de la source.
- Les valeurs y sont raccourcies (36 caractères), puis le titre est borné à 80 avec « … ».
- L'Analyst écrit ce titre sur l'incident, à la création et à chaque rattachement. **Le titre brut reste dans l'alerte (`alerts.title`) et dans la chronologie (`incident_timeline.title`)**. L'aperçu l'affiche sous chaque incident.
- Tests : longueur, absence de mots anglais des titres bruts, titre différent du titre brut, cohérence avec le template (une CVE en tête pour une vulnérabilité, « exposé publiquement » pour une exposition…), nom très long.

**Textes corrigés**
- Débit : calculé sur la **durée affichée** (`fr.displayed_minutes`, même arrondi que `fr.duration`) : « 214 lectures en 3 minutes, soit environ 71 par minute ». Test de propriété : le débit écrit vaut toujours le nombre affiché divisé par la durée affichée. Défaut trouvé par ce test : « le rythme est celui d'un script » s'écrivait aussi pour 1 lecture par minute. Il ne s'écrit plus qu'à partir de 20 lectures par minute.
- KEV : « aucune exploitation n'y est recensée » ; « des outils d'attaque existent déjà » est retiré.
- « c'est le signe qu'un mot de passe a été trouvé » → « cela peut indiquer qu'un mot de passe a été trouvé ».
- Playbook `exposed_secret` : l'étape 1 crée la nouvelle clé. L'étape « Stocker le secret hors du dépôt » porte sur le gestionnaire de secrets et le retrait du fichier, sans redire « créez un nouveau secret ». Quand la clé a servi à lire un bucket, une étape « Lister les données lues » prend la place de la prévention.
- « dans le code issu du dépôt X » → « le risque réel dépend de l'usage que fait le dépôt X du paquet next ».
- Dates : « 1er nov. », « 6 nov. ». **Écart assumé** avec `formatTimestampUtc` du front (« 01 nov. ») : les textes suivent l'usage français, le front garde son format pour les colonnes alignées.

### 2.7 — Seconde relecture des textes (2026-11-08)

**Corrections**
- **Brute force** : « le seuil a été franchi à N reprises en M minutes (de X à Y UTC) ». Les fenêtres de 5 minutes se chevauchent : « N périodes de 5 minutes » était faux. M se lit sur les heures affichées (`fr.displayed_span_minutes`, secondes ignorées), passage de minuit compris : de 23:49 à 00:06, 17 minutes (testé).
- **Connexion réussie après brute force** : un seul point explique le lien et le niveau Critique ; l'étape « Couper la session » parle des sessions « éventuellement encore ouvertes ».
- **Exposition attaquée** : « déjà visée » (des tentatives ne sont pas une exploitation). L'impact n'affirme plus l'absence d'autres protections : « tant que l'exposition dure, l'accès repose sur la solidité de ces mots de passe ».
- **Audit d'une exposition** selon la ressource : bucket → « toute lecture ou écriture », instance, machine ou base → « toute connexion », sinon « tout accès ».
- **Vulnérabilité** :
  - « Évaluer l'exposition » : « sur l'instance X », ou « dans les services construits depuis le dépôt X » (un dépôt n'est pas atteignable) ;
  - « Redémarrer le service » : « redémarrez les services qui utilisent le paquet P sur l'instance X ».
- **Secret** : « remplacez-la dans config/.env par une référence à ce secret ».
- **Lecture massive** : « la question est de savoir quelles données ».
- **Scénarios triés par heure au chargement** (tri stable). Les événements de `night` ajoutés à 02:20 étaient rejoués après ceux de 03:41 : les numéros d'incident ne suivaient plus l'ordre de détection. Un test vérifie, pour chaque scénario, que les numéros croissants vont avec des dates de détection croissantes. Le simulateur (3.4) doit garder cet ordre.
  - Effet de bord : dans `night`, le brute force du bastion devient inc-1005 et la clé exposée inc-1006. Les variantes dépendant du numéro, deux phrases de ces incidents changent de formulation (choix déterministe, aucun fait modifié).
- **Délai entre exposition et usage** : il est toujours calculé de la même façon, depuis l'heure de l'événement d'usage, arrondi à la minute la plus proche (comme toutes les durées). `exposed-key` : ListBuckets à 03:47:52, soit 6 min 47 s → « sept minutes ». `night` n'a pas de ListBuckets : le premier usage est la lecture massive de 03:49:10, soit 8 min 05 s → « huit minutes ». La description du scénario disait « six » : corrigée.

**Notés, sans changement en Phase 1** (détails dans `docs/phase2-backlog.md`)
- Une ressource exposée **et** attaquée reste au niveau Attention : à rediscuter avec les règles de Phase 2.
- Une faille du catalogue KEV reste au niveau Attention : idem.
- Backlog « Vulnérabilités qui comptent » : croiser les CVE d'une ressource avec les incidents sur cette même ressource (bastion-prod-01 : CVE-2024-6387 et brute force réussi dans `night`).

## Étape 2.8 — Partie A : rôles séparés et authentification (2026-11-09)

### A1 — Un rôle par processus (migration `0008_role_split`)

**Limite « exposition du poller » fermée.** `clearsoc_app` (commun à l'API et aux agents) est remplacé par deux rôles de connexion :

- `clearsoc_api` : n'a **pas** EXECUTE sur `poller_list_sources()`. Il garde `auth_find_user`, `webhook_find_source` et (0009) `auth_refresh_lookup` ;
- `clearsoc_agents` : `poller_list_sources()` seulement, ni `auth_find_user` ni `webhook_find_source`.

Les deux sont NOSUPERUSER, NOBYPASSRLS, sans appartenance à un autre rôle et propriétaires d'aucune table. Les politiques `tenant_isolation` visent les deux, celles de `users` l'API seule. `clearsoc_app` perd tous ses droits et son LOGIN ; il n'est pas supprimé, car un rôle appartient au serveur et non à la base.

**Droits revus table par table** (liste exacte figée par `packages/db/tests/test_roles.py` : ajouter un droit fait échouer la suite) :

| Table | API | Agents |
|---|---|---|
| organizations | SELECT (id, name, created_at), INSERT (id, name) | SELECT (id, next_incident_number, entity_salt), UPDATE (next_incident_number) |
| users | SELECT, INSERT, UPDATE (name, hashed_password, avatar_url, timezone) | — |
| memberships, invitations | SELECT, INSERT | — |
| notification_preferences | SELECT, INSERT, UPDATE (3 booléens) | — |
| sources | SELECT **sans** `credentials_encrypted`, INSERT (colonnes de création), UPDATE (status, error, credentials_encrypted) | SELECT, UPDATE (status, error, last_sync_at, sync_state) |
| raw_events | INSERT seulement (webhook : écrit, ne relit jamais) | SELECT, INSERT |
| alerts | SELECT | SELECT, INSERT, UPDATE (event_count, last_occurred_at) |
| incidents | SELECT, UPDATE (**status** seulement) | SELECT, INSERT, UPDATE (tout **sauf** status) |
| incident_alerts, incident_timeline, incident_entities, attacks | SELECT | SELECT, INSERT |
| incident_playbook_progress | SELECT, INSERT, DELETE | — |
| incident_activity | SELECT, INSERT | SELECT, INSERT |
| refresh_tokens (0009) | SELECT, INSERT, UPDATE (used_at, revoked_at) | — |
| auth_events (0009) | INSERT seulement | — |

Deux propriétés tombent de la table : **un agent ne peut pas changer le statut d'un incident** (décision humaine), et **l'API ne peut pas relire les credentials d'une source**.

**Conséquences dans le code**
- `create_webhook_source` et `rotate_webhook_secret` écrivent avec des colonnes explicites, sans `select(Source)` (qui lirait les credentials).
- `RawEvent` et `AuthEvent` n'utilisent pas `RETURNING` après l'INSERT, que l'API n'a pas le droit de lire (`eager_defaults=False`, identifiant tiré par l'application).
- Démarrage : l'API et les agents vérifient qu'ils sont connectés avec **leur** rôle (`clearsoc_db.roles.require_role`). Une URL interchangée arrête le démarrage, et le message ne contient pas l'URL.

**Variables** : `DB_APP_PASSWORD` et `DATABASE_URL` sont remplacées par `DB_API_PASSWORD`, `DB_AGENTS_PASSWORD`, `DATABASE_API_URL` (API seulement) et `DATABASE_AGENTS_URL` (agents et `clearsoc_queue.replay`). `DATABASE_MAINTENANCE_URL` reste réservée aux agents. En 3.6, chaque conteneur ne reçoit que la sienne.

**Tests** : les fixtures `api_sessions` et `agent_sessions` utilisent les vrais rôles. `seed_sessions` (superuser) sert **uniquement à préparer** les données : aucun rôle ne peut plus, seul, créer tout ce qu'un test met en place. Ce qui est vérifié passe toujours par un rôle réel. Les tests d'isolation de `packages/db` sont joués **deux fois** (API, agents), avec les tables modifiables et lisibles propres à chaque rôle. Ont été réaffectées à `seed_sessions` les préparations qui simulaient une action humaine avec le rôle des agents (incident résolu, alerte supprimée, source modifiée) : c'est exactement ce que la base refuse désormais.

**Preuve « tests d'abord »** : `test_roles.py` lancé avant la migration donnait 30 erreurs (`role "clearsoc_api" does not exist`). Après la migration : 30/30.

**Test rendu robuste** : `test_poller.py::test_one_poll_at_a_time_per_source` attendait 0,2 s fixe que le verrou soit pris, et il a échoué une fois sous la charge de la suite complète. Il attend maintenant le verrou (5 s maximum), sans rien changer à ce qu'il vérifie.

### A2 — Tests écrits avant l'implémentation

- `apps/api/tests/security/test_auth.py` (58 tests) et `test_auth_timing.py` (marqueur `timing`).
- `apps/api/tests/isolation/test_idor.py` : les cas sont confrontés à la **liste réelle des routes** de l'application. Une route sans cas d'isolation fait échouer `test_every_route_has_an_isolation_case`, et une route de la spec absente aussi. Chaque cas « route avec identifiant » vérifie d'abord un témoin (la même route sur la ressource de A répond), puis qu'avec l'identifiant de B la réponse est un 404 **identique octet pour octet** à celui d'un identifiant inexistant ou mal formé. L'état de B est comparé avant et après. Les listes ne doivent contenir aucune chaîne propre à B. `/search` est aussi testé avec des chaînes d'injection, et `/stream` est couvert par la partie C.
- `world.py` : deux organisations complètes. B a des numéros d'incident que A n'a pas (D-5 : les numéros sont propres à chaque organisation, donc `inc-1000` existe chez les deux).
- **Rouge constaté** avant l'implémentation : 51 échecs, 26 erreurs, 7 succès (les tests de validation des réglages, dont l'interface existait déjà). Après A3 : l'authentification passe entièrement. L'IDOR reste rouge (27 échecs : routes absentes, réponse 404 au témoin) jusqu'à la partie B, sauf `GET /me`, déjà en place.

### A3 — Authentification

- **Mots de passe** : argon2id, m = 19 MiB, t = 2, p = 1 (minimum OWASP), sel de 16 octets. Longueur de 12 à 128 **caractères** à l'inscription et au changement, sans troncature (argon2 n'a pas la limite de 72 octets de bcrypt). À la connexion, on vérifie jusqu'à 1 024 caractères. Un hachage aux paramètres dépassés est refait à la connexion.
- **Anti-énumération** : e-mail inconnu et mauvais mot de passe donnent un 401 `invalid_credentials` identique (statut, corps, en-têtes), après **une** vérification argon2id dans les deux cas (hachage factice calculé au démarrage). C'est vérifié de façon déterministe (espion) et mesuré : médianes de 47,5 ms contre 44,7 ms, soit 6 % d'écart.
- **Écart à la spec** : `register` répond **202 `{"status":"accepted"}` que l'e-mail soit libre ou déjà pris**. Il ne connecte pas l'utilisateur : le front enchaîne avec `login`. Sinon l'inscription révélerait quels comptes existent. Elle crée en une transaction l'utilisateur, l'organisation (« Équipe de … » par défaut), l'appartenance `owner` et les préférences.
- **Jetons** : access JWT HS256, 15 min, algorithme fixé à la vérification (ni `none`, ni confusion d'algorithme). Claims exigées : `sub`, `org`, `sid`, `iat`, `exp`, `iss`, `aud`, `jti`. L'expiration est vérifiée sur l'horloge de l'application. À **chaque** requête, on vérifie aussi que la session n'est pas révoquée (Redis) et que l'utilisateur est **encore membre** de l'organisation du jeton. Un jeton bien signé pour une autre organisation donne donc 401.
- **Refresh** : 256 bits aléatoires, seul le SHA-256 est stocké (`refresh_tokens`, RLS sur l'utilisateur courant). Rotation à chaque usage, 7 jours par jeton, 30 jours au plus par famille. Un jeton déjà consommé qui revient, y compris par deux requêtes **simultanées**, révoque toute la famille. Les access tokens en cours de la famille sont coupés aussitôt (`sid` noté dans Redis pendant leur durée de vie restante). L'événement est journalisé.
- **Cookies** : `__Host-clearsoc_access` (HttpOnly, Secure, Lax, `/`, 900 s), `__Secure-clearsoc_refresh` (HttpOnly, Secure, Strict, `/api/v1/auth/refresh`), `__Host-clearsoc_csrf` (lisible par le front, Secure, Strict, `/`). Aucun `Domain`.
- **Développement local** : le défaut reste `AUTH_COOKIE_MODE=secure`. Chrome et Firefox acceptent les cookies `Secure` et préfixés sur `http://localhost`, ce qui suffit au développement. `insecure-dev` (sans `Secure` ni préfixe, pour Safari ou un client sans contexte sécurisé) est **refusé au démarrage** si `APP_ORIGIN` n'est pas sur `localhost` ou `127.0.0.1`.
- **CSRF** : double soumission **signée et liée à la session**. Le jeton vaut HMAC(clé dérivée, `sid`), et l'en-tête `X-CSRF-Token`, le cookie et le jeton attendu pour **cette** session doivent être égaux. Il est exigé sur logout, refresh, password et toute mutation authentifiée. Le jeton d'une autre session est refusé (403 `csrf`). Register et login n'ont pas de session : ils reposent sur Origin obligatoire, JSON obligatoire (un formulaire `text/plain` ou urlencoded donne 422, testé) et SameSite.
- **Origin** : toute méthode autre que GET, HEAD et OPTIONS sous `/api/v1` exige `Origin` = `APP_ORIGIN` exactement. Absent, `null` ou un suffixe piégé donnent 403 `origin`. Seule exception : le webhook (serveur à serveur, HMAC).
- **CORS** : une seule origine, avec credentials, méthodes GET, POST et PUT, en-têtes Content-Type, X-CSRF-Token et Last-Event-ID. Jamais de joker, et un `APP_ORIGIN` qui contient `*`, un chemin ou des identifiants est refusé au démarrage.
- **Verrouillage progressif** (Redis, horloge de l'application) :
  - compté sur l'**empreinte HMAC de l'e-mail saisi**, qu'il existe ou non, et sur l'IP ;
  - seuils : 5 échecs par e-mail, 20 par IP, dans une fenêtre de 15 min ;
  - au seuil, verrou de 60 s, doublé à chaque nouvel échec, plafonné à 15 min ;
  - pendant un verrou, réponse 429 `too_many_attempts` avec `Retry-After`, sans vérifier le mot de passe et sans compter la tentative ;
  - un e-mail inconnu se verrouille exactement comme un vrai compte (testé) ;
  - une connexion réussie remet à zéro le compteur de l'e-mail.
- **Débit** : 30 requêtes par minute et par IP sur `/auth/*`, en plus du verrouillage.
- **Déconnexion** : `POST /auth/logout` révoque la session courante, `{"allSessions": true}` les révoque toutes (y compris les access en cours). Les cookies sont effacés.
- **Changement de mot de passe** : `POST /auth/password` (`currentPassword`, `newPassword`). Il révoque **tous** les refresh tokens et ouvre une session neuve pour l'appareil qui l'a demandé. Un mauvais mot de passe actuel donne un 401 uniforme et compte dans le verrouillage de l'e-mail.
- **Réponses** : `Cache-Control: no-store` sur toute l'API (middleware), plus `nosniff`, `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY` et `CSP default-src 'none'; frame-ancestors 'none'`. Format d'erreur unique `{"error": "<code>"}`. Une erreur 422 ne cite que les champs du schéma (une clé inconnue devient `<inconnu>`), et un 500 ne révèle rien.
- **Journal d'authentification** (`auth_events`, migration 0009) :
  - l'API ne peut qu'y ajouter des lignes (pas de SELECT, d'UPDATE ni de DELETE, testé) ;
  - événements : `registered`, `login_succeeded`, `login_locked` (verrou posé, portée e-mail ou IP), `logout`, `logout_all`, `refresh_reuse_detected`, `password_changed` ;
  - écrits par une seule fonction (`services/auth_journal.py`), avec une liste blanche de clés de métadonnées ;
  - jamais de secret : l'e-mail saisi n'y figure qu'en empreinte tronquée (testé : ni mot de passe, ni jeton, ni cookie, ni e-mail).
- **Appartenances** : politique `memberships_self` (0009). L'utilisateur voit ses propres appartenances sans organisation fixée, ce qui sert au choix de l'organisation au login et au refresh (la plus ancienne en Phase 1). La vérification d'appartenance par requête filtre donc explicitement **aussi** sur l'organisation du jeton.
- **Écart** : deux routes ajoutées à la liste de la spec, exigées par la consigne de 2.8 : `POST /auth/password` et l'option `allSessions` de `logout`. `GET /me` est implémenté dès la partie A, pour tester l'access token.

### Limites restantes après la partie A

- ~~**IP derrière le proxy Next**~~ : **fermée en partie B** par `TRUSTED_PROXY_HOPS` (voir ci-dessous). Reste à le régler à 1 dans le déploiement (3.6).
- **Deux onglets qui rafraîchissent en même temps** : le second est vu comme une réutilisation, et la session tombe. C'est voulu (on ne peut pas distinguer ce cas d'un vol). Le front (3.5) devra sérialiser le refresh.
- **Inscription** : un e-mail déjà pris fait le même hachage, mais pas les 4 INSERT. L'écart est de quelques millisecondes, face aux ~45 ms d'argon2id, et l'inscription est limitée en débit.
- **Changement de mot de passe** : avec une session volée, on peut verrouiller la connexion du titulaire par 5 échecs. C'est borné à 15 min, et c'est le prix du comptage par e-mail.
- **`auth_events` sans chaînage** : append-only pour l'API, mais pas chaîné comme `incident_activity` (phase 2 si besoin de preuve).
- ~~**Accepter une invitation**~~ : **les invitations sortent de la Phase 1** (décision de Maxime, partie B). La page équipe est en lecture seule.

## Étape 2.8 — Partie B : endpoints (2026-11-09)

### Réponses de Maxime avant la partie B

- **Actions de réponse** : `POST /incidents/{id}/actions`, avec le cadre complet mais **sans exécution**. Trois actions en liste blanche, chacune avec son schéma strict. La réponse est `prepared`, avec un aperçu.
- **Rotation du secret** : `POST /sources/{id}/rotate-secret`.
- **Types du front** : on ajoute seulement `apps/web/src/lib/types.ts` (des types, aucun composant).
- **Invitations** : hors périmètre de la Phase 1. `GET /team` est en lecture seule et **`POST /team/invitations` n'est pas implémenté** (écart à la spec, voulu).
- **Inscription** : **pas de vérification d'e-mail en Phase 1** (limite connue). N'importe qui peut créer un compte avec une adresse qui n'est pas la sienne. Cela ne donne accès à rien d'existant : l'inscription crée toujours une organisation neuve, et elle ne révèle pas si l'adresse est déjà prise (202 identique). La **limite de débit par IP** des routes `/auth/*` s'applique (30 par minute, `auth_ip_limit`), comme le verrouillage.

### Tests écrits avant le code

Fichiers : `contract/test_contract.py`, `security/test_inputs.py`, `security/test_actions.py`, `security/test_proxy.py`, `test_incidents.py`, `test_sources.py`, `test_overview.py`, plus les ajouts à `test_idor.py`, `test_roles.py`, `test_isolation.py`, `test_organization_activity.py` et `test_architecture.py`.

Lancés avant toute implémentation, ces fichiers donnaient **200 échecs, 1 erreur de collecte et 256 succès**. L'erreur venait de `test_inputs.py`, qui importait `ApiLimits`, pas encore écrit. Les 256 succès sont les tests existants de ces fichiers, y compris les témoins du schéma. Après implémentation, la suite complète passe.

### Endpoints : exactement la liste du plan, plus les deux ajouts demandés

Les noms de chemin suivent la spec, et chaque route a un cas IDOR et un contrat. `test_idor.py` et `test_contract.py` confrontent leurs listes à la **liste réelle des routes**, dans les deux sens. Le tableau complet (endpoint → contrat → IDOR) est dans le rapport de fin de partie B.

- **Retiré** : `POST /team/invitations` (voir ci-dessus).
- **Ajoutés** : `POST /incidents/{id}/actions` et `POST /sources/{id}/rotate-secret`, plus `POST /auth/password` (partie A).
- **`GET /stream`** existe et exige l'authentification (401 sans cookie), mais répond 503 tant que la partie C n'est pas faite.

**Piège FastAPI 0.162** : `app.routes` ne liste plus les routes des routeurs inclus, qui y apparaissent comme des `_IncludedRouter`. Les deux tests les parcourent donc avec `fastapi.routing.iter_route_contexts`, et échouent si le parcours ne trouve aucune route. En partie A, `test_every_route_has_an_isolation_case` était rouge pour cette raison aussi, pas seulement parce que les routes manquaient.

### Contrat (D-8)

- La référence est `apps/web/src/lib/types.ts` (types `Api*`, aucun import, aucun composant). Le JSON Schema `apps/api/tests/contract/api-schema.json` en est généré par `npx --yes ts-json-schema-generator@2.4.0 …` (commande exacte en tête de `test_contract.py`), **sans dépendance ajoutée au front**.
- Tous les objets refusent les propriétés en trop. Les dates sont contraintes à `AAAA-MM-JJTHH:MM:SSZ`, les identifiants (`inc-NNNN`, UUID, curseur, `whsec_`) par motif.
- `api-schema.sha256` contient l'empreinte de `types.ts` (fins de ligne normalisées). Modifier les types sans régénérer le schéma fait échouer un test.
- Les tests valident chaque réponse 2xx **et** les erreurs (type `ApiError`).

**Choix de forme** (tous dans `types.ts`) :

- **Pagination** : `ApiPage<T>` = `{items, nextCursor, total}`, pour `/incidents` et `/incidents/{id}/activity`. Les listes courtes (`/sources`, `/team`, `/connectors`) renvoient `{items}`.
- **`detectedAt`** = `incidents.created_at` (moment où ClearSOC l'a détecté).
- **`ip`** = l'entité `ip` de rôle `source` de l'incident.
- **`cve`** = la première CVE du titre rédigé. Les templates la placent en tête, et aucune colonne ne la stocke : une colonne dédiée pourra venir avec 3.1.
- **`source`** = la source déclencheuse. Si elle a été supprimée, on prend la source de l'événement déclencheur de la chronologie, puis `webhook` / « Source supprimée » en dernier recours.
- **`lastSyncAt`** est `null` tant qu'aucune synchronisation n'a eu lieu (le type du front attend une chaîne : l'adaptateur de `lib/api.ts` décidera, en 3.5).
- **`/search`** renvoie `{incidents, sources}`. Les « actions » de la palette restent statiques côté front (D-9).
- **`/attacks`** renvoie `{items, now}`, les 500 plus récentes, sans pagination. `now` est l'heure du serveur, à passer à `AttackMap` (D-9).
- **`/dashboard`** suit D-6 et D-7 (nombres bruts) : `night {start, end, period, timezone, critical, warning, safeSources, incidents}` et `metrics {activeIncidents {value, deltaVsYesterday}, avgResponseMinutes {value, deltaPctVsWeek}, sources {connected, total}, lastCritical {at}}`.

### Entrées

- **Corps** : Pydantic `strict`, `extra="forbid"`. Aucune conversion implicite (`"true"` ou `1` ne sont pas des booléens). Une clé inconnue donne 422 : impossible de choisir `organizationId` ou `userId` dans un corps (testé sur 3 routes).
- **Textes saisis** : bordés d'espaces retirés, 1 à 100 caractères, et refus des catégories Unicode de contrôle, de format et de séparateurs de ligne (NUL, ANSI, bidi, zéro-largeur). Un NUL ferait échouer PostgreSQL.
- **Paramètres de requête** : liste blanche **par route** (`deps.query_whitelist`). Un paramètre inconnu, ou répété alors qu'il est simple, donne 422. Les tris et filtres sont des `Literal` : `sort` ∈ {`-detectedAt`, `detectedAt`}, `severity` et `status` répétables, `limit` de 1 à 100.
- **Curseur** : JSON de la clé de la dernière ligne, signé par HMAC-SHA256 tronqué à 128 bits. La signature couvre un contexte qui n'est pas dans le curseur : la liste, l'organisation, le tri et les filtres. Un curseur inventé, modifié, tronqué, d'une autre organisation, d'autres filtres ou d'une autre liste donne **400 `invalid_cursor`**. La clé décodée est typée (entier, UUID) et passée en paramètre lié.
- **Recherche** : 1 à 100 caractères imprimables. `ILIKE … ESCAPE '\'` paramétré, où `\`, `%` et `_` sont échappés : `%` cherche un « % ». Le champ couvre le titre et l'identifiant public des incidents, le nom et le compte des sources. RLS plus filtre explicite. Testé avec 8 jokers et 4 injections SQL.
- **Taille** : 64 Ko par corps (`ApiLimits.max_body_bytes`), vérifiés avant lecture (Content-Length) et pendant (chunked) : 413. Le webhook garde sa propre borne de 256 Ko.
- **Débit par utilisateur** : 600 lectures et 120 écritures par minute (`ApiLimits`), dans des seaux séparés. Compté après l'authentification : une requête anonyme reçoit 401, pas 429.

### Erreurs

- Format unique `{"error": "<code>"}` (plus `fields` pour un 422), y compris pour les 404 et 405 du framework.
- **Ajout** : middleware `UnexpectedErrors`. Sans lui, Starlette renvoie bien notre 500, mais **relance l'exception vers le serveur**, qui journalise sa trace complète, message compris (le message peut contenir du SQL ou des valeurs). Désormais, seul le type est journalisé (testé avec une exception dont le message contient `hashed_password`).

### Statut des incidents

| Depuis | Vers |
|---|---|
| `open` | `acknowledged`, `escalated`, `resolved` |
| `acknowledged` | `escalated`, `resolved` |
| `escalated` | `resolved` |
| `resolved` | **aucun** (D-28) |

- Le plan ne fixait pas de table : celle-ci est la plus stricte compatible avec les trois boutons. Toute autre demande, y compris redemander le statut actuel, donne **409 `invalid_transition`** sans rien écrire.
- La ligne est verrouillée (`FOR UPDATE`) pendant la décision : 5 `resolve` simultanés donnent un 200, quatre 409 et une seule ligne de journal. Il n'existe pas de route de réouverture.

### Playbook

- `PUT {done}` remplace l'ensemble des étapes cochées (D-17 : partagées par l'équipe). Seules les étapes du playbook de l'incident sont acceptées (50 au plus, identifiants `[A-Za-z0-9_-]{1,64}`), sinon 422.
- Chaque étape réellement cochée ou décochée écrit sa ligne de journal. Renvoyer le même état n'écrit rien.

### Actions de réponse (`POST /incidents/{id}/actions`)

- **Registre fermé** (`services/actions.py`), une union discriminée sur `actionId`, un schéma strict par action :
  - `ACTION_DISABLE_ACCESS_KEY` : `accessKeyId` validé par `(AKIA|ASIA)[A-Z0-9]{16}`. Une clé **secrète** (40 caractères) est refusée et n'est jamais recopiée dans la réponse ;
  - `ACTION_BLOCK_IP` : `ip` parsée par `ipaddress`, sous forme canonique ;
  - `ACTION_CLOSE_PUBLIC_ACCESS` : `resource` validée par `[A-Za-z0-9][A-Za-z0-9._:/+=@-]{0,254}` (nom ou ARN, sans espace ni métacaractère).
- **IP refusées** : privées (RFC 1918, ULA), CGNAT, boucle locale, lien local (dont 169.254.169.254), non spécifiées, réservées, diffusion, multidiffusion, IPv4 encapsulée dans IPv6, CIDR, zéros de tête, espaces, noms d'hôte (26 cas testés). **Les plages de documentation (RFC 5737 et 3849) sont acceptées** : ce sont celles du simulateur et des tests. Elles ne désignent aucun réseau interne, et rien n'est exécuté.
- **La cible doit faire partie de l'incident** (entités enregistrées par l'Analyst), sinon 422 `target_not_in_incident`.
  - Pour une clé, l'API ne connaît que des empreintes salées par organisation (0007) et ne doit pas lire le sel. La fonction `incident_has_credential(incident, identifiant)` (SECURITY DEFINER, propriétaire `clearsoc_actions` NOLOGIN, migration 0010) calcule l'empreinte avec le sel de l'organisation **courante** et renvoie un booléen.
  - HMAC-SHA256 est écrit en SQL (RFC 2104), car pgcrypto n'est pas installé. Il est vérifié égal à celui de l'Analyst. Vu depuis A, un incident de B donne `false`, et sans organisation fixée aussi.
- **Journal** : une ligne `action_prepared` dans `incident_activity` (nouvelle valeur de l'enum, 0010), dans la même transaction, avec `{actionId, status: prepared, target}`. La cible y est masquée (`AKIA••••MPLE`). Si l'écriture du journal échoue, la réponse est un 500 et rien n'est écrit.
- **Réponse** : `{status: "prepared", actionId, incidentId, preview}`, où `preview` décrit l'action en clair et se termine par « Rien n'est exécuté… ».
- **Aucune exécution** : ni subprocess, ni shell, ni SDK. `test_architecture.py` vérifie que le module est dans le périmètre de l'analyse et qu'il n'importe aucun module capable d'agir hors du processus (os, subprocess, socket, http, httpx, requests, boto3, botocore, github…), avec un témoin positif.

### Sources

- **`POST /sources`** :
  - `webhook` est créé ;
  - `aws`, `github` et `gcp` donnent 422 `connector_unavailable` (D-13, puis 3.1 et 3.2) ;
  - un service inconnu donne 422 `invalid_request`.
  - Le mapping est validé par `FieldMapping.parse`. La réponse 201 contient la source et `{ingestPath, secret}`, **une seule fois**.
- **Rotation** : `POST /sources/{id}/rotate-secret`. Seule une source **webhook active** de l'organisation est concernée, sinon 404 identique. L'ancien secret est refusé **dès la validation de la transaction** (le webhook déchiffre le secret à chaque appel, sans cache : testé).
- **Le secret n'apparaît jamais** :
  - ni dans les logs (capture DEBUG de tous les loggers, testée) ;
  - ni dans le journal ;
  - ni dans `GET /sources`.
  - Les réponses sont `no-store`.
- **Reconnexion** : seule une source `error` ou `offline` peut être relancée. Elle passe `syncing` et son erreur est effacée. Une source saine donne 409 `source_not_in_error`.
- **Connecteurs du paquet** : `insert_webhook_source` et `replace_webhook_secret` prennent la session de l'appelant, pour que l'écriture et sa ligne de journal partagent la même transaction. `create_webhook_source` et `rotate_webhook_secret` restent des enveloppes.

### Comment le webhook lit le secret (contrôle demandé)

- **Lecture** : la route du webhook appelle `clearsoc_db.repositories.sources.find_webhook_source`, c'est-à-dire `SELECT … FROM webhook_find_source(:id)`.
- **La fonction** : `webhook_find_source(uuid)` (0004) est SECURITY DEFINER et appartient à `clearsoc_ingest`, un rôle NOLOGIN. Ce rôle n'a que `SELECT (id, organization_id, service, enabled, credentials_encrypted)` sur `sources`, par la politique `ingest_lookup`. La fonction ne renvoie que `organization_id` et `credentials_encrypted` d'une source webhook active.
- **Droits de l'API** : `clearsoc_api` n'a qu'EXECUTE sur cette fonction (0008). Son `SELECT` sur `sources` exclut `credentials_encrypted`.
- **Déchiffrement** : MultiFernet, à chaque appel, sans cache.
- **Le test l'établit** (`test_webhook_runs_as_the_api_role_and_reads_secrets_only_through_the_lookup`), sur l'application même du webhook :
  - `current_user = clearsoc_api` ;
  - `SELECT credentials_encrypted FROM sources` est refusé ;
  - la fonction répond ;
  - un appel signé est accepté.
- **Rôle des tests du webhook** : tout `test_webhook.py` passe par `make_app`, construit sur `api_sessions` (le rôle `clearsoc_api`). `seed_sessions` (superuser) ne sert qu'à **préparer** : désactiver une source (`enabled`, que l'API ne peut pas modifier) et créer une source GitHub (que l'API ne peut pas créer).

### IP du client : `TRUSTED_PROXY_HOPS`

- **Défaut 0** : `X-Forwarded-For` est ignoré et l'IP est celle du pair TCP.
- **Avec N** (1 à 5) : on retient la N-ième adresse en partant de la droite. Chaque proxy de confiance ajoute à droite l'adresse de son pair, donc ce que le client écrit à gauche n'est jamais lu.
- **Repli sur le pair TCP**, jamais sur une valeur du client : en-tête absent, dupliqué, trop long, trop court ou adresse mal formée.
- **Portée** : s'applique au débit et au verrouillage de l'authentification, au débit par utilisateur, et au webhook.
- **Démarrage** : une valeur invalide est refusée (`-1`, `abc`, `6`, `1.5`, ` 1`).
- **Tests** : un `X-Forwarded-For` falsifié à chaque requête ne contourne ni la limite de débit ni le verrouillage par IP. Derrière un proxy, la partie gauche écrite par le client est ignorée.
- **À faire en 3.6** : `TRUSTED_PROXY_HOPS=1` derrière Next.

### Journal hors incident (`organization_activity`, migration 0010)

- **Événements** : `source_created`, `source_reconnect_requested`, `webhook_secret_rotated`, `notification_preferences_updated`.
- **Droits de l'API** : `INSERT` sur des colonnes précises, et `created_at` n'en fait pas partie : c'est la base qui date. Elle n'a ni `SELECT`, ni `UPDATE`, ni `DELETE`, et la politique d'INSERT impose son organisation.
- **Append-only** : un trigger refuse `UPDATE`, `DELETE` et `TRUNCATE` à tout le monde, superuser compris.
- **Tests** : `packages/db/tests/test_organization_activity.py`, et `test_roles.py` fige les nouveaux droits.
- **Écriture** : une seule fonction, `services/journal.record`, pour les deux journaux. Le type d'action choisit la table. Les clés de métadonnées sont en liste blanche, et une valeur qui ressemble à un secret est refusée.

### Front

- **Seul fichier ajouté** : `apps/web/src/lib/types.ts`.
- **Vérifications** :
  - `tsc --noEmit` passe ;
  - captures Playwright : 61 identiques, et 1 ignorée (le drawer mobile, en desktop) ;
  - aucun autre fichier du front n'est modifié.
- **Ajout côté API** : la dépendance `tzdata`, car Windows n'a pas de base de fuseaux horaires (`zoneinfo`, fenêtre de nuit D-6).

### Limites restantes après la partie B

- **`organization_activity` sans chaînage**, comme `auth_events` : il est append-only, mais une altération par un superuser n'y serait pas détectable.
- **Une métrique du journal** (temps de réponse) mêle l'heure de la base, qui date le journal, et celle de l'application, qui fixe les fenêtres. En production, les deux sont la même horloge. Les tests de la partie C devront préparer des lignes de journal datées.
- **Pas de rôle** : tout membre peut faire tourner un secret ou relancer une source (pas de distinction owner/member en Phase 1).
- **Actions de réponse** : seuls les trois identifiants sont reconnus, et les plages de documentation sont acceptées pour l'IP. À l'exécution (Phase 3), il faudra refuser ces plages hors démo et valider la cible côté fournisseur.

## Étape 2.8 — Partie C : journal, métriques, temps réel (2026-11-10)

### Réponses de Maxime avant la partie C

- **Journal `viewed`** : oui, au plus une ligne par utilisateur, par incident et par heure, aux conditions suivantes :
  - écriture au mieux, son échec journalisé techniquement sans contenu sensible ;
  - exclue des métriques ;
  - testée (même heure, autre utilisateur, une heure plus tard).
- **Notes demandées, sans changement de comportement** : voir « Conditions pour la suite » en fin de section.

### Tests écrits avant le code

Fichiers : `test_journal_transactions.py`, `test_dashboard_metrics.py` (avec `journal_support.py`), `security/test_stream.py` (avec `sse_support.py`), le contrat des messages SSE, le test xfail RFC 5737, et `packages/queue/tests/test_notifications.py` réécrit.

Lancés avant toute implémentation (sortie gardée) :
- **API** : 7 échecs, 24 erreurs (`StreamSettings` absent), 41 succès, 4 xfail ;
- **queue** : erreur de collecte (`read`, `bounds` et `DEFAULT_RETENTION` absents).

Les 41 succès comprennent les **36 tests de transaction** : la partie B écrivait déjà le journal dans la transaction de la mutation. Pour prouver qu'ils détectent un vrai défaut, j'ai fait une **mutation volontaire** : un `commit()` entre le changement de statut et sa ligne de journal. Résultat : 9 échecs (6 tests de rollback où le statut restait validé, 3 témoins). La mutation a ensuite été retirée.

### Journal dans la même transaction

- Pour **chaque** route qui modifie quelque chose (9 routes, liste confrontée aux routes réelles), trois pannes :
  - `journal_fails` : l'écriture du journal échoue ;
  - `business_fails` : la base refuse l'écriture métier, via un trigger posé le temps du test sur la table visée ;
  - `fails_after_journal` : la ligne de journal est écrite, puis la requête échoue.
- Résultat attendu à chaque fois : 500 `internal`, et la photographie complète de l'organisation reste identique (statuts, playbook, sources et leur secret, préférences, les deux journaux).
- Seules exceptions, listées dans le test : les routes d'authentification (journal `auth_events`) et l'ingestion.
- `POST /incidents/{id}/actions` n'a pas d'écriture métier (le journal est son effet) : seuls deux cas s'y appliquent.

### Consultation d'un incident (`viewed`)

- **Où** : seul `GET /incidents/{id}` compte comme une consultation. Le feed, le journal et le playbook n'en sont pas.
- **Fréquence** : au plus une ligne par (utilisateur, incident), sur une **heure glissante** mesurée avec l'horloge de l'application.
  - La dernière consultation journalisée est notée dans Redis (`journal:viewed:{org}:{user}:{incident}`).
  - Un script Lua compare et réserve en une seule opération : deux onglets ouverts ensemble ne font qu'une ligne.
- **Au mieux** : l'écriture se fait dans sa propre transaction, **après** la lecture.
  - Si Redis ou la base échoue, la réponse reste un 200 complet.
  - L'échec est journalisé en `WARNING` par son seul type d'exception (« Consultation non journalisée (viewed, RuntimeError) »), sans message, sans incident et sans utilisateur (testé avec un message d'exception qui ressemble à un secret).
  - Si le journal échoue après la réservation, celle-ci est rendue : la consultation suivante est journalisée (testé).
- **Tests** :
  - 4 consultations dans la même heure donnent 1 ligne ;
  - un collègue de la même organisation obtient sa propre ligne ;
  - un autre incident a sa propre ligne ;
  - à 60 min pile après la première consultation, une nouvelle ligne est écrite ;
  - un identifiant de B donne un 404 sans aucune ligne chez B.
- Une consultation ne publie aucune notification et ne compte dans aucune métrique.

### Métriques du tableau de bord (depuis le journal, en une requête SQL)

- **Lecture du journal** : seules 4 actions sont lues : `created`, `acknowledged`, `escalated` et `resolved`. `viewed`, `action_prepared` et les lignes des agents (texte généré…) ne peuvent donc jamais compter.
- **Agrégat** : une sous-requête calcule, pour chaque incident, sa création, sa première résolution et sa première **décision d'un utilisateur**. Le reste n'est que des agrégats filtrés.
- **Incident actif à l'instant t** : ligne `created` à t ou avant, et aucune ligne `resolved` à t ou avant. L'écart compare maintenant et il y a 24 h.
- **Temps de réponse** : de `created` à la première décision d'un utilisateur, pour les incidents créés dans les 7 derniers jours, comparés aux 7 jours précédents (écart en %).
  - **Écart avec la partie B** : la partie B ne retenait que `acknowledged`. Or un incident résolu ou escaladé directement a bien reçu une réponse. Le commentaire de `ApiMetrics` dans `types.ts` est mis à jour (sans changement de forme).
- **Sources et dernier critique** : sources connectées sur total, et date du dernier incident critique, lue dans la table des incidents (heure de détection).
- **Test à deux organisations** (`test_dashboard_metrics.py`) :
  - les lignes de journal sont **datées** : le superuser de test désactive les triggers le temps d'une transaction (`session_replication_role = replica`) et écrit la ligne avec la **vraie** fonction de chaîne (`activity_row_hash`). `verify_activity_journal` ne trouve aucune rupture (testé) ;
  - les deux organisations ont des chiffres différents (A : 7 actifs, −1, 60 min, +200 % ; B : 10 actifs, +1, 5 min, +150 %). Une seule ligne de l'autre organisation fausserait le résultat ;
  - une rafale de `viewed` datés ne change aucun chiffre, et une action préparée n'est pas une réponse.

### Temps réel : `GET /stream` (SSE)

**Transport : un Redis Stream plafonné par organisation, à la place du canal pub/sub du plan.**
- Le flux doit reprendre là où le navigateur s'est arrêté (`Last-Event-ID`). Un message pub/sub publié pendant une reconnexion est perdu.
- La clé reste `notifications:{org}`, construite depuis un UUID validé, donc l'isolation reste structurelle.
- `notify()` garde sa signature pour l'Analyst et renvoie maintenant l'identifiant de l'événement. Le journal garde les 1 000 derniers événements (tronquage exact) et expire après 7 jours sans événement.
- `subscribe()` (pub/sub) est retiré. Le test de l'Analyst lit désormais ce journal.

**Isolation, deux barrières indépendantes** :
1. Le journal lu est celui de l'organisation du **jeton vérifié**. Aucun paramètre n'est accepté : la liste blanche est vide, donc `?organization_id=` donne 422. Un en-tête `X-Organization-Id` est ignoré, et un `Last-Event-ID` ne choisit qu'une position.
2. Chaque événement est **relu sous RLS** pour obtenir l'identifiant public de la ressource.
   - Un événement qui vise une ressource de B, même publié par erreur dans le journal de A, est introuvable, et rien n'est envoyé (testé).
   - Une source désactivée n'est pas annoncée.

**Messages minimaux** :
- `id` = position dans le journal, `event` = type, et `data` = `{"type","id"}` avec l'identifiant **public** (`inc-NNNN`, ou UUID de source). Ni titre, ni sévérité, ni UUID interne d'incident. Le front relit la ressource par l'API.
- Types transmis : `incident.created`, `incident.updated`, `source.updated`. `alert.created` et tout type inconnu ne sont pas transmis. Une entrée illisible est sautée, mais fait avancer la position : pas de relecture en boucle.
- Messages de contrôle, sans `id` : `reset` (reprise impossible, tout recharger) et `session.ended` (envoyé avant que le serveur ne ferme).
- Types dans `types.ts` : `ApiStreamEvent` et `ApiStreamControl`. Le schéma est régénéré, et le test de contrat valide les vrais messages.

**Reprise bornée** (`Last-Event-ID`, au format `ms-seq` de Redis) :
- Rejeu exact si la position est couverte et qu'au plus `max_replay` événements manquent (100).
- Sinon `reset`, puis le direct :
  - trop d'événements manqués ;
  - position effacée par le plafond (détectée avec `entries-added` > `length` de `XINFO STREAM`) ;
  - journal vide ou expiré ;
  - position **future** (forgée) : sans cela, elle gèlerait le flux.
- Un identifiant mal formé est ignoré (7 formes testées).
- Un `Last-Event-ID` venu du flux de B ne rejoue que des événements de A.
- Piège : `max-deleted-entry-id` ne bouge pas quand `MAXLEN` coupe le flux (seul `XDEL` le met à jour). D'où `entries-added`.

**Durée de vie** :
- `retry: 5000`, puis un commentaire `: ping` toutes les 15 s quand rien ne se passe. Un proxy ne coupe donc pas une connexion muette.
- À chaque tour (au plus 15 s), le flux vérifie trois choses : l'**expiration** du jeton d'accès, sa **révocation** (logout, réutilisation d'un refresh) et l'**appartenance** à l'organisation. Si l'une échoue : `session.ended`, puis fermeture (les trois cas sont testés).
- **5 connexions au plus par utilisateur** : places dans un ensemble trié Redis, avec un bail renouvelé à chaque tour.
  - Le bail vaut 3 × heartbeat + 5 s : une instance qui disparaît rend ses places.
  - Au-delà, 429 `too_many_streams` en JSON, sans flux.
  - La place est rendue à la déconnexion, et cette libération est protégée de l'annulation (testé : onglet fermé, nouvelle connexion acceptée).
- Débit de lecture par utilisateur appliqué à l'ouverture. Sans cookie ou avec un jeton invalide ou expiré : 401.

**Les mutations de l'API publient après la validation** (`services/realtime.mutation`) :
- `journal.record` inscrit la notification de l'action (`NOTIFIES`), et elle part seulement quand la transaction est validée. Une mutation annulée ne prévient personne (testé).
- Statut, playbook et action préparée publient `incident.updated`. Création et relance d'une source publient `source.updated`.
- Ne publient rien : `viewed`, la rotation d'un secret et les préférences personnelles.
- Publication au mieux : Redis indisponible ne fait pas échouer une mutation validée (testé).

**Sans `sse-starlette`** (le plan le citait) : un `StreamingResponse` suffit, sans dépendance ajoutée. Les tests passent par un client ASGI direct (`sse_support.py`), parce que `httpx.ASGITransport` attend la fin du corps.

### Conditions pour la suite (notées à la demande de Maxime, sans changement de comportement)

- **`ACTION_BLOCK_IP` et les plages RFC 5737** : acceptées aujourd'hui, parce que le simulateur s'en sert. **Quand l'exécution réelle sera implémentée (Phase 3), ces plages devront être refusées hors source de démonstration.**
  - Rappel exécutable : `test_documentation_ranges_are_refused_outside_the_demo`, marqué `xfail(strict=True)` avec cette raison.
  - Le jour où le refus existe, le test passe, et `strict` fait échouer la suite tant que le marqueur n'est pas retiré.
- **CVE tirée du titre**, faute de colonne dédiée : **les connecteurs 3.1 et 3.2 devront fournir la CVE explicitement dans l'événement normalisé**, dans le champ OCSF dédié (`vulnerabilities[].cve.uid`). L'API la lira là, et non plus dans le titre.
- **Redemander le statut actuel donne 409 `invalid_transition`** : le front (3.5) doit traiter ce cas comme **« déjà fait »** et relire l'incident, pas comme une erreur affichée. C'est le cas typique d'un collègue qui a acquitté juste avant, ce qu'annonce aussi un `incident.updated` sur le flux.

### Limites restantes après la partie C

- **Attaques** : aucune notification `attack.created`. L'Analyst ne publie que les incidents (agents inchangés). Le front devra relire `/attacks` sur `incident.created`, ou il faudra ajouter la publication à l'Analyst.
- **Délai de coupure** : une révocation ou un retrait de membre coupe le flux en au plus un heartbeat (15 s), pas instantanément. Les autres routes refusent la requête suivante tout de suite.
- **Coût** : chaque flux ouvert garde une connexion Redis (`XREAD BLOCK`) et fait une requête d'appartenance par heartbeat. C'est borné par les 5 connexions par utilisateur.
- **Onglet fermé pendant une requête SQL du flux** : le pool SQLAlchemy journalise la connexion terminée (niveau ERROR). C'est sans effet, mais bruyant.
- **Horloges** : le journal est daté par la base, et les fenêtres des métriques et de `viewed` par l'application. En production, c'est la même machine.
- **`viewed` après un vidage de Redis** : au plus une ligne de plus dans l'heure.
- **Reprise prudente** : une position antérieure au premier événement conservé donne `reset`, même si rien ne manquait vraiment (cas limite).

## Étape 3.1 — Connecteur GitHub (2026-11-21)

### Changements de cadrage (Maxime, avant l'étape)

- **3.8 Gemini supprimée** : la Phase 1 s'arrête à 3.7. `LLMProvider` reste tel quel (`gemini.py`, `anthropic.py` lèvent `NotImplementedError`).
- CVE dans `vulnerabilities[].cve.uid` ; titres en français ; offre GitHub insuffisante = état clair, jamais une erreur opaque, et les autres flux continuent.

### Tests écrits avant le code

Fixtures, tests et un **squelette vide** (toutes les fonctions lèvent `NotImplementedError`) d'abord :
- sans Docker (normalisation, API, propriétés, `feature_notice`, registre, OCSF) : **179 échecs**. Les seuls nouveaux tests qui passaient déjà sont deux refus OCSF (`vulnerabilities` invalide), vrais par construction puisqu'un champ inconnu était déjà refusé ;
- avec Docker (`test_github_sync.py`, `test_sources.py` côté GitHub) : **12 échecs et 6 erreurs** ; les 7 succès sont les cas webhook et GCP existants.

### Ce que lit le connecteur (`clearsoc_connectors/github.py`)

| Flux | Endpoint | Offre GitHub | Refus 403 / 404 / 422 |
|---|---|---|---|
| Dependabot (socle, D-12) | `GET /orgs/{org}/dependabot/alerts` | toutes | **erreur de source** (`DEPENDABOT_FORBIDDEN`, `ORGANIZATION_UNREACHABLE`, `DEPENDABOT_DISABLED`) |
| Secret scanning | `GET /orgs/{org}/secret-scanning/alerts` | dépôts publics, ou privés avec Secret Protection | **fonctionnalité indisponible** (`SECRET_SCANNING_UNAVAILABLE`), source en ligne |
| Journal d'audit | `GET /orgs/{org}/audit-log` | Enterprise Cloud | **fonctionnalité indisponible** (`AUDIT_LOG_UNAVAILABLE`), source en ligne |

- **Une requête par page**, toutes par `fetch_page` : le socle applique à chacune la limite de débit et les reprises. Ordre : `GET /orgs/{org}` (jeton accepté, organisation visible, portées d'un jeton classique), puis les trois flux. Curseur JSON `{"feed", "after" | "page", "pages"}`, validé à la relecture : un curseur abîmé fait repartir du début (contrôle du jeton), il n'est jamais cru.
- **Backfill** : alertes Dependabot et secret scanning **ouvertes**, quel que soit leur âge (l'exposition actuelle), et journal d'audit des 90 derniers jours. **Poll** : tri par mise à jour décroissante, arrêt dès qu'on passe sous `since` (la page suivante n'est pas demandée).
- **Limite de débit côté client** : 20 appels par minute, soit 1 200 par heure, sous le quota du journal d'audit (1 750/h) et de l'API (5 000/h). Côté GitHub : `Retry-After`, puis `X-RateLimit-Remaining: 0` + `X-RateLimit-Reset`, attente bornée entre 1 s et 1 h, 60 s par défaut sur un 429 sans en-tête. Au-delà de 15 min (socle), le cycle s'arrête, la source passe en erreur `RATE_LIMITED`, et le poller la reprend avec son backoff exponentiel.
- **Fonctionnalité indisponible** : `BaseConnector.report_feature(nom, available, message)` écrit `sync_state.features` (seulement s'il change) ; `feature_notice(sync_state)` rassemble les messages ; l'API les publie dans **`ApiSource.notice`** (ajout à `types.ts`, schéma régénéré). La source reste `online`, `error` vide. Le message disparaît dès que le flux répond.

### Jeton

- **Accepté** : jeton personnel à granularité fine (`github_pat_…`, recommandé) ou classique (`ghp_…`). **Refusé** : jeton d'application (`ghs_`, expire en 1 h), toute autre forme, un retour à la ligne (injection d'en-tête). Organisation : login GitHub (1 à 39 caractères, ni `/` ni `.`).
- **Permissions demandées** (`REQUIRED_PERMISSIONS`, publiées par `GET /connectors`) : Dependabot alerts, Secret scanning alerts, Metadata (imposée par GitHub), Administration de l'organisation (facultative, pour le journal d'audit ; elle donne aussi la lecture des réglages de l'organisation, c'est dit). Toutes en lecture.
- **`validate_permissions`** : jeton, organisation, une requête `per_page=1` par flux. Jeton classique : `X-OAuth-Scopes` lu, toute portée hors `security_events`, `read:org`, `read:audit_log` est **refusée** (`TOKEN_TOO_BROAD`, et rien n'est lu chez le client). Une portée de forme inconnue n'est pas recopiée (« portée illisible »). **Risque R-3, dit dans le rapport** : les droits d'un jeton à granularité fine ne sont pas lisibles par l'API ; `security_events` (classique) permet aussi de modifier les alertes de code scanning.
- **Stockage** : chiffré (`{"v":1,"read":{"organization","token"}}`, MultiFernet) par `insert_github_source`, dans la transaction de l'API qui écrit aussi `source_created`. Source créée `syncing` : **l'API n'appelle jamais GitHub**, le poller des agents (rôle `clearsoc_agents`) fait le premier backfill.
- **Jamais renvoyé, jamais logué, jamais dans une erreur** : `SecretStr` dans le corps de la requête, `repr` masqué (`GithubCredentials`, `ConnectorContext`), messages d'erreur constants, 422 qui nomme le champ (`body.github.token`) sans la valeur. Testé par capture DEBUG de tous les loggers (httpx compris), à l'API et dans le poller, et en base (seul le chiffré y est).
- Le jeton n'est ajouté à la requête **qu'après** la vérification de l'hôte.

### SSRF et bornes

- Un seul hôte, `https://api.github.com` (port par défaut, sans `user@`), vérifié avant chaque envoi. `follow_redirects=False` : une redirection est une réponse inattendue. `trust_env=False` : ni proxy ni certificats tirés de l'environnement.
- **`Link` de pagination** : jamais appelé. On n'en lit que `after` (ou `page`), après avoir vérifié le schéma, l'hôte exact, le chemin du même flux (`/orgs/{org}/…` ou `/organizations/{id}/…`) et l'unicité du paramètre ; l'URL est reconstruite. Autre hôte, autre port, `http`, `user@`, double `after`, en-tête de 10 Ko : ignorés (testé).
- Délais : 5 s pour la connexion, 20 s pour la lecture. Réponse : 8 Mo au plus, `Content-Length` vérifié avant lecture, taille contrôlée pendant la lecture. 100 éléments par page au plus, **40 pages par flux** et par synchronisation (2 000 alertes ; au-delà, journalisé et repris au cycle suivant).
- JSON strict : `application/json` exigé, UTF-8 ; clé dupliquée, `NaN`, imbrication extrême refusés (`MALFORMED_RESPONSE`, transitoire). Un élément qui n'est pas un objet est écarté par `normalize` et compté, la synchronisation continue.

### Données de GitHub : non fiables

- `raw_record` réduit chaque élément aux **champs utilisés** (liste par flux). L'objet `repository` complet (plus de 64 clés) ne passerait pas les bornes du payload brut, et rien d'inutile n'est conservé : ni résumé ni description d'avis, ni commentaire de rejet.
- Chaque texte : caractères de contrôle, de format (inversions de sens), demi-surrogates, usage privé et séparateurs de ligne retirés ; **secrets reconnus masqués sur le texte entier, puis** troncature (un secret coupé échapperait au masquage) ; bornes OCSF ensuite.
- **Secret détecté** : remplacé dans le payload par `secret_masked` = `mask_secret` (4 premiers et 4 derniers caractères). La valeur en clair ne sort jamais de `raw_record` : ni payload, ni OCSF, ni Redis, ni logs (testé en base et sur le flux). Elle est lue (pas de `hide_secret=true`) uniquement pour calculer ce masque.

### Mapping OCSF

| `event_type` | Classe | Sévérité | Triage |
|---|---|---|---|
| `github.dependabot_alert.open` | Vulnerability Finding 2002, Create | celle de l'avis (low 2 … critical 5) ; CVSS v3, sinon v4 (0 = pas de score) | R-VULN-CRITICAL ou R-VULN-HIGH ; info sans score |
| `github.dependabot_alert.fixed` / `.dismissed` | 2002, **Close**, **sans CVSS** | 1 | info |
| `github.secret_scanning_alert.open` | Detection Finding 2004, `secret-exposed` | 5 si `validity = active`, sinon 4 | R-SECRET-EXPOSED (critique) |
| `github.secret_scanning_alert.resolved` | 2004, Close, **sans** `secret-exposed` | 1 | info |
| `github.audit_log.repo_made_public` | 2004, `public-exposure`, visibilité `public` | 3 | R-PUBLIC-EXPOSURE (attention) |
| `github.audit_log.<catégorie>` | API Activity 6003, activité tirée du verbe (create, destroy…) | 1 | info |

- **CVE** : `security_advisory.cve_id` seulement, dans `vulnerabilities[].cve.uid` (**nouveau champ OCSF** `Vulnerability { cve { uid } }`, absent quand vide pour ne pas changer la forme stockée) et dans `finding.cve_uids`. Un `CVE-…` écrit dans un résumé n'est jamais retenu (testé). Sans CVE, l'avis est nommé par son GHSA.
- **Titres et messages en français**, construits à partir des champs structurés : « Vulnérabilité CVE-2023-4863 dans sharp », « Clé d'accès AWS exposée dans le dépôt acme-corp/web-app », « Dépôt acme-corp/infra rendu public ». Le libellé du secret vient de `clearsoc_shared/credentials.py` (préfixe du masque), jamais de `secret_type_display_name`. Aucun mot anglais des fixtures n'apparaît (testé).
- `resource` : le dépôt (`uid` = identifiant numérique, `visibility` depuis `visibility` ou `private`). `finding` : paquet et version corrigée, manifeste, fichier et commit du secret, `credential_uid` masqué, `validity` (`unknown` → absent).
- `original_event_id` : `dependabot:{repo_id}:{n}:{état}`, `secret_scanning:{repo_id}:{n}:{état}`, `audit_log:{_document_id}`. L'ouverture et la fermeture d'une même alerte sont deux événements distincts.
- Journal d'audit : `actor_ip` validée (sinon absente), code pays ISO seulement (le nom en anglais n'est pas repris ; le nom français viendra de la géolocalisation, 3.3). `metadata.product` : « Dependabot », « Secret scanning », « Journal d'audit ».

### API

- `POST /sources` `{service: "github", name, organization, token}` → 201 `{source}` (statut `syncing`, `account` = organisation), **sans** le jeton. Journal `source_created` avec `service: github`. `aws` et `gcp` restent en 422 `connector_unavailable`.
- `GET /sources` : `notice` quand une fonctionnalité manque. `types.ts` : `ApiSource.notice?: string` ; `api-schema.json` régénéré (commande de `test_contract.py`), `api-schema.sha256` mis à jour.
- Dépendance : `httpx` (0.28) passe en dépendance d'exécution de `clearsoc-connectors` (elle n'était qu'en dev). Tests HTTP par `httpx.MockTransport` (pas de respx : aucune dépendance de plus).

### Tests

- `test_github_normalize.py` : un test par type d'événement (champs OCSF exacts), contrat OCSF sur chaque fixture, classification par les vraies règles du Triage, CVE, secrets jamais en clair, valeurs hostiles, éléments malformés.
- `test_github_properties.py` (Hypothesis) : réponses mutées et valeurs JSON quelconques → refus ou événement relu à l'identique, sans secret planté ; tout secret stocké masqué (8 caractères au plus).
- `test_github_api.py` : 401, 403 (offre, droit, limite), 404, 422, 429, 5xx, réseau, redirection, taille, JSON malformé, pagination (curseur, reprise, borne, `Link` hostile), limite de débit, droits du jeton, jeton absent des logs et des messages.
- `test_github_sync.py` (Docker) : vrai poller (verrou, backfill puis poll), `ingest()`, chiffrement, aucun secret en base ni sur le flux, jeton révoqué → `error` + `TOKEN_REJECTED`, secret scanning absent → `online` + notice, élément malformé écarté.
- `apps/api/tests/test_sources.py` : création GitHub, jeton jamais renvoyé ni logué, 422 sans écho, `notice`.
- `test_github_live.py` (`-m live_github`, désélectionné par défaut) : vraie API avec `GITHUB_TOKEN` et `GITHUB_ORG`.
- **Suite complète** (après les corrections ci-dessous) : 1 684 tests verts, 4 xfail (rappel RFC 5737), 3 désélectionnés (`live_*`). ruff, mypy strict, gitleaks (aucune fuite) et pip-audit (aucune vulnérabilité connue) passent.

### Limites restantes après 3.1

- ~~Pas de remplacement du jeton~~ : levée, `PUT /sources/{id}/credentials` (corrections ci-dessous). Pas de suppression de source en Phase 1.
- ~~Corrélation sur un identifiant masqué~~ : refusée par Maxime, remplacée par l'empreinte salée calculée avant le masquage (corrections ci-dessous).
- **Jetons à granularité fine sur les endpoints d'organisation** : la documentation consultée ne liste explicitement les permissions fines que pour les endpoints par dépôt. Le connecteur suppose que les endpoints d'organisation les acceptent : **à confirmer par `-m live_github`** avant la démo.
- **422 de Dependabot** lu comme « alertes désactivées » : la documentation l'associe aussi à une validation ou une limite de débit. `Retry-After` reste prioritaire, mais le message peut être inexact.
- **`trust_env=False`** : un client derrière un proxy d'entreprise ne passera pas. **Limite assumée** (voir point 6 ci-dessous) : c'est aussi une protection SSRF.
- **Volume** : 40 pages de 50 alertes par flux et par cycle. Le backfill des alertes ouvertes s'arrête à 2 000 par flux (journalisé).
- ~~L'API lit encore la CVE dans le titre~~ : levée, colonne `incidents.cve` (corrections ci-dessous).

### 3.1 — Corrections de Maxime avant le commit (2026-11-21)

**Tests d'abord, encore.** Tests écrits, puis lancés contre un module `fingerprint` vide
(`NotImplementedError`) et sans route ni colonne : **62 échecs** (empreinte, OCSF, corrélation de
l'Analyst, connecteur, poller, remplacement du jeton, IDOR, contrat, journal dans la transaction,
CVE en base et dans le feed). Avec le code : tous verts.

**1. Corrélation par empreinte salée calculée AVANT le masquage** (remplace la corrélation sur
l'identifiant masqué, refusée : `AKIA` est un préfixe commun, il ne reste que 4 caractères
discriminants, deux clés différentes peuvent partager `AKIA••••MPLE`).
- `clearsoc_shared/fingerprint.py` : `protect_credential(valeur_complète, sel)` donne le masque
  4 + 4 (`credential_uid`, affichage) et `hmac-sha256:` + HMAC-SHA256(sel de l'organisation,
  valeur) (`credential_fingerprint`, corrélation). C'est la même formule que
  `incident_has_credential` (0010, `btrim` compris). Le calcul est en Python : **aucune requête
  SQL ne porte la valeur**, rien à journaliser côté base.
- Nouveau champ OCSF `finding.credential_fingerprint` et `actor.credential_fingerprint`
  (format `^hmac-sha256:[0-9a-f]{64}$`, toute autre valeur refusée).
- **GitHub** : `raw_record(feed, item, salt)` lit le secret détecté une seule fois, en entier,
  et n'en garde que `secret_masked` et `secret_fingerprint`. Le sel vient de
  `ConnectorContext.entity_salt` (`repr` masqué), lu par `load_connector` avec le rôle des
  agents (seul rôle qui lit `entity_salt` ; aucun rôle applicatif ne peut le modifier). Une
  empreinte présente dans la réponse de GitHub n'est jamais reprise (liste blanche des champs).
- **Valeur complète fournie par GitHub ?** Oui : la documentation de `GET
  /orgs/{org}/secret-scanning/alerts` décrit `secret` comme « the secret that was detected »,
  avec le paramètre `hide_secret` (défaut `false`) pour le cacher ; les fixtures le portent en
  entier. Le connecteur n'envoie pas `hide_secret`. Si une valeur arrive incomplète (masquée par
  `***`, `…`, `•`, ou de moins de 8 caractères), ou sans sel : **masque seul, aucune
  corrélation** (testé). Pour une clé AWS, l'alerte de type `aws_access_key_id` porte l'ID de la
  clé : c'est lui qui est empreinté.
- **Analyst** : ne corrèle plus que sur `credential_fingerprint`. `credential_uid` (masqué) ne
  corrèle jamais. L'Analyst ne lit plus le sel.
- **Scénarios du simulateur** : le JSON garde l'ID complet de la documentation AWS
  (`AKIAIOSFODNN7EXAMPLE`), comme une réponse de source ; `load_scenario(name, salt=…)` le fait
  passer par `protect_credential` (masque + empreinte, la valeur complète disparaît) et ajoute
  `vulnerabilities[].cve.uid`. Le rejeu en mémoire utilise `OFFLINE_SALT` ; le test de bout en
  bout et le simulateur (3.4) le sel de l'organisation de démo. Textes et golden inchangés.
- **3.2 AWS** : CloudTrail fournit l'ID de clé complet (`accessKeyId`). Le connecteur AWS
  appellera `protect_credential(accessKeyId, entity_salt)` et produira **la même empreinte** que
  GitHub pour la même clé, donc le même incident.
- Tests : deux clés différentes au même masque ne sont pas corrélées (connecteur et Analyst) ;
  un masque seul ne corrèle jamais ; la même clé vue par GitHub (vrai `raw_record` →
  `normalize`) puis par une autre source donne un seul incident ; la valeur complète est absente
  de `raw_events` (payload et OCSF), du flux Redis, des entités et des logs (capture DEBUG), et le
  sel absent des logs.

**2. Remplacement du jeton : `PUT /sources/{id}/credentials` `{token}`.**
- Source GitHub active de l'organisation, sinon 404 identique (autre organisation, inexistante,
  AWS, webhook). Ligne verrouillée (`FOR UPDATE`).
- Nouveau jeton validé (même règle qu'à la création), chiffré, écrit **à la place** de l'ancien ;
  source repassée `syncing`, erreur effacée. L'organisation suivie ne change pas (`account`).
  **L'API n'appelle pas GitHub** : le poller valide au cycle suivant.
- Journal `source_credentials_replaced` (`service`, `from` = statut précédent), jamais le jeton ;
  réponse `{source}` (`ApiSourceCredentialsReplaced`, `no-store` comme toute l'API) ;
  `SecretStr` ; 422 qui nomme le champ sans la valeur. Testé : chiffrement, ni l'ancien ni le
  nouveau jeton dans la réponse, le journal, la liste ou les logs ; CSRF requis.
- Couvert par l'IDOR (une source GitHub ajoutée au monde de test, index 2), le contrat et le
  journal dans la transaction. Le tableau de bord du monde de test compte donc 3 sources.
- **Limite** : l'ancien chiffré reste dans les pages de PostgreSQL jusqu'au VACUUM (il est
  chiffré). Le backoff du poller est en mémoire : une source en échec depuis longtemps peut
  attendre jusqu'à 1 h avant le nouvel essai.

**3. CVE du feed : colonne `incidents.cve` (migration 0011).** Nullable, `CHECK` au format
`^CVE-[0-9]{4}-[0-9]{4,19}$` (4 chiffres ou plus, borné). L'Analyst la remplit à la création depuis
`vulnerabilities[].cve.uid` (sinon `finding.cve_uids`), et au premier rattachement qui en apporte
une si elle est vide (`GRANT UPDATE (cve)` aux agents, figé dans `test_roles.py`). Le feed lit la
colonne, **plus jamais le titre** (la regex sur le titre est supprimée). Le motif du schéma OCSF et
de `types.ts` passe de `\d{4,7}` à `\d{4,19}` pour rester cohérent.

**4. Jeton classique avec des droits d'écriture : refusé.** Le contrôle du jeton (`GET
/orgs/{org}`, en tête de chaque synchronisation) lève `TOKEN_TOO_BROAD`, la source passe en
erreur avec ce message, et rien n'est lu chez le client ; il n'y a pas de mode « accepté avec
avertissement ».

**5. `gemini.py`** : message neutre (« fournisseur Gemini non implémenté (axe
d'amélioration) ») ; les mentions de l'étape 3.8 sont retirées des commentaires.

**6. Proxy d'entreprise ignoré (`trust_env=False`) : limite assumée.** C'est aussi une
protection SSRF : aucune variable d'environnement (`HTTPS_PROXY`, `SSL_CERT_FILE`…) ne peut
détourner les appels du connecteur vers un autre hôte ou un autre certificat. Un client qui
impose un proxy sortant ne pourra pas utiliser le connecteur tel quel.


## Étape 3.2 — Connecteur AWS (2026-11-21)

### Vérification préalable (depuis la 3.1)

- **Le rôle `clearsoc_api` ne lit toujours pas le sel des empreintes.** Nouveaux tests dans
  `packages/db/tests/test_roles.py` : sous sa propre organisation, `SELECT entity_salt`,
  `SELECT *` et `UPDATE … entity_salt` sur `organizations` sont refusés (`permission denied`) ;
  le rôle des agents lit le sel de **sa** seule organisation (RLS). Ces deux tests passaient dès
  leur écriture : ils vérifient l'existant (droits de 0008), rien n'a été changé pour eux.

### Tests écrits avant le code

Fixtures, tests et un squelette `aws.py` vide (tout lève `NotImplementedError`), liste de
régions vide, sans politique IAM : **87 échecs et 6 erreurs**, plus `test_aws_api.py` entier
impossible à collecter (sa politique IAM n'existait pas). Les tests qui passaient déjà : ceux de
l'existant (rôles, routes GitHub et webhook). Avec le code : tous verts.

Deux défauts trouvés par ces tests pendant l'implémentation :
- **reprise cachée de botocore** : `retries={"max_attempts": 1}` donne en réalité 2 tentatives
  (botocore compte les reprises). Corrigé en `total_max_attempts: 1` : les reprises sont
  celles du socle, et elles seules ;
- **botocore journalise l'identifiant de clé complet** en DEBUG (en-tête `Authorization` de
  chaque requête signée ; jamais le secret, vérifié sur une vraie requête signée interceptée
  avant l'envoi). Le connecteur fixe les loggers `botocore`, `boto3`, `urllib3`, `s3transfer`
  au niveau WARNING, même racine en DEBUG (testé).

### Ce que lit le connecteur (`clearsoc_connectors/aws.py`)

| Flux | Appels | Refus |
|---|---|---|
| Identité | STS `GetCallerIdentity` (aucune permission IAM nécessaire) | clé invalide ou révoquée → `CREDENTIALS_REJECTED` ; **clé root** (ARN en `:root`) → `ROOT_KEY_REFUSED`, rien n'est lu ; région non activée → `REGION_NOT_ENABLED` |
| GuardDuty (socle) | `ListDetectors`, `ListFindings` (non archivés, `updatedAt` ≥ `since`, tri décroissant), `GetFindings` | **aucun détecteur** → fonctionnalité indisponible `GUARDDUTY_DISABLED` (« GuardDuty n'est pas activé dans cette région… »), source en ligne, CloudTrail continue ; accès refusé → erreur `GUARDDUTY_FORBIDDEN` (permissions à ajouter) |
| CloudTrail (complément) | `LookupEvents`, `ReadOnly=false`, fenêtre `[since, until]` figée d'une page à l'autre | accès refusé → fonctionnalité indisponible `CLOUDTRAIL_FORBIDDEN`, GuardDuty continue |

- Curseur `{"feed", "detector", "token", "until", "pages"}`, validé à la relecture (détecteur en
  32 hexadécimaux, jeton imprimable de 4 096 caractères au plus, date avec fuseau) ; un curseur
  abîmé fait repartir du contrôle d'identité.
- **Limite de débit** : 1 appel par seconde côté client, sous celle de CloudTrail LookupEvents
  (2 par seconde par compte et par région). Limitation d'AWS (`ThrottlingException`…) →
  `TransientError(retry_after=2 s)`, reprise avec backoff par le socle. 20 pages de 50 par flux et
  par synchronisation.
- Délais : 5 s connexion, 20 s lecture ; une seule tentative par appel botocore.

### Credentials et sécurité

- `{"v":1,"read":{"access_key_id","secret_access_key","region"}}`, chiffré (MultiFernet) par
  `insert_aws_source` dans la transaction de l'API qui écrit `source_created`. Clé longue durée
  d'utilisateur IAM seulement (`AKIA` + 16) : `ASIA` (temporaire, jeton de session) refusée en
  Phase 1. Secret : 40 caractères `[A-Za-z0-9/+]`, ni espace ni retour à la ligne.
- **Le secret n'est jamais renvoyé, journalisé ni présent dans une erreur** : `SecretStr` à
  l'API, `repr` masqué (`AwsCredentials`, `ConnectorContext`), messages constants (jamais le
  texte d'une erreur d'AWS, qui cite des ARN et des politiques), 422 qui nomme le champ sans la
  valeur. Testé par capture DEBUG de tous les loggers, botocore et boto3 compris, à l'API, dans
  le connecteur et dans le poller, et en base (seul le chiffré).
- **L'identifiant de clé n'est affiché que masqué** : `sources.account` =
  `AKIA••••0001 · eu-west-3`. Il suit la clé lors d'un remplacement (migration **0012** :
  `GRANT UPDATE (account) ON sources TO clearsoc_api`, figé dans `test_roles.py`).
- **Pas de SSRF par l'endpoint** : l'utilisateur choisit une région dans `AWS_REGIONS`
  (`clearsoc_shared/regions.py`, partition commerciale `aws` ; ni Chine ni GovCloud), jamais une
  URL. `Config(ignore_configured_endpoint_urls=True, use_fips_endpoint=False,
  use_dualstack_endpoint=False)` : `AWS_ENDPOINT_URL*` et le fichier de configuration sont
  ignorés (testé avec ces variables posées). À la connexion, chaque client doit viser
  exactement `https://{service}.{region}.amazonaws.com`, sinon `ENDPOINT_REFUSED` (testé).
- **SDK officiel uniquement** (boto3 1.44, en dépendance de `clearsoc-connectors`). Aucun stub de
  types ajouté : boto3 et botocore sont typés `Any` (surcharge mypy dans `pyproject.toml`).
- **Politique IAM minimale** : `docs/aws-iam-policy.json` (4 actions en lecture,
  `Resource: "*"` car `ListDetectors` et `LookupEvents` ne se restreignent pas à une ressource).
  Un test vérifie qu'elle couvre **exactement** les appels que fait le connecteur (synchronisation
  complète et `validate_permissions`), et que chaque action est une lecture.
- **`validate_permissions`** : identité (root refusé), puis un appel de chaque sorte sur un
  élément. **Risque R-3, dit dans le rapport** : les droits en trop d'une clé IAM ne sont pas
  lisibles sans `iam:SimulatePrincipalPolicy`, que ClearSOC ne demande pas.

### Mapping OCSF

| `event_type` | Classe | Sévérité | Triage |
|---|---|---|---|
| `aws.guardduty_finding.created` / `.updated` (selon `Service.Count`) | Detection Finding 2004, Create / Update | échelle GuardDuty : < 4 faible (2), < 7 moyenne (3), < 9 élevée (4), sinon critique (5) ; valeur inutilisable → 0, jamais inventée | R-SOURCE-HIGH dès 7 (critique) |
| `aws.cloudtrail_event.console_login` | Authentication 3002, Logon, `status_id` 1 / 2 | 1 | compté par le brute force |
| `aws.cloudtrail_event.api_call` / `.api_call_failed` | API Activity 6003, activité tirée du verbe (Create, Delete…), `status_id` 2 si `errorCode` | 1 | info (corrèle par la clé) |

- Titres en français : 12 types GuardDuty connus (« Lecture anormale d'objets S3 », « Bucket S3
  ouvert aux accès anonymes »…), sinon d'après le but (`Backdoor` → « Porte dérobée »), suivis du
  type entre parenthèses. Le `Title` et la `Description` (anglais) de GuardDuty ne sont jamais
  repris (testé). Types ClearSOC : `Exfiltration:*` → `exfiltration` ; `Recon:*`, `Discovery:*` →
  `recon` ; trois types `Policy:S3/*` d'ouverture → `public-exposure` ; `*DenialOfService*` →
  `ddos`.
- Ressource : bucket (`s3-bucket`, ARN), instance (`ec2-instance`), utilisateur IAM (`iam-user`) ;
  `Resources[0]` pour CloudTrail. Adresse d'origine validée (`sourceIPAddress` vaut parfois un
  nom de service AWS : ignoré), pays ISO et coordonnées ; le nom du pays en anglais n'est pas
  repris (3.3).
- Agrégat GuardDuty : `count`, `start_time`, `end_time` (`EventFirstSeen`, `EventLastSeen`).
  `original_event_id` = `guardduty:{id}:{count}`, `cloudtrail:{EventId}`.
- Conservé du brut : la liste blanche des champs utilisés. Ni `requestParameters` ni
  `errorMessage` de CloudTrail (ils citent des valeurs), ni le `Title` de GuardDuty, ni aucun
  `AccessKeyId`.

### Corrélation

- L'identifiant de clé complet (`Resource.AccessKeyDetails.AccessKeyId` de GuardDuty,
  `userIdentity.accessKeyId` ou `AccessKeyId` de CloudTrail) passe par **la même fonction** que
  la 3.1, `protect_credential`, AVANT tout masquage : `actor.credential_uid` masqué,
  `actor.credential_fingerprint` salé par organisation. Sel transmis par `load_connector`.
- Testé : deux clés au même masque (`AKIAIOSFODNN7EXAMPLE` et `AKIAI44QH8DHBEXAMPLE`) ont deux
  empreintes ; GuardDuty et CloudTrail donnent la même empreinte pour la même clé ; **de bout en
  bout** (`test_credential_correlation.py`) : la clé exposée vue par GitHub (vrai chemin 3.1) puis
  utilisée dans CloudTrail (`CreateUser`, vrai chemin 3.2) donne **un seul incident critique** à
  deux alertes, et la clé complète n'est nulle part dans `raw_events`.

### Ce qu'AWS fournit, et ce qu'il ne fournit pas

- **CloudTrail LookupEvents** ne renvoie que les **événements de gestion** des **90 derniers
  jours**, dans la **région interrogée**. Il ne voit **pas** les événements de données, donc
  **aucune lecture d'objet S3** (`GetObject`).
- **La détection d'une lecture massive S3 repose sur GuardDuty** (protection S3 activée :
  `Exfiltration:S3/AnomalousBehavior`, `Exfiltration:S3/MaliciousIPCaller`), jamais sur
  CloudTrail. Le scénario `mass-download` est cohérent : ses deux événements sont des findings
  GuardDuty (`UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom`, puis
  `Exfiltration:S3/AnomalousBehavior` avec `count = 214` et sa fenêtre), aucun n'est un événement
  CloudTrail.
- Le connecteur ne lit dans CloudTrail que les événements **en écriture** (`ReadOnly=false`) :
  le volume reste raisonnable, et ce sont eux qui portent les changements (création d'un
  utilisateur, d'une clé, suppression d'un trail) et les connexions à la console. Une clé volée
  qui ne fait **que lire** n'apparaît pas dans ce flux : seul GuardDuty peut la signaler.

### API

- `POST /sources` `{service: "aws", name, accessKeyId, secretAccessKey, region}` → 201 `{source}`
  (`syncing`, `account` masqué, `region`). L'API n'appelle pas AWS.
- `PUT /sources/{id}/credentials` accepte maintenant **GitHub** (`{token}`) et **AWS**
  (`{accessKeyId, secretAccessKey}`, la région ne change pas). Le corps est validé APRÈS la
  recherche de la source, avec le schéma de son service (`_validated`, erreurs au format de
  l'API ; un champ d'un autre service est un champ inconnu). Webhook : 404 identique.
- Couvert pour AWS par l'IDOR (nouvelles `VARIANTS` de `test_idor.py`, même contrôle que
  `ITEM_CASES`), le contrat (`test_aws_credentials_replacement_matches_the_front_types`) et le
  journal dans la transaction (`replace_aws_credentials`).

### Tests

- `test_aws_normalize.py` : un test par type (champs OCSF exacts), contrat OCSF et classification
  par les vraies règles sur chaque événement, empreinte avant masquage, valeurs hostiles,
  éléments malformés, détail CloudTrail illisible (repli sur l'en-tête de l'événement).
- `test_aws_properties.py` (Hypothesis) : réponses mutées (y compris le détail JSON de CloudTrail)
  et valeurs quelconques → refus ou événement relu à l'identique, sans clé ni secret planté.
- `test_aws_api.py` : registre, politique IAM, credentials, endpoints officiels malgré
  l'environnement, configuration des clients, identité et root, GuardDuty désactivé, accès
  refusés, région non activée, paramètres envoyés vérifiés contre le **modèle officiel** des
  services (`botocore.stub.Stubber`), pagination (jetons, fenêtre fixe, borne, jeton hostile),
  curseur abîmé, limitation de débit, erreurs réseau et serveur, réponses malformées, secret
  absent des logs (vraie requête signée, botocore en DEBUG).
- `test_aws_sync.py` (Docker) : vrai poller, `ingest()`, chiffrement, compte masqué, empreintes
  avec le sel de l'organisation, aucune clé ni secret ni sel en base, sur le flux ou dans les logs,
  GuardDuty désactivé → `online` + notice, clé root ou révoquée → `error`.
- `test_aws_live.py` (`-m live_aws`, désélectionné) : vraies API, variables `AWS_TEST_*` dédiées.
- Faux clients (`aws_support.FakeAws`) pour les réponses malformées, que le `Stubber` refuserait.
- **Suite complète** (après les corrections ci-dessous) : 1 891 tests verts, 4 xfail (rappel RFC 5737), 4 désélectionnés (`live_*`). ruff, mypy strict, gitleaks (aucune fuite) et pip-audit (aucune vulnérabilité connue) passent.

### Refactorisation

- `clearsoc_connectors/sanitize.py` : les outils de nettoyage de GitHub (textes, `trim` avec
  listes, valeurs typées, JSON strict, `finish_event`) sont partagés par les deux connecteurs.
  Aucun comportement de GitHub ne change (ses tests passent sans modification).

### Limites restantes après 3.2

- ~~Événements globaux invisibles hors us-east-1~~ : levée, lecture us-east-1 automatique
  (corrections ci-dessous).
- **Une région par source**, comme GuardDuty (un détecteur par région).
- ~~Proxy de l'environnement suivi par botocore~~ : levée, `proxies={}` et `verify=True`
  (corrections ci-dessous).
- **Clés d'accès longue durée** en Phase 1 (démo locale) ; le rôle inter-comptes est au backlog.
- **Un finding GuardDuty mis à jour** (compteur qui augmente) est réémis : une alerte de plus,
  rattachée au même incident, **sans nouvelle notification** si la sévérité ne change pas
  (corrections ci-dessous).
- **Loggers de botocore à WARNING** pour tout le processus des agents : un réglage de journal qui
  les remettrait en DEBUG ferait réapparaître l'identifiant de clé complet dans les logs.
- **Droits en trop d'une clé IAM** non détectables (R-3).

### 3.2 — Corrections de Maxime avant le commit (2026-11-24)

**Tests d'abord.** Tests écrits puis lancés avant le code : **10 échecs, 4 fichiers non
collectables** (noms nouveaux absents : lecture globale, `finding.uid`, notifications). Avec le
code : tous verts.

**1. Événements de services globaux, lus en us-east-1 par la même source.**
- Aucune seconde source à créer : une source hors us-east-1 interroge aussi CloudTrail en
  **us-east-1**, automatiquement (client `cloudtrail-global`, endpoint
  `https://cloudtrail.us-east-1.amazonaws.com` vérifié comme les autres).
- **Seulement les services globaux** de la documentation CloudTrail (« Global service events ») :
  IAM, STS (endpoint global), CloudFront ; plus `signin.amazonaws.com`, car les connexions à la
  console par l'endpoint global y sont enregistrées (« AWS Management Console sign-in events »).
  Une lecture `LookupEvents` par service (`EventSource` : LookupEvents n'accepte qu'un attribut
  de filtre), donc jamais tout l'historique de us-east-1 ; les lectures (`ReadOnly = "true"`) sont
  écartées par le connecteur, comme le fait le filtre `ReadOnly=false` de la lecture régionale.
- **Source déjà en us-east-1** : pas de client ni de lecture globale ; sa lecture régionale
  couvre ces événements (testé : un seul appel `LookupEvents`).
- **Même politique IAM** (`cloudtrail:LookupEvents`, `Resource: "*"`, valable dans toutes les
  régions) ; testé. Accès refusé en us-east-1 seulement (politique limitée à une région) :
  fonctionnalité indisponible `GLOBAL_EVENTS_FORBIDDEN`, le reste de la source continue.
- **Pas de doublons** : un événement renvoyé par les deux lectures garde le même
  `original_event_id` (`cloudtrail:{EventId}`) ; testé de bout en bout (deux événements bruts,
  une seule alerte, déduplication D-3 du Triage).
- Pagination par service (curseur `index`), fenêtre `[since, until]` figée, 20 pages par service.
- **Fixtures corrigées pour être réalistes** : la lecture régionale (eu-west-3) porte
  `AuthorizeSecurityGroupIngress`, deux `ConsoleLogin` et `DeleteTrail` ; `CreateUser`,
  `CreateAccessKey` et une lecture `GetUser` (écartée) sont dans la lecture us-east-1.
- **Test de bout en bout corrigé** : la clé exposée vue par GitHub, puis le `CreateUser` obtenu
  par le vrai connecteur d'une source **eu-west-3**, via sa lecture **us-east-1** (vérifié sur
  l'appel), donnent un seul incident critique. Un test avec le vrai poller vérifie qu'une source
  eu-west-3 voit bien ce `CreateUser` par ce chemin.
- **Limite** : d'après la même documentation, certaines connexions à la console (compte root,
  endpoint global avec cookie d'alias) sont enregistrées en us-east-2, us-west-2, eu-north-1 ou
  ap-southeast-2. Elles ne sont vues que si c'est la région de la source.

**2. Proxy neutralisé pour botocore, comme pour GitHub.** `Config(proxies={})` : botocore
n'interroge plus `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` (vérifié : avec la configuration par
défaut, il les suivait) ; `verify=True` à la création des clients écarte aussi `AWS_CA_BUNDLE`.
Testé avec ces variables posées, sur les vrais clients. **Le support explicite d'un proxy
d'entreprise sera un réglage dédié, plus tard, identique pour tous les connecteurs** (GitHub et
AWS), jamais une variable d'environnement lue implicitement.

**3. Finding réémis : rattaché, sans nouvelle notification si la sévérité ne change pas.**
- Nouveau champ OCSF générique `finding.uid` (identité du finding chez la source, stable d'une
  mise à jour à l'autre) ; GuardDuty le remplit avec l'identifiant du finding. Aucun agent ne sait
  que la source est GuardDuty (règle d'or).
- L'Analyst enregistre une entité `finding` (`source:uid`, **non corrélante** ; migration 0012
  étend la contrainte des types d'entité). Au rattachement, si le même finding est déjà dans
  l'incident et que la sévérité de l'incident ne monte pas, **aucune notification**
  (`incident.updated`) n'est envoyée ; l'alerte est bien rattachée et comptée.
- Testé : un finding dont le compteur passe de 3 à 12 puis à 50 donne **une seule
  notification** au total (`incident.created`) et trois alertes ; s'il fait monter l'incident de
  « attention » à « critique », une notification `incident.updated` repart ; un **autre** finding
  rattaché au même incident notifie toujours.
- **Limite** : une réémission au-delà de la fenêtre de corrélation (15 min) et sans autre
  entité commune ouvre un nouvel incident, donc une notification.

**4. Droits en trop d'une clé IAM** : limite acceptée par Maxime. Ils ne sont pas détectables
sans la permission supplémentaire `iam:SimulatePrincipalPolicy`, que ClearSOC ne demande pas ;
`validate_permissions` le dit dans son message.


## Étape 3.3 — Géolocalisation des adresses IP (2026-11-24)

### Décisions

- **D-15 appliquée (DB-IP Lite, local)** : `clearsoc_agents/geoip.py` lit la base City au format mmdb. **Aucun appel externe par adresse** : les IP des clients ne quittent jamais ClearSOC. Le seul appel réseau est `scripts/refresh_geoip.py` (hôte `download.db-ip.com` écrit en dur, lancé à la main, hors du chemin des requêtes ; un test vérifie que cet hôte n'apparaît dans aucun fichier des agents).
- **DÉCISION : le pays sert UNIQUEMENT à l'affichage** (carte des attaques, textes d'incident). **Il ne change JAMAIS la sévérité ni le déclenchement d'une règle.** Garanties : (1) `tests/rules/test_country_never_decides.py` classe les mêmes événements avec quatre pays différents (dont aucun) et exige le même résultat ; (2) test d'architecture : `rules.py`, `triage.py` et `correlation.py` ne lisent aucun champ géographique et n'importent ni `geoip` ni `attacks` ; dans `analyst.py`, la géographie n'apparaît que dans `__init__`, `_localize` et `_record_attack`, et aucune affectation de `severity` n'en dépend ; (3) test d'intégration : un même incident reste critique avec pays inconnu, France ou Corée du Nord. Le détecteur a son témoin positif. Le pays n'est pas non plus une clé de corrélation.
- **Une vraie source n'a jamais le privilège de choisir son pays.** Source de démo : la position du scénario est utilisée, la base n'est pas interrogée. Source réelle : tout `src_endpoint.geo` venu de la source (GuardDuty, journal d'audit GitHub, webhook) est **écarté** et remplacé par la base locale (`attacks.localize_event`, appelée par l'Analyst avant les textes ET avant l'attaque). Conséquence assumée : sans base, une source réelle n'a ni position sur la carte ni pays dans les textes (avant : le pays déclaré par GuardDuty apparaissait). Une valeur déclarée par la source n'est pas fiable et un webhook peut l'inventer.
- **Aucun pays pour une adresse non publique** : privée, bouclage, lien local (dont 169.254.169.254), CGNAT, multicast, documentation RFC 5737, IPv6 non globales. `is_mappable_ip(demo=False)` est appliquée avant toute lecture : la base n'est pas interrogée (testé avec une base qui prétend connaître ces plages).
- **Mémoire et démarrage** : base ouverte **une fois** au démarrage du runner (`build_jobs`), en `MODE_MMAP` (testé : jamais `MODE_MEMORY`). Mesures sur la vraie base (126,9 Mo, DB-IP Lite City, novembre 2026) : ouverture 0,3 ms, mémoire résidente du processus +0 Mo après ouverture et après 20 000 lectures, ~85 µs par lecture (génération de l'adresse comprise), 99 % de résultats sur des IPv4 tirées au hasard. Aucune régression du démarrage des agents.
- **Données non fiables** : code pays validé (`^[A-Z]{2}$`), latitude et longitude = nombres finis (ni booléens, ni chaînes, ni NaN) dans leurs bornes, noms nettoyés par `text.bounded` (40 caractères, caractères invisibles retirés), nom français préféré puis anglais puis code. Un enregistrement douteux donne « pas de position » (pas d'attaque, sans erreur), jamais une valeur approchée. Une erreur de lecture est journalisée par son type seulement (le message pourrait citer l'adresse).
- **Base absente, illisible ou d'un autre type** : le produit démarre quand même (avertissement qui donne la commande d'installation), les attaques n'ont pas de position. Les trois cas sont testés.
- **Mise à jour** (`scripts/refresh_geoip.py`) : fichier du mois puis du mois précédent ; téléchargement borné (200 Mo compressés, 600 Mo décompressés, flux zlib borné contre les bombes), validation (type City, IPv6, adresse témoin localisée avec le même décodeur que les agents), écriture dans un fichier temporaire puis `os.replace` : un échec laisse la base actuelle intacte. Les agents chargent la base au démarrage : **les redémarrer après une mise à jour**. Chemin : `GEOIP_DATABASE` (défaut `data/geoip/dbip-city-lite.mmdb`, ignoré par git).

### Licence (vérifiée sur db-ip.com/db/lite.php le 2026-11-24)

DB-IP Lite : **CC BY 4.0**, mise à jour mensuelle, attribution obligatoire : « IP Geolocation by DB-IP » avec un lien vers https://db-ip.com « sur les pages qui affichent ou utilisent des résultats de la base ». Appliquée : lien en pied de la carte des attaques (`AttackMap.tsx`), `docs/NOTICE.md`, README, et mention écrite à côté de la base (`dbip-city-lite.json`). **À refaire** quand le front lira l'API (3.5) et pour tout nouvel écran ou export qui affiche un pays.

### Écarts et limites

- **Écart à D-15** : « GeoLite2 si une clé de licence est fournie » n'est pas implémenté. `MAXMIND_LICENSE_KEY` est retirée de `config.env.example` (elle ne faisait rien), remplacée par `GEOIP_DATABASE`. Le prompt de l'étape demande DB-IP par défaut ; GeoLite2 ajouterait une clé de licence à protéger et un autre téléchargement.
- **Précision** : DB-IP Lite est au niveau de la ville au mieux, souvent du pays. Les adresses anycast, de VPN, de Tor ou d'hébergeurs sont placées là où l'opérateur les déclare : constaté, `1.1.1.1` est localisée en Australie. C'est l'une des raisons pour lesquelles le pays n'est qu'un affichage.
- **Fraîcheur** : base mensuelle, rafraîchie à la main (pas de tâche planifiée, voulu : aucun appel réseau dans les agents).
- Les événements bruts gardent le `geo` déclaré par la source (7 jours) ; l'Analyst ne le lit plus pour une source réelle. Les connecteurs le remplissent encore (inoffensif, à retirer s'il devient inutile).
- Remplacer la base d'un agent en cours d'exécution : sous Windows, `os.replace` échoue tant que la base est ouverte (arrêter les agents d'abord) ; sous Linux le remplacement réussit mais l'agent garde l'ancienne jusqu'au redémarrage.

### Preuve « tests d'abord »

Tests écrits avant le code : `test_geoip.py`, `test_refresh_geoip.py`, `test_country_never_decides.py`, cas ajoutés à `test_attacks.py` et `test_runner.py`. Avant le code : `test_geoip.py` et `test_refresh_geoip.py` en erreur de collecte (modules absents), 2 tests du runner en échec, et dans `test_attacks.py` 2 échecs réels : une source réelle qui déclare le pays « Atlantide » le voyait dans le texte de l'incident, et choisissait la position de l'attaque. Les tests de structure et de sévérité passaient déjà (rien ne lisait la géographie dans les règles) : ce sont des garde-fous, pas des correctifs.
- Tests existants adaptés : `test_mappable_alert_becomes_an_attack` et `test_event_location_is_not_resolved_again` passent en source de démo ; `test_atomicity.py` et `test_pipeline_end_to_end.py` reçoivent une base simulée (ils vérifient le pipeline, pas la géolocalisation).
- `packages/connectors/tests/test_aws_properties.py` : bug de test préexistant corrigé (affectation sur une chaîne dans `_set`, trouvé par Hypothesis ; échouait aussi sans les changements de 3.3).

### Décision de Maxime pour la 3.6 : la base dans l'image Docker (2026-11-24)

- La base de géolocalisation est **intégrée à l'image Docker** : elle est téléchargée **PENDANT LA CONSTRUCTION** de l'image par `scripts/refresh_geoip.py` (mêmes vérifications : taille, type City, adresse témoin), **jamais au démarrage**. ClearSOC doit pouvoir démarrer sans réseau.
- Mise à jour : reconstruire l'image, ou monter une base plus récente dans un volume et pointer `GEOIP_DATABASE` dessus (redémarrer les agents).


## Étape 3.4 — Simulateur de scénarios (2026-11-24)

### Décisions

- **Le simulateur est un client** (`scripts/simulate.py`, `python -m scripts.simulate <scénario>
  [--speed N] [--reset]`). Il passe par l'API publique (inscription ou connexion du compte de
  démo, création de source, `rotate-secret`) et par le webhook signé (HMAC, ±5 min, anti-rejeu,
  débit). Il n'importe ni SQLAlchemy, ni `clearsoc_agents`, ni `ingest()`, ne lit aucune URL de
  base sauf `DATABASE_MAINTENANCE_URL` pour `--reset` (test de structure sur les imports et les
  variables). **Il ne contourne rien** : sur 429 il attend `Retry-After` et renvoie les mêmes
  octets (10 renvois au plus, 2 min au plus chacun) ; sur 401 ou toute autre erreur il s'arrête ;
  aucune limite n'a été relevée pour lui. **Écart à D-19 / plan 3.4** : `seed_demo.py` et `--seed`
  n'existent plus (scénarios déterministes, pas d'aléa) ; le fichier est `simulate.py`.
- **Source de démo créée par l'API** : `POST /sources` accepte `demo: true` (webhook seulement,
  booléen strict) **uniquement si le serveur est en mode démo** (`DEMO_MODE=1`, vide par défaut,
  absent de la production) ; sinon 422 `demo_disabled`. Migration 0013 : `clearsoc_api` peut
  écrire `is_demo` **à l'INSERT** seulement. `is_demo` n'est écrit nulle part ailleurs.
- **`is_demo` ne change jamais** : aucun rôle n'a UPDATE sur la colonne (0008), et un trigger
  (`sources_is_demo_immutable`) refuse le changement à **tous, superuser compris**. Testés : le rôle
  de l'API, les agents, le superuser ; aucune route (`PUT/POST/PATCH` sur les sources avec
  `demo`, `is_demo`, `isDemo`) ne le modifie. Une source réelle ne devient donc jamais une source de
  démo (elle échapperait au poller et gagnerait la position déclarée), ni l'inverse.
- **Webhook d'une source de démo** : le corps EST l'événement OCSF du scénario (déjà normalisé),
  validé par `parse_ocsf` (mêmes bornes que tout événement) ; invalide = 400 `invalid_payload`.
  **Une source réelle n'a jamais ce chemin** : son corps reste un JSON quelconque lu par son
  mapping (testé : un corps qui ressemble à de l'OCSF, envoyé à une source réelle, donne un
  événement générique sans classe, finding ni position). Le pays d'une source de démo reste celui
  du scénario (3.3), une source réelle n'en a jamais que par la base locale.
- **Liste blanche des scénarios** : `allowed_scenario(name)` ne laisse passer qu'un nom de
  `SCENARIOS` (comparaison exacte). Chemin, extension, séparateur, octet nul, retour à la ligne,
  autre casse : refusés (14 cas), avant toute construction de chemin ; `argparse` refuse aussi
  (code 2) et `load_scenario` garde son propre contrôle.
- **Identifiants de démo** : le mot de passe du compte vient de `CLEARSOC_DEMO_PASSWORD`
  (obligatoire, aucun défaut, jamais dans le dépôt ni un log ; absent du `repr`). Le secret du
  webhook de démo n'est stocké nulle part : à chaque lancement, une source existante est
  renouvelée par `rotate-secret` (journalisé), une absente est créée. Ni mot de passe, ni cookie,
  ni secret dans les sorties, les erreurs et les logs (test). Le simulateur ne calcule plus aucune
  empreinte (voir « Correction » ci-dessous) : un premier jet dérivait un sel du mot de passe de
  démo, **supprimé**.
- **Temps** : l'écart entre événements est conservé (fractions de seconde comprises : les rafales
  de brute force sont à 2,5 s), les heures sont recalées pour que `anchor` tombe sur « maintenant »
  (aucun événement dans le futur, testé sur les 6 scénarios), l'ordre d'envoi est celui du
  scénario trié par heure (numéros d'incident dans l'ordre de détection). `--speed N` divise les
  ATTENTES (défaut 3 600), pas les horodatages.
- **Idempotence** : rejouer sans `--reset` est **refusé** si le compte a déjà un incident (il
  doublerait). `--reset` = `clearsoc_db.maintenance.purge_demo_data(sessions, organisation)`, avec
  le rôle de maintenance existant : supprime, dans l'organisation du compte seulement, le journal
  de démo (`incident_activity.is_demo`, chaîne séparée de la chaîne réelle, D-23), les incidents de
  démo, puis les sources de démo (alertes, événements bruts et attaques partent en cascade). Il
  est refusé hors rôle de maintenance. Le journal d'organisation (`organization_activity`),
  append-only, garde la trace des créations.
- **Numéros d'incident** : `reset_demo_incident_counter(org)` (SECURITY DEFINER, propriétaire
  `clearsoc_demo_reset` qui ne se connecte jamais, EXECUTE réservé à la maintenance) remet le
  compteur à 1000 **seulement si l'organisation n'a plus aucun incident** : un numéro réel n'est
  jamais réutilisé. Résultat : après `--reset`, mêmes numéros, donc mêmes variantes de texte
  (testé : les incidents de `night` sont identiques avant et après).

### Vérifié de bout en bout (Docker, vrai pipeline)

`apps/api/tests/test_simulator_e2e.py` : API complète, client réel du simulateur, Triage puis
Analyst sur vrais Redis et Postgres sous RLS. `night` : 2 critiques et 5 à surveiller ;
`exposed-key` : 1 seul incident critique (chronologie de 2 événements) ; `quiet` : aucun incident.
Pour les 6 scénarios, ids et titres sont ceux de l'aperçu relu (`preview_texts`). `--reset` ne
touche pas une vraie source de la même organisation ni son événement brut.

### Écarts et limites

- **Compte dédié** : l'organisation de démo ne doit pas avoir de vrais incidents. La garde de
  rejeu refuse dès qu'un incident existe, et le compteur n'est remis à 1000 qu'en l'absence de tout
  incident : une organisation qui mélange vrai et démo peut effacer sa démo, pas la rejouer.
- `DEMO_MODE` ouvre `demo: true` à **tout** utilisateur connecté du serveur : à réserver aux
  environnements de démonstration, jamais à un déploiement qui reçoit de vraies données.
- Le front ne distingue pas encore une source de démo (`ApiSource` n'a pas de champ `demo`,
  contrat inchangé) : le simulateur les retrouve par leur nom (« Démo · … ») dans son propre compte.
- `--reset` suppose l'accès à `DATABASE_MAINTENANCE_URL` (conteneur des agents, D-19). Le
  simulateur lui-même n'a besoin que de l'URL de l'API.
- Les renvois sur 429 d'un scénario volumineux (`ssh-bruteforce`, 300 événements par minute et par
  IP au plus) rallongent le rejeu : voulu.
- `scripts/webhook_demo.py` (2.5) reste un outil d'essai du webhook, distinct du simulateur.

### Preuve « tests d'abord »

Écrits avant le code : `tests/test_simulate.py` (sans Docker, faux serveur `MockTransport`),
`apps/api/tests/test_demo_sources.py`, `apps/api/tests/test_simulator_e2e.py`,
`packages/db/tests/test_demo_reset.py`. Lancés avant le code : `ImportError` à la collecte pour
`test_simulate.py`, `test_demo_reset.py` et `test_simulator_e2e.py` (`scripts.simulate` et
`purge_demo_data` absents), et `TypeError` sur `ApiDeps(demo_mode=…)` pour les 23 tests de
`test_demo_sources.py`. Un défaut est apparu au premier passage du bout en bout, absent des tests
unitaires : le reset échouait sur la clé étrangère `incident_activity → incidents` (journal non
supprimé d'abord) ; cas ajouté à `test_demo_reset.py` (échec reproduit), puis corrigé.

### Correction avant le commit : l'empreinte est calculée côté serveur, jamais par le client

**Règle, pour TOUTES les sources webhook (démo et réelles).**

- Une empreinte (`credential_fingerprint`) présente dans un événement reçu est **supprimée**,
  jamais crue. Testé : une empreinte forgée (égale à celle que la première clé recevra du serveur)
  sur une seconde clé, de même masque et de valeur différente, ne relie rien : `exposed-key` donne
  2 incidents au lieu de 1 ; avec la même clé des deux côtés, toujours 1 seul incident critique.
- L'empreinte est calculée **à l'ingestion, avant tout stockage**, par la base :
  `webhook_protect_credential(valeur)` (migration 0013, SECURITY DEFINER, propriétaire
  `clearsoc_actions`, EXECUTE réservé à `clearsoc_api`). Même HMAC-SHA256 que
  `clearsoc_shared.fingerprint` avec le sel de l'organisation COURANTE (`app.org_id`) ; égalité
  vérifiée contre l'implémentation Python. **`clearsoc_api` ne lit toujours pas le sel**
  (testé). Sans organisation, la fonction renvoie NULL.
- La valeur voyage en **paramètre lié**, jamais dans le texte SQL, et n'est pas journalisée :
  `hide_parameters` côté application, et `ALTER ROLE clearsoc_api SET log_parameter_max_length = 0`
  et `log_parameter_max_length_on_error = 0` (0013, testé) côté serveur. Reste à la charge de
  l'exploitant (3.6) : ne pas activer un audit de session qui enregistre les paramètres (`pgaudit`
  avec `pgaudit.log_parameter`).
- **Aucune valeur complète n'est stockée** (`clearsoc_connectors/credential_guard.py`, appelé par le
  webhook avant `ingest()`) : `finding.credential_uid` et `actor.credential_uid` deviennent masque
  4 + 4 et empreinte ; toute autre occurrence EXACTE de cette valeur dans le payload est remplacée
  par le masque ; tout secret reconnu par un motif connu (`clearsoc_shared.redact`) est masqué où
  qu'il soit. Test qui inspecte `raw_events`, `alerts`, `incidents`, `incident_*`, `attacks`, le
  journal et les deux flux Redis après un webhook contenant une clé complète (format AWS, et une
  valeur sans format reconnaissable), pour une source de démo et pour une source réelle.
  Une valeur déjà masquée ou de moins de 8 caractères n'a pas d'empreinte (aucune corrélation).
- Deux clés de même masque (`AKIA••••MPLE`) gardent des empreintes différentes (testé en base, au
  webhook et de bout en bout).
- **Le simulateur** envoie la fausse valeur complète du scénario (`load_scenario(…,
  protect=False)`), comme un vrai expéditeur, et ne calcule plus rien : test de structure (aucune
  mention de sel ni d'empreinte dans son code) et test de contenu (la clé complète est envoyée, sans
  empreinte). L'aperçu et les tests golden gardent `protect=True` avec `OFFLINE_SALT`.
- **Limite** : la fonction est un oracle d'empreinte pour un utilisateur qui peut appeler le
  webhook (il peut tester une valeur contre les empreintes). Elles sont illisibles pour l'API
  (`incident_entities.value` est lisible, mais seule une valeur à très faible entropie se devine) ;
  même propriété que `incident_has_credential` (0010).
- **Écart** : les connecteurs GitHub et AWS (agents) calculent toujours l'empreinte en Python avec
  le sel, avant le masquage : c'est le chemin pull, où la valeur ne quitte jamais le processus des
  agents. Seul le webhook (push) passe par la base.

### Autres corrections

- `ApiSource.demo?: true` (types.ts, schéma régénéré, hash enregistré, test de contrat) : présent et
  vrai seulement pour une source de démo, absent sinon. Le front l'affichera en 3.5.
- `DEMO_MODE=1` : l'API écrit un WARNING clair au démarrage (`create_app`, logger `clearsoc.api`),
  testé avec et sans.

## Étape 3.5 — Partie A : client API, authentification, sécurité du front (2026-11-24)

### Tests écrits avant le code

Fichiers : `apps/web/tests/security/{refresh-lock,client,navigation,proxy,xss}.test.ts` et
`apps/web/tests/architecture.test.ts` (Vitest, ajouté en dépendance de développement ; `npm test`).
Lancés avant toute implémentation : **5 fichiers en échec sur 6** (modules `lib/api/*`, `proxy`,
`auth-messages` absents ; 5 tests d'architecture rouges : pas de `lib/api/csrf.ts`, règles ESLint
absentes). Le fichier XSS passait déjà : React échappe le texte et aucun composant n'utilisait de HTML
brut. Il reste comme garde-fou, avec un témoin qui prouve que le contrôle détecte un rendu actif.
Après implémentation : 115 tests verts. Plus 7 tests de bout en bout contre la vraie API
(`e2e/live/auth.spec.ts`, `e2e/playwright.live.config.ts`).

### Même origine

- `next.config.mjs` réécrit `/api/v1/<préfixe>` et `/api/v1/<préfixe>/:path*` vers `API_INTERNAL_URL`
  (http(s), sans chemin ni identifiants, défaut `http://127.0.0.1:8000`), pour une **liste blanche**
  de préfixes (`auth`, `me`, `dashboard`, `stream`, `incidents`, `sources`, `connectors`, `attacks`,
  `search`, `team`). Aucun joker sous `/api/v1/` (testé).
- **Webhook** : jamais réécrit, et `src/proxy.ts` répond 404 à `/api/v1/ingest…` après normalisation
  (décodage, casse, `//`, `\`, `..`) : 9 écritures testées, et vérifié sur le serveur réel.
- Les écrans serveur lisent l'API **directement** (`lib/api/server.ts`, `API_INTERNAL_URL`) avec le
  **seul cookie d'accès** de la requête, en lecture seule. 401 → `/resume`, 404 → page 404.
- Le navigateur appelle `/api/v1` (`lib/api/client.ts`) : chemins validés (pas d'URL absolue, pas de
  `..`, pas de webhook), `credentials: same-origin`, `X-CSRF-Token` sur toute requête qui modifie.
- Vérifié de bout en bout : l'`Origin` du navigateur traverse la réécriture et l'API l'accepte.

### Jetons et cookies

- Le front ne lit qu'un cookie : `__Host-clearsoc_csrf` (`lib/api/csrf.ts`, seul fichier qui touche
  `document.cookie`, test d'architecture). Jetons d'accès et de refresh : HttpOnly, invisibles pour
  JavaScript (vérifié dans un vrai navigateur : `document.cookie` ne montre que le CSRF).
- Rien dans `localStorage`, `sessionStorage` ni IndexedDB : règle ESLint (`no-restricted-globals`,
  `no-restricted-properties`), test d'architecture, et test qui piège ces globales pendant un refresh.
- **Limite** : le mode `AUTH_COOKIE_MODE=insecure-dev` (cookies sans préfixe, pour Safari) n'est pas
  pris en charge par le front, qui ne lit que le nom préfixé. Développement sous Chrome ou Firefox.

### Refresh sérialisé entre onglets (`lib/api/refresh.ts`)

- **Web Locks** (`navigator.locks`, verrou `clearsoc:auth-refresh`) : un refresh à la fois pour toute
  l'origine. L'onglet suivant envoie le cookie déjà renouvelé (valide), ou saute son refresh si un
  autre onglet vient de réussir (annonce sur le BroadcastChannel `clearsoc:auth`, au mieux).
- **Repli BroadcastChannel** (sans Web Locks) : chaque onglet annonce sa demande, la plus ancienne
  l'emporte (60 ms d'écoute), les autres attendent son résultat (8 s au plus, puis nouvelle élection).
- Dans un onglet, des 401 simultanés partagent le même refresh. Une panne réseau donne `false`.
- Le canal ne transporte jamais de jeton, seulement « fait / raté ».
- **Tests** : faux serveur qui applique la règle de l'API (rotation, réutilisation = famille
  révoquée). Le témoin sans sérialisation fait tomber la session ; deux et trois onglets, avec verrou
  ou en repli, ne la font jamais tomber. **De bout en bout** : témoin (deux POST simultanés → 204 et
  401, session perdue), puis deux onglets qui reprennent la session en même temps, deux fois de
  suite → session ouverte.

### Pages d'authentification

- Groupes de routes : `app/(app)/` (écrans existants, déplacés sans changement, layout avec sidebar)
  et `app/(auth)/` (`/login`, `/register`, `/resume`, sans sidebar). Composants dans
  `components/auth/` (`AuthLayout`, `AuthCard`, `LoginForm`, `RegisterForm`, `ResumeSession`,
  `FormError`), construits sur `Input`, `Button` et les tokens existants.
- **Inscription** : 202 puis connexion enchaînée par le front. Si cette connexion échoue (adresse
  déjà prise avec un autre mot de passe, verrou…), le message ne dit pas pourquoi.
- **Messages uniformes** (`lib/auth-messages.ts`) : e-mail inconnu et mauvais mot de passe donnent le
  même texte (testé en unitaire et dans le navigateur) ; 429 = attente, identique pour tout e-mail.
- `?next=` validé par `safeNextPath` : chemin interne seulement (16 cas refusés : `//`, `/\`,
  encodés, caractères de contrôle, pages d'authentification, API).
- **Écart au plan (3.5)** : pas de « refresh silencieux dans le middleware ». Le cookie de refresh est
  limité au chemin `/api/v1/auth/refresh` (D-10) : le proxy ne le reçoit jamais. Le proxy renvoie donc
  vers `/resume` (session encore ouverte : cookie CSRF présent, jeton d'accès expiré) ou `/login`
  (aucune session) ; `/resume` rafraîchit depuis le navigateur puis revient à la page demandée.
  Le proxy ne vérifie pas le jeton : l'API décide.

### XSS

- Tout texte de l'API est rendu comme du texte : aucun `dangerouslySetInnerHTML`, `innerHTML`,
  `insertAdjacentHTML`, `eval`, `new Function` ni `srcDoc` dans `src/` (test d'architecture), et
  **`react/no-danger` en erreur** dans ESLint (test qui lance ESLint sur un extrait). Aucune
  bibliothèque de rendu Markdown ou HTML dans les dépendances (testé).
- Valeurs hostiles (`<script>`, `onerror`, `onload`, `javascript:`, Markdown, gabarit) injectées dans
  tous les champs texte des composants qui affichent des données de l'API : aucun élément ni attribut
  actif dans le HTML produit. Le test de page complète avec un scénario hostile vient en partie B,
  quand les écrans liront l'API.
- Liens externes : `safeExternalHref` (`https:` uniquement, sans identifiants, sans espace ni
  caractère de contrôle ; 13 cas refusés). Aucun champ de lien n'existe encore dans le contrat.

### En-têtes de sécurité

- **CSP** posée par le proxy, avec un nonce neuf à chaque requête (Next le pose sur ses scripts ;
  vérifié : aucun script sans nonce dans la page servie) :
  `default-src 'self'; script-src 'self' 'nonce-…' 'strict-dynamic'; style-src 'self' 'unsafe-inline';
  img-src 'self' data: blob:; font-src 'self'; connect-src 'self'; object-src 'none'; base-uri 'none';
  form-action 'self'; frame-ancestors 'none'; frame-src 'none'; worker-src 'self'; manifest-src 'self'`.
  En développement seulement : `'unsafe-eval'` (React) et `ws:` (rechargement à chaud).
- Le nonce impose le rendu à la demande : `await connection()` dans le layout racine (toutes les pages
  passent en `ƒ`). Aucun changement visuel.
- **`style-src 'unsafe-inline'`** : écart assumé. React et Framer Motion posent des attributs `style`
  (positions, opacités) qu'un nonce ne couvre pas. Le risque est une injection de CSS, pas de script.
- `next.config.mjs` (toutes les réponses) : `X-Content-Type-Options: nosniff`,
  `Referrer-Policy: no-referrer`, `X-Frame-Options: DENY`, `Cross-Origin-Opener-Policy: same-origin`,
  `Permissions-Policy` restrictive, `poweredByHeader: false`.
- Vérifié : la suite de console Playwright est propre sur tous les écrans (aucune violation de CSP).

### À ajuster en 3.6 (Docker)

- `API_INTERNAL_URL=http://api:8000` **au moment de `next build`** : les réécritures sont figées dans
  le build (`routes-manifest.json`, vérifié), pas relues au démarrage. Aussi à l'exécution
  (`lib/api/server.ts`).
- `APP_ORIGIN` de l'API = origine publique du front ; `TRUSTED_PROXY_HOPS=1` (la réécriture de Next
  ajoute `X-Forwarded-For`).
- Derrière HTTPS : ajouter `upgrade-insecure-requests` à la CSP et `Strict-Transport-Security`
  (absents tant que le front est servi en http local, sinon les ressources passeraient en https).
- Le webhook doit être exposé à part (port ou chemin du proxy d'entrée vers l'API), jamais par Next.
- Envisager `report-to` pour remonter les violations de CSP.

### Autres constats

- **Capture `map`** (desktop et mobile) : différente de la référence **avant** cette étape. Le commit
  de la 3.3 a ajouté l'attribution DB-IP en pied de carte sans mettre à jour la référence. Les 59
  autres captures sont identiques (lancées avec un cookie d'accès factice, puisque les écrans exigent
  maintenant une session). La référence sera revue en partie B.
- **`next build`** s'interrompt une fois sur deux sur un avis de sécurité de Next.js (`next` 16.0.0 à
  16.4.4, avis modérés, dont deux concernent un front qui relaie des réponses : GHSA-pc58-hwjq-p385,
  GHSA-f3mh-rxg3-f5g2). Correctif en 16.4.5 et plus. Prévu avec `npm audit` en partie C.


## Étape 3.5 — Partie B : écrans branchés (2026-11-24)

### Next.js 16.4.5 (montée ciblée, à la main)
- `next` et `eslint-config-next` passés de 16.4.3 à **16.4.5** (`npm install`, aucun outil automatique). Avis lus : **GHSA-pc58-hwjq-p385** (réponse relayée, désynchronisation derrière un proxy HTTP/1.1) et **GHSA-f3mh-rxg3-f5g2** (cookie HttpOnly exposé via `x-middleware-set-cookie` sur les routes Edge), tous deux corrigés en 16.4.5 (`>= 16.0.0, <= 16.4.4`). Vérifié : `next` n'apparaît plus dans `npm audit`, puis `tsc`, lint, tests, `next build` et les 61 captures. Le build ne s'arrête plus sur l'avis.
- **Captures `map`** (desktop et mobile) : seule différence avec la référence = la ligne d'attribution DB-IP (3.3), qui prend ~15 px et décale la carte et le panneau. Références mises à jour, rien d'autre ne change.

### Couche d'adaptation
- `lib/adapters.ts` (Api* → vues), `lib/view-types.ts` (types des composants ; **écart à D-9** : pas dans `types.ts`, fichier du contrat dont l'empreinte est testée), `lib/services.ts` (table unique : nom, monogramme, teinte, `available`, régions AWS ; GCP `available: false`), `lib/attack-types.ts`. `lib/demo/` supprimé. Les composants réexportent `Incident` et `Source`.
- Lectures serveur dans `lib/api/server-data.ts` (cookie d'accès seul, `React.cache` pour l'incident : métadonnées et page = un seul appel, donc une seule ligne `viewed`). `/incidents/[id]` rendu à la demande, identifiant validé (`inc-NNNN`) avant tout appel.
- Métriques : mise en forme côté front (`buildMetrics`), heure de référence = heure du serveur au rendu. Valeur absente = « — », jamais NaN.
- Dashboard : métriques et widget viennent de `/dashboard`, le feed de `/incidents?limit=10` (« récents »). Liste des incidents : 5 pages de 100 au plus, l'écran le dit au-delà.
- `/attacks?period=30d` (le défaut serait 24 h) ; périodes 24 h / 7 j / 30 j filtrées côté écran depuis `now` du serveur.

### Composants (D-9) et ajouts
- `IncidentHeader` : `status`, `pending`, `feedback`, `onAction` ; bouton en `loading`, autres inactifs. **409 `invalid_transition` = « Déjà fait : cet incident est … »** (relecture de l'incident, texte secondaire, jamais d'erreur). Autre échec : message court annoncé.
- `Playbook` : `PUT` à chaque coche, appels **sérialisés**, retour à l'état confirmé si échec. `SettingsPage` : même schéma pour les préférences. `AiSummary` : « Résumé IA » si `textSource = llm`, sinon « Résumé » + « Rédigé par les règles de ClearSOC » (icône `FileText`).
- `SidebarContent` : nom lu dans un contexte posé par le layout (`/me`) ; **ajout** d'un bouton « Se déconnecter » (`POST /auth/logout`). Nom tronqué par ce bouton (ex. « Compte de dé… »).
- `CommandPalette` : `/search` après 200 ms, résultats périmés ignorés, affichage et actions toujours instantanés ; sans saisie, seules les actions.
- `SourceCard` : `lastSyncAt` nul = « Pas encore synchronisée » ; `notice` affiché sous « À savoir » (jamais comme erreur) ; badge « Démo ».
- `SettingsPage` : équipe lue (`/team`), profil en lecture seule ; « Inviter un membre » **inactif** (« Bientôt disponible », invitations hors Phase 1).
- **Sources** : modale (`ModalShell`, `Select`, `problems.ts`) : GitHub (organisation, jeton, permissions lues dans `/connectors`), AWS (clé, secret, région de la liste fermée ; la liste est testée identique à `AWS_REGIONS` de l'API), webhook (nom + 4 champs de mapping), GCP « Bientôt » désactivé. Erreurs 422 affichées dans le Field concerné, sans valeur. Remplacement des identifiants (`PUT /sources/{id}/credentials`) proposé sur une source GitHub/AWS en erreur ou hors ligne. **Secret du webhook** : écran final (URL + secret en lecture seule, « Copier », « Ce secret ne sera plus affiché »), uniquement dans l'état local de la modale (vérifié : absent du DOM, de `localStorage`, `sessionStorage` et des cookies après fermeture et rechargement). « Nouveau secret » (`rotate-secret`, avec confirmation) sur les webhooks non démo.
- **URL du webhook** : le front ne la connaît pas (le webhook ne passe jamais par lui) : `WEBHOOK_BASE_URL` (origine http(s), lue côté serveur, défaut `http://localhost:8000`). **À régler en 3.6.**
- **Actions de réponse (ajout d'UI, non prévu par D-9)** : carte « Actions de réponse » dans le détail d'un incident (le Terminal reste « Bientôt »). Le front n'envoie que `{actionId, params}` ; contrôle de forme côté navigateur (la clé secrète est refusée avant l'envoi), aperçu `prepared` affiché avec « Aperçu, non exécuté ». Cible hors de l'incident : 422 `target_not_in_incident`, message dédié.
- Attribution DB-IP : conservée en pied de carte.

### Tests
- Vitest : 136 verts (adaptateurs, métriques, services/régions, URL webhook, XSS sur tous les composants branchés, dont les nouveaux).
- Faux positif corrigé dans `assertInert` : une valeur hostile échappée dans `value="…"` est inerte ; les attributs `on*` ne se cherchent plus dans les valeurs.
- E2E contre la vraie API et le scénario `night` (`e2e/live/screens.spec.ts`, 8 verts) : statut + 409 « déjà fait » entre deux onglets, coche persistante après rechargement, corps de la requête d'action, cible refusée, préférence persistante, secret du webhook affiché une fois, **source de démo et événement webhook aux valeurs hostiles** (`<img onerror>`, `<script>`) sur toutes les pages et la palette : rien ne s'exécute, aucune boîte de dialogue.

### Limites
- Les anciennes captures (`e2e/visual`) ne peuvent plus passer telles quelles : les écrans exigent une session et de vraies données (numéros `inc-1000…`). La comparaison à la référence a été faite à la main sur le scénario `night`.
- Le scénario est ancré sur « maintenant » : hors fenêtre 23 h → 8 h, le widget affiche « Nuit calme ».
- Création GitHub/AWS par l'interface non rejouée de bout en bout (le poller aurait appelé GitHub/AWS avec de faux identifiants) ; couverte par les tests de l'API.
- Les descriptions des réglages E-mail et Slack promettent des envois qui n'existent pas en Phase 1 (texte inchangé).
- Le SSE (rechargement temps réel, `session.ended`) vient en partie C.

## Étape 3.5 — Partie C : temps réel et finitions (2026-11-24)

### Temps réel (`GET /api/v1/stream`)
- `lib/realtime/stream.ts` (machine à états, sans DOM, testée avec un faux EventSource : 18 tests) et `lib/realtime/live.tsx` (`RealtimeProvider`, un seul flux par onglet, posé dans le layout des écrans ; hook `useLive`). Seul `live.tsx` ouvre un `EventSource` (test d'architecture). Les cookies de session partent d'eux-mêmes, rien n'est lu ni mis dans l'URL.
- **Messages validés** : `{type, id}` exactement (deux clés), type cohérent avec l'événement, `inc-NNNN` pour un incident, UUID pour une source. Tout le reste est ignoré (JSON invalide, champ en trop, type inconnu).
- **Rechargement ciblé** (mêmes chargeurs que le rendu serveur, `lib/api/loaders.ts`) : dashboard sur tout événement ; liste des incidents sur `incident.*` ; détail d'un incident seulement pour SON identifiant ; sources sur `source.updated` ; **`/attacks` relu sur `incident.created` / `incident.updated`** (pas d'événement d'attaque). Relectures regroupées (150 ms), jamais en parallèle ; une erreur garde les données affichées. `reset` : tout recharger.
- **Reconnexion** : 1 s, 2 s, 4 s… plafonnée à 30 s (+ léger aléa), remise à zéro à la première connexion réussie. Le front gère la reconnexion lui-même (le navigateur ne rouvre pas un flux refusé en 401/429). **Après une coupure, la reconnexion recharge tout** : `EventSource` ne peut pas envoyer `Last-Event-ID` à la main, les événements manqués ne sont donc pas rejoués.
- **`session.ended`** : UNE tentative de refresh, puis `/login` s'il échoue. Si le flux se termine de nouveau moins d'une minute après un refresh réussi (un jeton dure 15 min), retour direct à `/login`, pas de boucle (testé).
- **Constat de l'e2e** : un flux refusé en 401 (cookies partis) est vu par `EventSource` comme une simple erreur, et la reconnexion bouclait sans fin. **Sonde de session** : dès la 2e erreur d'affilée, une requête authentifiée ordinaire (`GET /me`) ; son 401 passe par le client (refresh, puis `/login`), une panne réseau est ignorée (jamais de déconnexion sur une panne).
- Vérifié de bout en bout à travers la réécriture Next (pas de mise en tampon constatée) : statut changé dans un onglet = mis à jour dans l'autre sans rechargement ; source créée = visible ailleurs ; session révoquée ailleurs = retour à `/login`.

### Réglages (demande de Maxime)
- E-mail, Slack et « Critiques uniquement » : badge « Bientôt », préférence enregistrable, texte « Les envois arriveront au lancement. Votre préférence est déjà enregistrée. » (aucune promesse d'un envoi qui n'existe pas).
- Sidebar : nom complet au survol (`title`) ; le simulateur nomme désormais le compte de démo « Démo » (un compte déjà créé garde son nom).

### Simulateur : `--anchor last-night` (demande de Maxime)
- `python -m scripts.simulate night --anchor last-night [--timezone Europe/Paris]` : la fin du scénario tombe 30 minutes avant 8 h (heure locale) de la dernière nuit écoulée, les écarts relatifs sont conservés. Seule l'heure de l'**événement** est dans le passé : signature et horodatage du webhook restent ceux de l'envoi (fenêtre de ±5 min inchangée, rien n'est contourné). Défaut de la commande `--anchor now` ; **README : la commande de démo est `night --anchor last-night --reset`**.
- **Écart d'API (validé par Maxime, avec protection)** : le widget comptait par `incidents.created_at` (heure du TRAITEMENT), donc un rejeu ancré dans la nuit passée donnait 0 / 0. L'heure de l'événement vient de l'expéditeur : seule, elle permettrait de cacher un incident du briefing en le datant dans le passé. **Règle** : un incident est compté dans la nuit (compteurs, liste, `safeSources`) si `first_seen` (événement) **OU** `created_at` (réception) tombe dans la fenêtre, **une seule fois** (un seul `WHERE … OR`, pas de somme). Un rejeu ou un rattrapage d'historique compte à la date des faits, un incident reçu cette nuit compte même daté de 3 jours.
- **Heure future** : à l'ingestion (`clearsoc_connectors.ingest.clamp_future`), `time`, `start_time` et `end_time` au-delà de `reception + 5 min` (`FUTURE_TOLERANCE`) sont ramenés à l'heure de réception (le payload brut reste tel que reçu). Le passé n'est jamais modifié. La réception vient de l'horloge de l'appelant (`received_at` : webhook = heure de la requête, connecteurs = `context.clock`, défaut = maintenant).
- **Tests écrits avant** (rouges, puis verts) : `test_ingest_clock.py` (6, sans Docker), `test_an_event_dated_in_the_future_is_stored_at_the_reception_time`, `test_night_counts_an_incident_by_event_time_or_by_reception_time` (incident reçu cette nuit mais daté de 3 jours : présent ; événement dans la nuit mais reçu le matin : présent ; chacun une fois), `test_an_incident_outside_both_times_is_not_in_the_night`, `test_night_anchored_on_last_night_fills_the_morning_briefing` (night ancré : 2 critiques, 5 alertes, 7 incidents).
- **Limite** : un expéditeur peut toujours dater un incident dans le passé ; il reste compté s'il est reçu dans la fenêtre, mais pas s'il est reçu hors fenêtre (alors le briefing ne le montre pas, la liste des incidents le montre). Une heure dans le passé n'est pas « corrigée » : un rattrapage d'historique légitime en dépend.
- Mesuré : scénario `night` ancré → 2 critiques, 5 alertes, 7 incidents, comme avec l'ancrage « maintenant ». Les règles (brute force, corrélation) ne dépendent pas de l'heure absolue : elles travaillent sur les écarts (tests des scénarios et golden inchangés, plan testé : mêmes écarts, jamais dans le futur, tout dans 23h → 8h).

### Captures visuelles
- Les anciennes références (`e2e/visual`, `e2e/dev`) ne peuvent plus passer (session et données réelles exigées). **Pas supprimées** : marquées `test.fixme` « En attente de la 3.7 », fichiers de référence conservés pour la comparaison manuelle. **La 3.7 reconstruira la référence visuelle sur le scénario `night` (`--anchor last-night`), avec une horloge figée.**

### npm audit
- Départ : 8 moyennes. `next` (7 avis) corrigé par la montée en 16.4.5 (partie B). Reste 1 chaîne **de développement** (`typescript-eslint` → `minimatch` < 11.0.8, déni de service par glob, jamais livrée ni exécutée en production) : `npm audit fix` sans `--force` l'a réglée (typescript-eslint 8.74, minimatch 11.0.9). **0 vulnérabilité.** tsc, lint, tests et build revérifiés.

### Vérifications finales
- Front : `tsc`, lint, 155 tests Vitest, `next build`. E2E live : 19 tests (auth 7, écrans 12) contre la vraie API. gitleaks : aucune fuite (une fausse clé d'un test e2e, assemblée à l'exécution). Python : voir le rapport final.
- **`test_poller_stops_on_request`** : échec unique sous charge (arrêt attendu en 1 s) ; le délai passe à 20 s (l'arrêt attend la fin du tour en cours), le test reste une vérification d'arrêt.


## Étape 3.6 — Docker : tout ClearSOC en une commande (2026-11-25)

### Tests écrits avant le code
- `tests/deploy/` : `test_compose.py` (compose.yml analysé), `test_images.py` (Dockerfiles, `.dockerignore`, `.gitattributes`, `.gitignore`), `test_edge.py` (nginx), `test_init_env.py` (secrets), `packages/db/tests/test_migrate_main.py` (service `migrate`), et dans le front `tests/security/proxy.test.ts` (HTTPS).
- **Rouge constaté** avant tout fichier de déploiement : compose 1 échec + 55 erreurs, images 25 échecs, edge et init_env en erreur de collecte, `migrate.main` 2 échecs, front 1 échec (HSTS).
- Sous Docker : `test_build_context.py` (marqueur `docker`, contexte réellement reçu par le démon, avec des leurres) et `test_stack.py` (marqueur `stack`, hors suite par défaut : `-m stack`).

### Images
- Bases épinglées par **version exacte ET digest** : `python:3.12.14-slim-bookworm`, `node:22.21.0-alpine3.22`, `nginxinc/nginx-unprivileged:1.28.0-alpine`, `pgvector/pgvector:0.8.1-pg16-bookworm`, `redis:7.4.7-alpine`, `ghcr.io/astral-sh/uv:0.13.6`. Pas de ligne `# syntax=` (elle téléchargerait un frontend depuis Docker Hub à chaque build).
- Python : `uv sync --frozen --no-dev --package clearsoc-api|clearsoc-agents --no-editable` dans `/opt/venv`, image finale sans uv ni sources ni tests. Utilisateur `10001:10001`. L'image de l'API ne contient pas les agents, celle des agents ne contient pas l'API.
- **GeoIP** : étape `geoip` de `apps/agents/Dockerfile`, `python -m scripts.refresh_geoip` pendant la construction (mêmes vérifications : taille, type City, adresse témoin ; 120 Mo constatés). `GEOIP_DATABASE=/app/data/geoip/dbip-city-lite.mmdb`, attribution dans `dbip-city-lite.json`, `/app/NOTICE.md` et un label OCI. Mise à jour : `--build-arg GEOIP_REFRESH=<valeur>` force un nouveau téléchargement. Jamais au démarrage (test).
- **Front** : `output: "standalone"` seulement si `NEXT_OUTPUT=standalone` (Dockerfile) : `next start` (e2e) inchangé. `API_INTERNAL_URL` est un argument de build ET une variable d'exécution (même valeur, testé). Fichiers de l'image possédés par root : l'utilisateur ne peut rien modifier.
- `.dockerignore` : tout refusé (`*`), liste blanche, puis exclusions sensibles **en dernier** (`.env*`, clés, `node_modules`, `.next`, `tests`, `data`, `*.mmdb`, `.git`). Vérifié sur un vrai contexte avec 12 leurres sous des dossiers autorisés : aucun n'arrive au démon.
- `.gitattributes` : `* text=auto eol=lf` existait ; ajout explicite pour `*.sh`, `Dockerfile`, `*.conf`, `compose*.yml`, `.dockerignore`. Aucun CRLF dans les fichiers de conteneur (test).

### Réseau et rôles
- Réseaux : `data` (interne : postgres, redis, migrate, api, agents, api-demo, simulate), `app` (interne : edge, web, api), `public` (edge seul, pour publier le port), `egress` (agents seuls, GitHub et AWS). PostgreSQL et Redis : aucun port publié, réseau interne seulement (testé, puis constaté sous Docker).
- **Un seul port publié** : `127.0.0.1:${CLEARSOC_PORT:-3000}` → edge:8080.
- `migrate` (`python -m clearsoc_db.migrate`, image de l'API) : migrations puis `roles.enable_logins_from_env` (ex-`_main`), ponctuel, **seul** à recevoir `DATABASE_ADMIN_URL` et les mots de passe des rôles. API et agents en dépendent (`service_completed_successfully`).
- Chaque conteneur ne reçoit que ses variables : table `VARIABLE_RECIPIENTS` (nom de la variable) et `SECRET_RECIPIENTS` (secret interpolé, même dans une URL) dans `tests/deploy/deploy_support.py`, vérifiées sur compose.yml ET sur l'environnement réel des conteneurs (`docker inspect`). Jamais `env_file`.
- PostgreSQL : `log_statement=none`, `log_min_duration_statement=-1`, `log_parameter_max_length=0`, `log_parameter_max_length_on_error=0` ; pas de pgaudit (testé hors commentaires). Les réglages du rôle de l'API restent ceux de la migration.
- Redis : mot de passe écrit dans un fichier de configuration en tmpfs (jamais sur la ligne de commande, donc absent de la liste des processus), `noeviction` (la file ne perd rien en silence), AOF, `CONFIG`, `DEBUG`, `FLUSHALL`, `FLUSHDB`, `MODULE` désactivées. Contrôle de santé par `REDISCLI_AUTH`.
- Durcissement de TOUS les conteneurs : `user` uid:gid non nul, `read_only`, `cap_drop: [ALL]`, `no-new-privileges`, `pids_limit`, journaux bornés (10 Mo × 3). Constaté sous Docker : Uid ≠ 0, `CapEff` nul, `NoNewPrivs` 1, rootfs en lecture seule.
- uvicorn : `--no-proxy-headers` (seul `clientip.py` lit `X-Forwarded-For`), `--no-server-header`, `--no-access-log` (le journal d'accès est celui d'edge, qui voit le client).

### Point d'entrée (edge) et adresse du client
- nginx sans privilège : `^/api/v1/ingest/webhook/([0-9A-Za-z-]+)$` → `api:8000`, POST seulement, renvoyé sous forme **canonique** (`/api/v1/ingest/webhook/$1`, jamais l'URI brute ni la query string) ; toute autre écriture de `/api/v1/ingest…` (insensible à la casse) → 404 ; tout le reste → `web:3000`. La regex de refus vient après celle du webhook : un préfixe `^~` l'aurait court-circuitée.
- **Constat (corrige la 3.5)** : Next 16.4.5 ne complète PAS `X-Forwarded-For` lors d'une réécriture. Il **recopie** l'en-tête du client, et n'en pose un (l'adresse de son pair) que s'il est absent (`base-server.js`, `??=` ; `httpxy` sans `xfwd`). Vérifié sous Docker : une requête envoyée directement à Next avec `X-Forwarded-For: 192.0.2.55` a créé `auth:lockout:ip:192.0.2.55` dans l'API. Avec `TRUSTED_PROXY_HOPS=1` derrière Next seul, un client choisirait donc son IP. La phrase de la 3.5 « la réécriture de Next ajoute X-Forwarded-For » est fausse ; `config.env.example` dit maintenant de laisser 0 avec Next seul.
- D'où la règle : edge **remplace** `X-Forwarded-For` par `$remote_addr` sur les deux chemins (jamais `$proxy_add_x_forwarded_for`), et Next n'est joignable que par edge (réseau interne `app`). Les deux chemins ont donc un seul proxy de confiance, et `TRUSTED_PROXY_HOPS=1`. Testé sous Docker : un webhook avec `X-Forwarded-For: 203.0.113.7` et un login avec `198.51.100.9` donnent la même clé (`ratelimit:webhook:ip:<hôte>` = `auth:lockout:ip:<hôte>`). Ce n'est ni une valeur falsifiée, ni l'adresse d'edge ou de web. 35 connexions avec 35 en-têtes différents finissent en 429.
- edge efface aussi `Forwarded` et `X-Real-IP`, et fixe `X-Forwarded-Host`. SSE : `proxy_buffering off`, `proxy_read_timeout 3600s`. Amont résolu dynamiquement (`server … resolve`, DNS de Docker) : un conteneur redémarré peut changer d'adresse. Santé sur `127.0.0.1:8081`, jamais publiée.
- `WEBHOOK_BASE_URL` = `APP_ORIGIN` (le webhook est servi sur la même origine, par edge).

### Secrets
- `scripts/init_env.py` (bibliothèque standard seule, `python scripts/init_env.py`) : 8 secrets (`DB_PASSWORD`, `DB_API_PASSWORD`, `DB_AGENTS_PASSWORD`, `DB_MAINTENANCE_PASSWORD`, `REDIS_PASSWORD`, `JWT_SECRET`, `ENCRYPTION_KEY` Fernet, `CLEARSOC_DEMO_PASSWORD`) dans `.env`, créé en `O_EXCL` (jamais écrasé) et en 0600 hors Windows ; rien n'est affiché. Les mots de passe font 43 caractères (format accepté par `clearsoc_db.roles` et sûr dans une URL). Les clés de signature (CSRF, curseurs) dérivent de `JWT_SECRET`.
- compose.yml : chaque secret est `${NOM:?…}`, sans valeur par défaut. Sans `.env`, Compose refuse de démarrer avec le message « lancez d'abord python scripts/init_env.py ». Aucun secret en clair (test : mots de passe d'URL toujours interpolés, aucune chaîne qui ressemble à une clé). `.env` ignoré par git (vérifié par `git check-ignore`), et gitleaks le détecte s'il est ajouté de force (7 trouvailles sur un `.env` généré).

### Mode démo
- Profil `demo` : `api-demo` (même image, `DEMO_MODE=1`, réseau `data` seul, aucun port, `TRUSTED_PROXY_HOPS=0`) et `simulate` (image des agents, ponctuel, `night --anchor last-night --reset`, `CLEARSOC_API_URL=http://api-demo:8000`, `DATABASE_MAINTENANCE_URL` pour `--reset`). **Pourquoi une API à part** : un profil ne peut pas modifier l'environnement d'un service toujours actif. Le front parle donc toujours à l'API normale, qui n'est jamais en mode démo, et seul le simulateur peut joindre celle qui l'est. Les incidents de démo (`is_demo`) arrivent au navigateur par le journal Redis (SSE) de l'API normale.
- `DEMO_MODE` n'apparaît dans aucun autre service (testé dans compose.yml et dans les conteneurs). Écart à la lettre de etat.md (« `DATABASE_MAINTENANCE_URL` dans le conteneur des agents (`--reset`) ») : les agents l'ont pour la purge, et le simulateur, conteneur à part, l'a pour `--reset`.

### En-têtes et HTTPS
- http local : comportement de la 3.5 inchangé (pas de HSTS, pas d'`upgrade-insecure-requests`). `CLEARSOC_HTTPS=1` (lu à l'exécution par `src/proxy.ts`, seule la valeur exacte `1`) : `Strict-Transport-Security: max-age=31536000; includeSubDomains` sur toutes les réponses du proxy (pages, redirections, API, 404 du webhook) et `upgrade-insecure-requests` dans la CSP. Le TLS lui-même (certificats dans edge) n'est pas fourni.

### Santé, ordre, ressources
- Santé : postgres (`pg_isready`), redis (PING), api et api-demo (`/api/v1/me` → 401 attendu), agents (pulsation, voir plus bas), web (`/login` → 200), edge (`/healthz` local). Ordre : postgres → migrate → api/agents → web → edge. `restart: unless-stopped`, sauf les ponctuels (`"no"`).
- Limites : postgres 512 Mo, redis 192, migrate 192, api 320, agents 384, web 320, edge 48, api-demo 256, simulate 192, soit **2,4 Go en tout, démo comprise** (testé ≤ 3 Go). `shared_buffers=128MB`, `maxmemory 128mb`, uvicorn avec 1 worker.
- Chaque image locale n'est construite que par un service (`api`, `agents`, `web`, `edge`) ; `migrate`, `api-demo` et `simulate` la réutilisent (`pull_policy: never`). Avant, deux constructions parallèles de la même image échouaient (« image already exists »).

### Mesures
- `docker stats`, Docker Desktop 29.1.3 sous Windows, après la démo `night` et le parcours des écrans `/`, `/incidents`, `/sources`, `/map` (test de fumée) : api 103 Mio, api-demo 102, postgres 64, agents 74 (base GeoIP en mémoire projetée), web 49, redis 4, edge 2 : **398 Mio au total** (≈ 300 Mio sans `api-demo`). Limites cumulées : 2,4 Go.
- Images : agents 551 Mo (dont 120 Mo de base GeoIP), api 372 Mo, web 326 Mo, edge 74 Mo.
- Test de fumée complet depuis zéro : 10/10 en 5 min 29 s (simulateur compris). Contexte de construction réel : 1/1.

### Écarts et limites
- Docker Hub a limité les requêtes anonymes (429) pendant l'étape. Les images de base ont été récupérées par `mirror.gcr.io`, par digest, puis étiquetées sous leur nom Docker Hub. Les digests sont ceux de Docker Hub (index multi-architecture, identiques), et un `docker compose build` normal les tire de Docker Hub.
- ~~`agents` n'a pas de contrôle de santé~~ : levée avant le commit (pulsation et chien de garde, ci-dessous).
- Simulateur : environ 4 min 30 pour `night` (661 événements), à cause de la limite du webhook (300 par minute et par IP), que le simulateur respecte sans la contourner.
- edge publie sur `127.0.0.1` seulement ; un accès depuis une autre machine demande de changer le port publié ET `APP_ORIGIN`, et devrait passer par HTTPS.
- Sous Docker Desktop, l'adresse « réelle » du client est celle de la passerelle Docker de l'hôte (par exemple 172.21.0.1) : tous les navigateurs de l'hôte partagent une même limite par IP.
- Les écrans serveur (`lib/api/server.ts`) appellent l'API sans `X-Forwarded-For`. L'API voit alors l'adresse du conteneur web, ce qui est sans effet en lecture : le débit y est par utilisateur.

### Réponses de Maxime et corrections avant le commit (2026-11-25)
- `api-demo` reste une API séparée, telle quelle. La 3.7 vise la stack Docker (ce que les utilisateurs lanceront) ; `e2e/live` reste pour le développement rapide.
- **Contrôle de santé des agents** (`clearsoc_agents/heartbeat.py`, tests écrits avant : `test_heartbeat.py` (rouge constaté : collecte en erreur, module absent) et `test_runner.py::test_every_job_reports_its_work_to_the_heartbeat`) :
  - chaque job déclare ses **phases de travail** (`Heartbeat.working`) : une passe d'un consumer (`Consumer(activity=…)`, clearsoc_queue), un tour du poller, une purge. Une attente entre deux tours n'est pas du travail : un job inactif est sain. Un job au travail depuis plus de **15 min** est bloqué ;
  - job `pulsation` : toutes les 10 s, si aucun job n'est bloqué, il écrit l'heure dans `HEARTBEAT_FILE` (défaut `/tmp/clearsoc-agents.heartbeat`, tmpfs). Sinon il n'écrit rien et journalise le nom du job bloqué ;
  - **chien de garde dans un thread** : sans pulsation depuis 60 s, il termine le processus (code 70). Un thread, parce qu'un appel bloquant fige toute la boucle asyncio (testé avec un `time.sleep` dans la boucle) ;
  - **pourquoi terminer le processus** : Docker (hors Swarm) ne redémarre JAMAIS un conteneur seulement `unhealthy`, il ne relance qu'un processus terminé (`restart: unless-stopped`). Le contrôle de santé (`python -m clearsoc_agents.heartbeat`, fichier de moins de 60 s) rend la panne visible ; c'est le chien de garde qui la corrige ;
  - testé de bout en bout dans le runner : un job qui attend un événement jamais déclenché, à l'intérieur de `working`, provoque l'arrêt du processus (action d'arrêt injectée).
- README, démo : comment se connecter (`demo@clearsoc.example`, mot de passe = `CLEARSOC_DEMO_PASSWORD` du `.env` local, avec la commande pour l'afficher), `localhost` et non `127.0.0.1`, environ 4 min 30 pour `night`.
- La limite « `agents` n'a pas de contrôle de santé » est levée.
- **Image figée sur l'ancien code (corrigé)** : uv réutilise le wheel construit d'un paquet du workspace tant que son `pyproject.toml` ne change pas. Avec le cache monté (`--mount=type=cache`), l'image reconstruite des agents gardait l'ancien runner, sans la pulsation. C'est le nouveau contrôle de santé qui l'a révélé : agents `unhealthy`. La dernière étape `uv sync` (paquets du workspace) se fait maintenant **sans cache** (`--no-cache`, test `test_workspace_code_is_never_taken_from_the_uv_cache`). Les dépendances gardent le cache.
- Test de fumée relancé depuis zéro après ces changements : 10/10 (6 min 11 s), agents `healthy`, 398 Mio.

## Étape 3.7 — Tests de bout en bout, référence visuelle, intégration continue (2026-11-25)

### Carte des attaques vide (défaut trouvé par Maxime sur la stack Docker)
- **Constat** : après `night`, `GET /attacks?period=30d` renvoyait `{"items":[]}` alors que des incidents portent une adresse d'attaquant.
- **Cause** : depuis la 3.4, la source de démo est créée par `POST /sources` (`{service: webhook, name, demo: true}`). Ce corps n'avait **aucun champ région** : `sources.region` restait NULL. `Analyst._record_attack` calcule la cible avec `region_location(source.region)` ; `None` ⇒ `return` silencieux (règle D-16 : « il manque un élément : pas d'attaque, sans erreur »). Avant la 3.4, les sources de démo étaient insérées avec la région du scénario. **La piste « plages RFC 5737 non publiques » était écartée** : `is_mappable_ip(ip, demo=True)` les admet, et la position vient du scénario (`origin_from_event`). Le défaut n'était ni la géolocalisation ni l'adresse, mais la cible.
- **Pourquoi aucun test ne l'avait vu** : les tests de l'Analyst créaient la source par le jeu de données de test (région renseignée) ; ceux du simulateur (3.4) vérifiaient les incidents (2 critiques / 5 à vérifier, titres) mais **jamais `/attacks`** ; le test de fumée Docker (3.6) vérifiait le briefing. Chaque maillon était testé, jamais la chaîne scénario → source de démo → agents → carte.
- **Correctif** (règles inchangées : source de démo = pays et position du scénario ; source réelle = base locale seulement, jamais le `geo` de l'événement ; le pays ne change jamais la sévérité) :
  - `POST /sources` accepte `region` (liste fermée : la table `clearsoc_shared.regions`), **seulement avec `demo: true`** (422 sinon, y compris pour une région inconnue) ; l'API avait déjà le droit d'INSERT sur `sources.region` (0008), pas de migration ;
  - `insert_webhook_source(..., region=)` ; le simulateur envoie la `region` de chaque source du scénario.
- **Tests (écrits avant le code)** : `apps/api/tests/test_simulator_e2e.py::test_night_draws_the_attacks_on_the_map` (rouge constaté : `Counter()` vide ; le test a aussi corrigé ma première déduction, voir ci-dessous) ; `test_demo_sources.py` (région gardée par la source de démo ; refus hors démo, région inconnue ou injectée) ; `tests/deploy/test_stack.py` (mêmes 6 attaques sous Docker) ; e2e Playwright `journey.spec.ts` (API et liste de la carte). **Le test Docker/Playwright n'a pas été montré en échec** : le correctif était déjà dans les images quand il a été écrit ; le rouge a été constaté sur le même pipeline en processus (même API, mêmes agents, même client de simulateur).
- **Nombre d'attaques attendu pour `night` : 6**, déduit du scénario et de R-BRUTEFORCE (plus de 10 échecs en 5 min, une alerte par fenêtre) : 192.0.2.150 (RU) 85 échecs en ~5 min = 1 ; 203.0.113.77 (VN) 412 échecs sur ~9 min = **3** fenêtres (ma première déduction disait 1, corrigée par le test) ; 203.0.113.42 (CN) 150 échecs en 5 min + la connexion réussie (R-BRUTEFORCE-SUCCESS, la seule critique) = 2. Aucune pour 192.0.2.10 (pas de position dans le scénario) ni 198.51.100.23 (exfiltration : pas un type d'attaque de la carte).

### scripts/init_env.py et Windows
- Cause : le `python` du système était un 3.7.9 ; `dict[str, str]` et `X | None` sont évalués à la définition (TypeError avant tout message). Le script vérifie maintenant la version (`MINIMUM_PYTHON = (3, 12)`, = `requires-python`, testé) **juste après les imports de la bibliothèque standard, avant toute définition**, et affiche un message clair (version trouvée, `uv run python scripts/init_env.py`), code 1, sans traceback. Vérifié sur le vrai 3.7.9 de la machine. Le README et les messages de `compose.yml` utilisent `uv run python scripts/init_env.py`.
- README relu pour PowerShell 5.1 : `&&` n'existe pas (la ligne ruff est coupée en deux), `export` est accompagné de `$env:` ; `init_env`, `ruff`, `docker compose config` (avec et sans profil demo) vérifiés dans PowerShell.

### Scénario `hostile`
- Nouveau scénario (`scripts/scenarios/hostile.json`, dans `SCENARIOS`, donc golden et aperçu) : une clé exposée puis utilisée dont TOUS les textes venus des sources sont hostiles (balises script et img, attributs `on*`, `javascript:`, guillemets, entités, `${…}`, `{{…}}`). Les e2e le rejouent dans un **second compte** (`CLEARSOC_DEMO_EMAIL`), donc une autre organisation : le briefing et les compteurs de `night` ne bougent pas.

### Tests de bout en bout (Playwright, `e2e/stack/`)
- **Cible** : la stack Docker (projet `clearsoc-e2e`, port 3391, secrets neufs dans `e2e/.stack/`, ignoré par git). `global-setup` : `down -v`, `up --build --wait`, `night` puis `hostile` ; `global-teardown` : `down -v` (`E2E_KEEP=1` garde, `E2E_REUSE=1` ne rejoue pas la démo : développement seulement).
- **Fichiers** : `visual` (captures bureau et mobile), `journey` (parcours), `security` (hostile, sans session, API 401, webhook 401/403), `mobile`, `behavior` et `console` (repris de l'ancien `e2e/visual`). Ordre par projets : captures, parcours, mobile ; un seul worker.
- **Une connexion par test** (cookie de refresh à rotation : deux contextes qui le partagent se feraient révoquer) ; exception, les captures : une connexion par projet, rejouée dans chaque contexte (limite de 30 connexions par minute et par adresse, ~40 captures ; le jeton d'accès vit 15 min, la série dure 2 min).
- **Le 409 « Déjà fait »** : le second onglet a son flux temps réel coupé (`route.abort`), sinon il suivrait le premier et le bouton serait déjà désactivé : le test serait aléatoire.
- **Constat qui n'en était pas un** : `page.content()` d'un incident contient `AKIAIOSFODNN7EXAMPLE` : c'est le `placeholder` du formulaire d'action (exemple de la documentation AWS). Ni l'API ni le texte affiché ne portent la clé ; le test vérifie ces deux-là.
- **Le « script » hostile** : la valeur hostile figure dans la charge de données de Next (`self.__next_f.push`, `<` échappé), comme texte ; le test refuse tout autre `<script>` qui la contient.
- **Anciens specs `test.fixme` retirés** : `e2e/visual` (captures de la 2.1, numéros 4821…) et `e2e/dev` (hydratation en `next dev`) sont supprimés avec leurs captures. Remplacés par `visual.spec.ts` (référence sur `night`), `behavior.spec.ts` et `console.spec.ts`. L'hydratation n'est plus vérifiée en `next dev` : le build de production signale aussi un écart (erreur React minifiée dans `console.error`) et c'est lui que les utilisateurs reçoivent ; `console.spec.ts` vérifie la console de 8 écrans, avec et sans réduction de mouvement. `npm run dev-checks` n'existe plus. Non vérifié : qu'un écart d'hydratation soit effectivement signalé par ce build (je n'en ai pas provoqué un).

### Référence visuelle
- **Horloge figée** : le navigateur est réglé une minute après le dernier incident détecté (`page.clock.setFixedTime`) : les durées relatives (« il y a 1 min ») sont identiques d'un lancement à l'autre. Les heures d'ingestion (`<time>`) dépendent de l'instant réel du lancement : **masquées**. Les heures des événements du scénario (textes, chronologie) sont comparées.
- **Réserve (heure d'été)** : `night` est ancré sur 23h → 8h heure de Paris ; en heure d'été les heures UTC des textes décalent d'une heure. Références valables en heure d'hiver ; régénérer après relecture sinon.
- Le lien « Aller au contenu » (affiché au focus) flottait sur les captures pleine page : focus retiré et défilement remis en haut avant chaque capture.
- Écrans (bureau et mobile) : connexion, inscription, tableau de bord, incidents, 7 incidents (inc-1000 à inc-1006), incident de clé exposée avec raisonnement déplié, sources, carte, paramètres, veille, terminal, palette de commandes, modale d'ajout de source (AWS) ; drawer (mobile seulement). 39 captures.
- **Stabilité** : 3 exécutions complètes d'affilée (pile remise à zéro, démo rejouée à chaque fois), les captures de la 1re comparées à celles de la 2e et de la 3e : voir le rapport de fin d'étape pour les résultats.

### Intégration continue
- `.github/workflows/ci.yml` : ruff (check et format), mypy strict, suite Python complète (Docker du runner), `tsc`, ESLint, Vitest, gitleaks (historique complet, binaire 8.30.1 vérifié par SHA-256, pas de `gitleaks-action` : licence). Actions épinglées par SHA de commit (checkout 7.0.1, setup-node 7.1.0, setup-uv 10.4.0), `permissions: contents: read`, aucun secret. **Non vérifié sur GitHub** : le workflow n'a jamais tourné (rien n'est poussé) ; les commandes ont été exécutées en local. La stack Docker (`pytest -m stack`) et les e2e restent en local : six images et ≈ 5 min de simulateur à chaque push, trop lourd.

### Aucune attaque perdue en silence (avant le commit de la 3.7)
- **Le défaut était plus large** : `_record_attack` abandonnait toute attaque dont la source n'avait pas de région, sans rien dire. Cela vaut pour **toute source réelle GitHub et tout webhook réel** (elles n'ont jamais de région), pas seulement pour les sources de démo de la 3.4. Constaté par tests rouges (GitHub et webhook réels, avec base locale simulée : `[]`). L'ancien test `test_no_attack_when_something_is_missing` figeait même « sans région » et « région inconnue » comme comportement voulu : retiré, remplacé.
- **La cible n'est plus une condition** : une source sans région (ou à région inconnue) donne une attaque **sans position de cible**. `attacks.target_lon` / `target_lat` deviennent facultatives, ensemble (migration 0014, contrainte `target_coordinates_together` ; les bornes restent contrôlées). L'API renvoie `target.coords: null` (contrat `ApiAttack`, schéma régénéré). Le front dessine un point d'origine sans ligne, sans comète, sans impact ni étiquette de cible, et ne le compte pas parmi les attaques « en train de s'animer ». Le panneau liste l'attaque comme les autres.
- **Une attaque qui ne peut pas être placée se signale** : reste le cas de l'**origine** inconnue (adresse publique mais aucune position : base GeoIP absente, adresse inconnue de la base, scénario sans `geo`). Rien à dessiner, donc pas de ligne en base ; mais `attacks.note_unplaced` écrit un WARNING structuré (`raison`, `type`, `sévérité`, `service`, `total` : valeurs de listes fermées, jamais d'adresse ni de nom) et incrémente `attacks.UNPLACED` (compteur par raison, `no-origin-position`). Ce qui n'est pas une attaque (adresse privée ou RFC 5737 hors démo, simple information, type inconnu) reste un filtre silencieux.
- **Limite** : `UNPLACED` est un compteur du processus des agents (il repart de zéro au redémarrage, la ligne de journal porte le total courant) ; il n'existe pas d'endpoint de métriques côté agents en Phase 1. Sans base GeoIP, chaque attaque réelle laisse donc une ligne WARNING : c'est voulu (le produit fonctionne, mais l'absence de carte se voit).
- **Tests (écrits avant)** : `apps/agents/tests/analyst/test_attacks.py` (démo sans région et région inconnue ; GitHub et webhook réels ; WARNING exact et compteur ; aucun signal pour ce qui n'est pas une attaque), `apps/api/tests/test_overview.py` (coords `null`), `packages/db/tests/test_attack_target.py` (cible absente acceptée, moitié refusée, bornes), `apps/web/tests/attack-map.test.ts` (adaptateur et géométrie).
- **Non couvert** : aucun e2e Playwright d'une attaque sans cible (le seul jeu de démo, `night`, a des régions) ; le rendu canvas du point sans ligne n'est vérifié que par la géométrie, pas par une capture.


## 2026-11-26 — Renommage du module de notifications

`clearsoc_queue/pubsub.py` devient `clearsoc_queue/notifications.py` (et `test_pubsub.py` devient `test_notifications.py`). Le module est un journal Redis plafonné par organisation, plus un canal pub/sub depuis 2.8 C : le nom le dit maintenant. Aucun changement de comportement ; seuls les imports changent.
