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
| D-6 | `users.timezone` (défaut `Europe/Paris`). La fenêtre court de 23h à 8h, heure locale, de la dernière nuit. Les compteurs portent sur les incidents détectés pendant la fenêtre. `safeSources` = sources online/syncing sans incident critique ni warning pendant la fenêtre. |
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
| D-22 | Purge du journal possible uniquement avec le rôle Postgres `clearsoc_maintenance` (reset démo, suppression d'organisation). |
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

## Ajouts de tests

- **2.5** : le test d'équivalence de temps entre les réponses 401 du webhook est marqué `@pytest.mark.timing` et exclu de la suite par défaut (`-m "not timing"`), pour éviter les échecs aléatoires. On le lance avec `uv run pytest -m timing`.
- **2.1 / 3.5** : captures visuelles de référence avec Playwright (viewport fixe, données de démo, animations neutralisées), comparées automatiquement.
