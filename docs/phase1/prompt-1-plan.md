# ClearSOC — Phase 1 — Prompt 1/3 : Lecture et plan

Tu vas construire le backend de ClearSOC en trois prompts successifs. Celui-ci est le premier : **tu ne codes rien**. Tu lis, tu comprends, tu planifies, et tu me signales tout ce qui cloche.

## 1. Lis, dans cet ordre

1. `CLAUDE.md` — règles produit, identité visuelle, politique de commits
2. `spec.md` — spécification du front (types, écrans, API proposée, points de branchement)
3. `skills/clearsoc-design-system.md` — design system
4. `docs/phase1/phase1-spec.md` — **la spécification de référence de la Phase 1**. C'est elle qui fait foi.
5. Le code du front dans `apps/web/` : au minimum `lib/demo/` (en particulier les textes des incidents dans `lib/demo/incidents/`), les `page.tsx`, `IncidentHeader.tsx`, `Playbook.tsx`, `AiSummary`, `AddSourceModal`, `ServiceLogo`, `CommandPalette.tsx`, `next.config.mjs`.

## 2. Produis le plan

Écris `docs/phase1/plan.md`, puis présente-le-moi. Il doit contenir :

- **L'arborescence cible** du monorepo (dossiers et fichiers principaux), et ce qui vit où.
- **Le découpage en étapes** des prompts 2 et 3, tels que décrits ci-dessous, avec pour chaque étape : ce qui sera produit, comment je pourrai le tester, et les dépendances avec les autres étapes.
  - Prompt 2 (cœur) : vulnérabilités npm, outillage, base de données et isolation, schéma OCSF et file Redis, socle des connecteurs et webhook, agents, `LLMProvider` et templates, API.
  - Prompt 3 (intégration) : connecteurs GitHub et AWS, géolocalisation, simulateur, branchement du front, Docker, test de bout en bout, provider Gemini.
- **Les choix techniques** que la spec laisse ouverts (bibliothèques, SSE ou WebSocket, gestion des migrations, outil de tests, structure des packages Python partagés entre `api` et `agents`), avec une ligne de justification chacun.
- **Le modèle de menace en une page** : les surfaces d'attaque (webhook, auth, API, données de logs hostiles, secrets, conteneurs) et la parade prévue pour chacune.
- **Le plan de tests** : ce qui sera testé à chaque étape, en particulier sécurité, isolation entre organisations et qualité des templates.

## 3. Signale ce qui cloche

Dans une section dédiée du plan, liste :
- les **incohérences** entre `spec.md`, le code du front et `phase1-spec.md` (types, noms de champs, comportements) ;
- les **ambiguïtés** qui demandent une décision de ma part, chacune avec ta recommandation ;
- les **risques** (techniques, sécurité, délais) ;
- tout point de la section 13 de la spec (« préparer la suite ») que ton architecture rendrait difficile à ajouter plus tard.

Sois exigeant : je préfère dix questions maintenant qu'une refonte plus tard.

## Règles

- **Aucun code, aucun fichier en dehors de `docs/phase1/plan.md`.**
- Explique tes choix de façon claire et pédagogique.
- Commits : uniquement quand je le demande, au nom de Maxime, sans aucune mention de Claude (ni co-auteur, ni message, ni nulle part).
- Quand le plan est prêt, arrête-toi et attends mon retour.
