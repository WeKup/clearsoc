# ClearSOC — Phase 1 — Prompt 3/3 : Intégration

Le cœur est construit et testé. Tu branches maintenant les vraies sources, le simulateur et le front, puis tu empaquettes le tout dans Docker. À la fin, `docker compose up` doit donner le produit complet, alimenté par le vrai pipeline.

## Avant de commencer

Relis `docs/phase1/phase1-spec.md` (la référence), `docs/phase1/plan.md` (le plan et l'état d'avancement) et `docs/phase1/decisions.md`. Parcours le code produit au prompt 2 : tu réutilises ses interfaces, tu ne les réécris pas. Si une interface ne convient pas, dis-le avant de la modifier.

## Étapes

Fais-les dans l'ordre. **Arrête-toi à la fin de chacune** : explique ce que tu as fait et comment le code fonctionne, donne les commandes pour le tester, puis attends mon feu vert.

**3.1 — Connecteurs GitHub et AWS** (spec section 4)
- `github.py` (journal d'audit, Dependabot, secret scanning) et `aws.py` (GuardDuty via boto3), sur le socle `BaseConnector` existant : `REQUIRED_PERMISSIONS` précises et justifiées, `validate_permissions`, `poll`, `backfill` sur l'historique disponible, `normalize` vers OCSF.
- Tests avec des réponses d'API enregistrées (aucun appel réseau réel dans les tests).
- `docs/connector-template.md` : le gabarit pour ajouter un connecteur, rédigé à partir de ce que tu viens de faire.

**3.2 — Géolocalisation** (spec section 9)
- Résolution IP vers coordonnées et pays avec MaxMind GeoLite2 en local, alimentation de la table `attacks`. Si la base GeoLite2 n'est pas présente, le produit fonctionne quand même (attaque sans position, signalée dans les logs).

**3.3 — Simulateur** (spec section 10)
- `scripts/seed_demo.py`, qui publie les scénarios définis au prompt 2 dans le vrai pipeline, avec les options `--scenario`, `--seed`, `--speed`, `--reset`.
- Vérifie que `python -m scripts.preview_texts` et le simulateur produisent les mêmes textes.

**3.4 — Brancher le front** (spec section 8)
- Page `/login` et `middleware.ts`, client `lib/api.ts` basé sur les cookies, réécriture `/api/v1` dans `next.config.mjs`.
- Remplacement des mocks fichier par fichier selon la spec, rendu dynamique de `/incidents/[id]`, suppression de `DEMO_NOW`.
- Les deux seules exceptions autorisées sur les composants : la table de configuration unique des services (avec `webhook`) et le libellé conditionnel « Résumé IA » / « Résumé ».
- **Respect strict du design system** : le front doit être visuellement identique à avant. Compare chaque écran avec le scénario `night` du simulateur.
- `npm run typecheck` et `npm run build` doivent passer.

**3.5 — Docker** (spec sections 7 et 12)
- Dockerfiles (utilisateur non-root, images slim), `docker-compose.yml` conforme à la spec (aucun port Postgres ou Redis publié, Redis avec mot de passe, ports locaux uniquement), `config/config.env.example` complet avec des valeurs factices.
- README : installation, lancement, simulateur, et la consommation mémoire mesurée avec `docker stats`.

**3.6 — Test de bout en bout**
- Depuis un clone propre : `docker compose up`, création d'un compte, `seed_demo --scenario night`, puis parcours de chaque écran. Fais de même avec `--scenario quiet` (l'UI doit afficher « Nuit calme »).
- Vérifie qu'un second compte, dans une autre organisation, ne voit rien du premier.
- Donne-moi la checklist de ce test pour que je le refasse moi-même.

**3.7 — Provider Gemini (démo uniquement)** (spec section 3 bis)
- Implémente `gemini.py` avec tous les garde-fous : données délimitées, sortie validée par schéma, aucun outil, masquage puis réinjection, circuit breaker, et usage limité aux sources `is_demo` tant que `GEMINI_TIER=free`.
- Modèle via `GEMINI_MODEL`, vérifié dans la documentation officielle.
- Tests : sortie invalide, quota dépassé (429), tentative d'injection présente dans un log de démo. Dans tous les cas, l'incident reste correct avec le texte template.
- Sans clé, rien ne change.

## Fin de la Phase 1

Mets à jour `docs/phase1/plan.md` avec le bilan : ce qui est livré, les écarts (aussi dans `docs/phase1/decisions.md`), la dette technique connue, et ce que tu recommandes de traiter en premier en Phase 2.

## Règles

- Réutilise le code du prompt 2, ne le réécris pas sans me prévenir.
- Ne modifie pas les composants du front au-delà des deux exceptions prévues.
- Explications claires et pédagogiques à chaque étape.
- Commits : uniquement quand je le demande, au nom de Maxime, sans aucune mention de Claude (ni co-auteur, ni message, ni nulle part).
- Si tu dois t'écarter de la spec, dis-le avant et note-le dans `docs/phase1/decisions.md`.
