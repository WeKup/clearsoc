# ClearSOC — Phase 2 — État (à lire à la place du plan)

> Mis à jour le 2026-11-26 : **plan validé, aucune étape commencée**. Détails et preuves : `decisions.md` (qui l'emporte sur le plan). Plan : `plan.md`. La Phase 1 reste décrite dans `docs/phase1/etat.md` et `docs/architecture.md`.

## Où on en est

- Plan de la Phase 2 écrit et relu ; décisions D2-1 à D2-26 tranchées (`decisions.md`), sauf **D2-12** (fréquence de lecture des pièges), à confirmer avant 4.6.
- Aucun code, aucune migration de Phase 2. Dernière migration : 0014. Suite de la Phase 1 : 2 260 tests Python verts, 164 front, e2e stack 78.
- CI GitHub : a tourné, verte (3 jobs, 6 min 51 s).
- **Prochaine étape : 4.1** (rôles propriétaire/membre, backoff remis à zéro, santé des agents, attaques non placées par organisation). Non commencée.

## Ordre des étapes

- **Prompt 4 — Combler les angles morts** : 4.1 socle (rôles, backoff, santé) · 4.2 e-mail facultatif, invitations, vérification, notifications critiques · 4.3 réception des rapports CI · 4.4 Action GitHub et runner de test · 4.5 silence et coupure de logs · 4.6 pièges AWS · 4.7 démo, e2e, docs · **4.8 point d'étape obligatoire** (bilan, validation de Maxime avant le prompt 5).
- **Prompt 5 — Prioriser** : 5.1 règles combinées et liens · 5.2 vulnérabilités qui comptent · 5.3 « C'est normal » · 5.4 CloudTrail multi-région · 5.5 facture anormale · 5.6 couverture · 5.7 démo, e2e, docs (`night` évolue une fois).
- **Prompt 6 — Accès et preuves** : 6.1 inventaire des identifiants · 6.2 clé dormante · 6.3 hygiène hebdomadaire · 6.4 ancrage externe du journal · 6.5 démo, e2e, docs, bilan.
- **Phase 3** : AssumeRole, similarité pgvector, « Départ de X », préavis et budget de réveils, Slack, OIDC de l'Action, pièges GitHub/URL/DNS, Cost Explorer, hébergement (`plan.md`, section 2.3).

## Décisions qui comptent pour la suite

- Toute règle reste déterministe, le pays n'entre jamais (`test_country_never_decides.py` étendu à chaque nouveau module de règles).
- **Rôles** (D2-19) : toute nouvelle route figure dans la matrice d'autorisation (test à créer en 4.1, qui échoue sinon), en plus de `test_idor.py`, du contrat et de `test_journal_transactions.py`.
- **Action** (D2-4, D2-5) : service `github_action`, schéma `v1` ; aucun secret ne quitte le runner en clair ; un rapport ne fait qu'ajouter, jamais fermer ni supprimer.
- **Runner de test** (D2-3) : conteneur Linux jetable, éphémère, dépôt privé seulement, aucun secret de ClearSOC, aucun tunnel.
- **Pièges** (D2-11) : jamais « 100 % » dans un texte ou une page ; la détection dépend de ce qu'AWS journalise.
- **E-mails** (D2-23) : sévérité, titre générique, lien ; rien d'autre (testé sur Mailpit).
- **`night` est figé** jusqu'à 5.7 (D2-25) ; chaque fonction a son scénario.

## Points à vérifier

- D2-12 à confirmer avant 4.6.
- `live_github` (jetons fins sur les endpoints d'organisation) avant 6.1.
- Coût d'`EstimatedCharges` (CloudWatch) et prix de Cost Explorer à revérifier dans la documentation AWS avant 5.5.
- Titre générique des e-mails à valider à l'étape 4.2 (`decisions.md`, précisions).
