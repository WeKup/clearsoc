# ClearSOC — Phase 2 — Décisions

Ce fichier note les décisions validées et les écarts par rapport à `docs/phase2/plan.md`. En cas de conflit, il l'emporte sur le plan.
Toute nouvelle décision y est ajoutée avec sa date. Les décisions de la Phase 1 (`docs/phase1/decisions.md`) restent valables sauf mention contraire ici.

## Validation du plan — 2026-11-26

Plan `docs/phase2/plan.md` relu par Maxime. Recommandations **acceptées telles quelles** : D2-1, D2-4 à D2-10, D2-13 à D2-22, D2-25. **Modifiées** : D2-2, D2-3, D2-11, D2-23, D2-24, D2-26. **Non citée** : D2-12 (recommandation appliquée provisoirement, à confirmer avant l'étape 4.6).

Statuts : **Adoptée** (recommandation acceptée), **Modifiée** (adoptée avec les changements de Maxime), **Repoussée** (Phase 3), **À confirmer**.

| # | Sujet | Statut | Décision finale |
|---|---|---|---|
| D2-1 | Numérotation | Adoptée | Prompts 4, 5, 6 ; étapes 4.1… ; `docs/phase2/decisions.md` et `docs/phase2/etat.md` comme en Phase 1 |
| D2-2 | Périmètre de la Phase 2 | **Modifiée** | Tout le périmètre candidat **sauf** la similarité pgvector, le bouton « Départ de X » **et AssumeRole** (Phase 3). **Point d'étape obligatoire à la fin du prompt 4** (étape 4.8) : rapport de bilan (temps passé, ce qui a marché, risques) avant de commencer le prompt 5 |
| D2-3 | Comment GitHub joint le webhook | **Modifiée** | Runner auto-hébergé **dans un conteneur Linux jetable** (jamais directement sur la machine Windows), réservé au **dépôt de test privé**, **éphémère** (un job puis détruit), **sans accès aux secrets de ClearSOC**. **Aucun tunnel** qui exposerait l'interface à Internet. Procédure et risques documentés (plan, section 2.4 ; `integrations/github-action/RUNNER.md` à l'étape 4.4) |
| D2-4 | Format de réception de l'Action | Adoptée | Nouveau service `github_action`, schéma de rapport ClearSOC versionné (`v1`), traduit en OCSF côté serveur |
| D2-5 | Ce que l'Action envoie d'un secret trouvé | Adoptée | Jamais la valeur : masque 4 + 4, type, fichier, commit ; pour une clé AWS, l'identifiant de clé (empreinte calculée côté serveur). Un jeton non-AWS ne se corrèle pas à son usage : accepté |
| D2-6 | Où vit l'Action | Adoptée | `integrations/github-action/` dans le monorepo ; dépôt public séparé à la publication |
| D2-7 | Scanners | Adoptée | gitleaks + OSV-Scanner en 4.4 ; scanner IaC (binaire vérifié par SHA-256) seulement si 4.4 tient dans sa taille |
| D2-8 | Définition du silence | Adoptée | Sources interrogées : aucune synchronisation réussie depuis 2 h (warning) ; sources qui poussent : cadence attendue (Action : 2 × la planification ; webhook : facultatif, désactivé par défaut). Critique seulement combiné avec `R-LOGGING-DISABLED` |
| D2-9 | Règle de coupure des journaux | Adoptée | `R-LOGGING-DISABLED` critique, sur les événements CloudTrail déjà lus |
| D2-10 | Santé des agents | Adoptée | Table globale `agent_heartbeats` sans donnée de client (exception documentée et testée à « RLS partout ») ; compteur des attaques non placées par organisation et par jour |
| D2-11 | Pièges en Phase 2 | **Modifiée** | AWS seulement, clé créée par le client sans aucun droit, ClearSOC ne reçoit que l'identifiant, `LookupEvents` par `AccessKeyId` dans toutes les régions, propriétaire seulement. **Ajout** : limite explicite au modèle de menace : un attaquant averti peut tester une clé par des appels qu'AWS ne journalise pas dans CloudTrail ; la détection n'est pas infaillible. **Aucun texte produit ni la page Pièges ne promettent « 100 % »** (test sur une liste fermée de formulations interdites) |
| D2-12 | Fréquence de lecture des pièges | **À confirmer** | Recommandation appliquée provisoirement : toutes les 5 min, toutes les régions de `AWS_REGIONS`, dans la limite de débit de `LookupEvents`, à mesurer en `live_aws_canary`. À confirmer par Maxime avant 4.6 |
| D2-13 | Une vulnérabilité est-elle un incident ? | Adoptée | Seulement si elle compte (P1, P2) ; les autres dans l'inventaire, sans notification. Changement du comportement de la Phase 1 assumé |
| D2-14 | Sévérité KEV et nom des règles | Adoptée | KEV + runtime = warning P1 ; critique seulement combiné avec exposition ou attaque sur la même ressource ; `R-VULN-CRITICAL` renommée `R-VULN-CVSS9` (golden relus) |
| D2-15 | CVE ↔ incident sur la même ressource | Adoptée | Lien (`incident_links`), pas fusion ; fenêtre de 30 jours sur `resource.uid` |
| D2-16 | Garde-fous de « C'est normal » | Adoptée | Portée règle + ressource + empreinte d'acteur ; règles critiques interdites ; expiration 7 jours (30 au plus) ; alerte gardée et corrélée ; propriétaire seulement |
| D2-17 | Facture anormale | Adoptée | Région jamais utilisée (gratuit) par défaut ; `EstimatedCharges` en option désactivée ; Cost Explorer exclu |
| D2-18 | CloudTrail multi-région | Adoptée | Étape 5.4, toutes les régions activées, écritures seulement ; un droit IAM de plus pour énumérer les régions |
| D2-19 | Matrice des rôles | Adoptée | Propriétaire : sources, invitations, rôles, pièges, exceptions, export de l'inventaire. Membre : incidents et lecture du reste. Le dernier propriétaire ne peut ni partir ni être rétrogradé |
| D2-20 | E-mail | Adoptée | SMTP facultatif fourni par l'opérateur ; Mailpit en développement et en démo ; aucun fournisseur payant |
| D2-21 | Vérification d'e-mail | Adoptée | Exigée seulement si le SMTP est configuré (accepter une invitation, recevoir des notifications) ; comptes existants marqués non vérifiés, avec un bandeau |
| D2-22 | Ancrage externe | Adoptée | Ancrage horaire signé (clé hors base, conteneur agents), en base + fichier en ajout seulement + copie au propriétaire ; RFC 3161 en option désactivée ; chaînage de `organization_activity` ; `auth_events` en Phase 3 |
| D2-23 | Notifications sortantes | **Modifiée** | E-mail des incidents critiques (et silence, pièges) dès 4.2 si le SMTP est configuré ; Slack en Phase 3. **Contenu minimal** : titre de l'incident, sévérité, lien vers ClearSOC. **Jamais de détail sensible** : pas d'IP, pas de masque de clé, pas de nom de ressource. **Test** qui vérifie le contenu des e-mails reçus par Mailpit |
| D2-24 | AssumeRole | **Repoussée** | Phase 3 : il suppose un hébergement (une identité AWS de ClearSOC). Étape 6.5 retirée, prompt 6 renuméroté ; ajouté au plan, section 2.3 |
| D2-25 | Faire évoluer `night` | Adoptée | Une seule fois en 5.7 (liens et vulnérabilités), captures régénérées après relecture ; les autres fonctions ont leurs propres scénarios |
| D2-26 | Prérequis GitHub | **Modifiée** | La CI a déjà tourné sur GitHub, verte du premier coup (3 jobs, 6 min 51 s, constaté par Maxime) : prérequis levé. **Reste** : confirmer `live_github` (jetons fins sur les endpoints d'organisation) avant 6.1 |

## Précisions apportées en appliquant les décisions (2026-11-26)

- **D2-23, titre de l'e-mail.** Le titre rédigé d'un incident (`incidents.title`) contient souvent le lieu, par exemple le dépôt (`apps/agents/clearsoc_agents/llm/templates/exposed_secret.py`, partie `where` du titre). Le reprendre tel quel enfreindrait « pas de nom de ressource ». L'e-mail (objet et corps) prend donc un **titre générique** pris dans une liste fermée selon le type de gabarit (« Secret exposé », « Piège utilisé », « Source silencieuse »…), plus le numéro `inc-NNNN` et le lien. Le test Mailpit refuse toute valeur du scénario (IP, masque, ressource, dépôt, compte, acteur) dans l'objet, le texte, le HTML et les en-têtes. **À valider par Maxime à l'étape 4.2** si un titre plus parlant est souhaité.
- **D2-24 et le plan.** L'analyse d'AssumeRole (identité de l'opérateur, `ExternalId` dans une colonne non secrète) reste dans le plan (1.8 e et 3.3), marquée Phase 3. La migration prévue `sources.aws_external_id` est retirée de la section 5.
- **D2-2, point d'étape.** Ajouté comme étape **4.8** : `docs/phase2/bilan-prompt-4.md`, puis réponse de Maxime notée ici avant le prompt 5.
