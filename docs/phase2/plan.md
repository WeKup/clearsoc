# ClearSOC — Phase 2 — Plan

> Rédigé le 2026-11-26, à partir de `docs/phase1/etat.md`, `docs/architecture.md`, `docs/phase2-backlog.md` et des limites de `docs/phase1/decisions.md`. Le code n'a été ouvert que pour vérifier un point dont une décision dépend (cités avec leur fichier).
> Décisions D2-1 à D2-26 tranchées par Maxime le 2026-11-26 (sauf D2-12, à confirmer avant 4.6) : statut final dans `docs/phase2/decisions.md` (qui l'emporte sur ce plan), état dans `docs/phase2/etat.md`. Ce plan est à jour de ces décisions.

## 0. Règles permanentes (inchangées)

- Commits seulement sur demande explicite, identité git de Maxime (WeKup), aucune mention d'outil d'IA, aucun trailer.
- **0 € par défaut** : aucune API payante obligatoire. Tout service payant est une option désactivée par défaut.
- Aucune commande système construite à partir d'une entrée utilisateur.
- **Tests de sécurité écrits avant le code**, rouge constaté et noté dans `docs/phase2/decisions.md`.
- La sévérité vient **toujours** de règles déterministes ; le **pays n'est jamais un critère** (le test `test_country_never_decides.py` est étendu à chaque nouveau module de règles).
- Contrat de la Phase 1 conservé : une seule porte (`ingest()`), RLS forcée, un rôle SQL par processus, journal dans la transaction, IDOR → 404, contrat `types.ts` → `api-schema.json`.

Tailles relatives : **S** = une demi-étape, **M** = une étape (ordre de grandeur de 3.3 ou 3.4), **L** = plus d'une étape (ordre de grandeur de 3.1 ou 3.2).

---

## 1. Les éléments, un par un

### 1.1 Action GitHub ClearSOC — L

**Ce qu'elle apporte.** Le secret scanning et l'analyse de dépendances sur les dépôts **privés**, sans GitHub Secret Protection (payant, D-12). Le connecteur 3.1 dit aujourd'hui « indisponible avec votre offre » : l'Action remplit ce trou, chez le client, gratuitement.

**Ce qu'elle coûte.** L : deux moitiés distinctes.
- **Côté client** (l'Action) : une action composite (pas de JavaScript, pas d'image Docker à publier) qui télécharge des binaires épinglés par version **et** SHA-256 (comme gitleaks dans `.github/workflows/ci.yml`), lance les scanners, réduit leurs sorties à un rapport ClearSOC, signe et envoie.
- **Côté serveur** (la réception) : un nouveau type de source, un schéma de rapport versionné, la traduction en OCSF.

**Point vérifié qui change la conception.** Un webhook réel ne garde aujourd'hui que quatre champs par `field_mapping` (`packages/connectors/clearsoc_connectors/webhook.py`, `normalize_webhook` : heure, sévérité, IP, message). Un rapport passé par là perdrait `finding.types = secret-exposed`, la CVE, le paquet, le fichier : aucune règle ne jouerait. Le corps OCSF complet n'est accepté que pour une source de démo (`parse_ocsf`). Il faut donc **un service à part** (D2-4).

**Dépendances.** Une URL de webhook **joignable depuis GitHub** (aujourd'hui edge n'écoute que sur `127.0.0.1`, D2-3) ; un premier push du dépôt pour avoir un vrai GitHub où tester (la CI n'a jamais tourné) ; rôles propriétaire/membre (qui crée la source).

**Où elle se branche.**
| Partie | Emplacement |
|---|---|
| Code de l'Action | `integrations/github-action/` (`action.yml`, script de réduction en Python standard, sans dépendance), D2-6 |
| Schéma du rapport | `packages/shared/clearsoc_shared/ci_report.py` (modèle strict borné) + `integrations/github-action/report.schema.json` généré, partagé par les deux côtés |
| Type de source | `Service.GITHUB_ACTION` (`packages/shared/clearsoc_shared/enums.py`), contrainte `enum_check` de `sources` (migration) |
| Création | `routers/sources.py` (`POST /sources {service: "github_action"}` → secret affiché une fois, comme D-14), réutilise `generate_webhook_secret` |
| Réception | `routers/webhook.py` (`WebhookReceiver`, inchangé jusqu'au JSON strict), puis aiguillage par service vers `clearsoc_connectors/ci_report.py` (`normalize_ci_report`) au lieu de `normalize_webhook` |
| Empreintes | `credential_guard.protect_payload` + `webhook_protect_credential` (déjà là), appliqués à l'identifiant de clé seulement (D2-5) |
| Front | `components/sources/` : formulaire « Action GitHub », extrait de workflow à copier |

**Contenu de la première version** : gitleaks (secrets), OSV-Scanner (dépendances). Scanner IaC en option de la même étape si le temps le permet (D2-7). Les vérifications externes TLS/DNS/en-têtes partent en Phase 3 (section 2.3).

### 1.2 Source silencieuse, attaques non placées, santé des agents — M

**Ce qu'elle apporte.** « Un attaquant coupe les logs et personne ne le voit » : une source qui se tait devient un incident. En plus : savoir si les agents tournent, et combien d'attaques n'ont pas pu être placées sur la carte.

**Point vérifié qui change la conception.** Le silence ne peut **pas** être « aucun événement depuis X » pour toutes les sources :
- GitHub : Dependabot peut ne rien signaler pendant des semaines, c'est normal ;
- AWS : le connecteur ne lit que les écritures CloudTrail (`ReadOnly=false`) ; un petit compte calme n'en produit pas pendant des jours.

D'où deux mesures distinctes (D2-8) :
1. **Source interrogée** (GitHub, AWS) : silence = **aucune synchronisation réussie** depuis X (`last_sync_at`, déjà là). C'est la panne ou la révocation des droits.
2. **Source qui pousse** (Action, webhook) : silence = **aucun événement reçu** depuis une cadence attendue (Action : déduite de sa planification ; webhook : réglage facultatif, désactivé par défaut). Calculé sur `raw_events.received_at` (rétention 7 jours suffisante : au-delà, « aucune ligne » = silence).

Et un complément plus fort que le silence : **R-LOGGING-DISABLED**, sur les événements CloudTrail déjà lus (`StopLogging`, `DeleteTrail`, `UpdateTrail`, `PutEventSelectors`, `DeleteDetector` et désactivation GuardDuty) (D2-9). Couper les logs **laisse une trace** avant le silence.

**Où elle se branche.**
| Partie | Emplacement |
|---|---|
| Job de veille | nouveau job `watch` dans `apps/agents/clearsoc_agents/runner.py`, avec `activity=heartbeat.activity("watch")` (sinon non surveillé) |
| Production de l'alerte | événement interne `finding.types = ["source-silent"]` **par `ingest()`**, attribué à la source silencieuse : Triage, règles, Analyst inchangés (le test d'architecture « seul `ingest()` écrit `raw_events` » reste vrai) |
| Règles | `R-SOURCE-SILENT` (warning), `R-LOGGING-DISABLED` (critique) dans `apps/agents/clearsoc_agents/rules.py` |
| Attaques non placées | `attacks.note_unplaced` écrit aussi une ligne par organisation et par jour (table `attack_placement_stats`) : le compteur survit au redémarrage |
| Santé des agents | table `agent_heartbeats` (sans donnée de client, D2-10) écrite par le job `pulsation`, lue par `GET /health/agents` |
| Front | page Sources (état « silencieuse depuis … »), bandeau « agents arrêtés depuis … », compteur d'attaques non placées sous la carte |

### 1.3 Vulnérabilités qui comptent — L

**Ce qu'elle apporte.** « 300 alertes Dependabot réduites à 3 » : priorité selon le catalogue KEV, l'usage en production et l'exposition, et lien avec un incident sur la même ressource (bastion-prod-01 : CVE-2024-6387 + brute force réussi).

**Points vérifiés.**
- Le connecteur GitHub **lit déjà** `dependency.scope` (runtime / development) dans `raw_record` (`github.py`), mais ne le recopie pas dans l'OCSF : il faut un champ OCSF (`finding.package.scope`), borné.
- Aujourd'hui **chaque vulnérabilité ouverte peut devenir un incident warning** (R-VULN-HIGH, R-VULN-CRITICAL, qui est warning malgré son nom) et compte dans « alertes à checker » du widget du matin. Avec 300 alertes Dependabot au backfill, le feed et le widget sont noyés : c'est exactement la douleur relevée.
- La CVE de bastion-prod-01 du scénario `night` vient d'un « Inspector finding » (`scripts/scenarios/night.json`) : **Amazon Inspector n'est pas un connecteur** (et c'est un service payant). Sur de vraies données, une CVE de dépôt (Dependabot, Action) et une attaque sur une instance EC2 (GuardDuty) **ne portent jamais la même ressource**. Le lien CVE ↔ incident n'est donc démontrable que par webhook ou en démo, tant qu'il n'existe pas d'inventaire des machines (voir section 6).

**Conception proposée (D2-13 à D2-15).**
- Une table **inventaire** `vulnerabilities` (une ligne par organisation, ressource, paquet, CVE ou GHSA), alimentée par l'Analyst à partir des alertes de vulnérabilité, avec état (ouverte, corrigée, ignorée), portée, KEV, exposition, dernière vue.
- Une vulnérabilité **ne devient un incident que si elle compte** (règles déterministes ci-dessous). Les autres vivent dans la page Vulnérabilités, sans notification.
- Niveaux de priorité, déterministes, sans pays :
  - **P1** : KEV **et** (portée runtime ou inconnue) ;
  - **P2** : CVSS ≥ 9 et runtime ; ou KEV et dev ;
  - **P3** : CVSS ≥ 7 ;
  - **P4** : le reste.
- **Sévérité** : P1 = incident warning ; P1 **et** ressource exposée ou attaquée (règle combinée, 1.9) = **critique**. P2 = incident warning. P3, P4 = inventaire seulement.
- **Lien même ressource** : table `incident_links` (incident A, incident B, raison `same-resource`), fenêtre de 30 jours sur `resource.uid`, **lien et non fusion** (D-28 et la fenêtre de 15 min de la corrélation restent intacts).

**Où elle se branche.** `apps/agents/clearsoc_agents/rules.py` (règles), `analyst.py` (inventaire, liens), `llm/` (catalogue KEV déjà chargé), `packages/shared/clearsoc_shared/ocsf.py` (scope), `github.py` (scope recopié), `ci_report.py` (OSV-Scanner fournit le fichier de verrouillage), nouveau `routers/vulnerabilities.py`, page `app/(app)/vulnerabilities`.

### 1.4 Pièges (canary tokens) — M

**Ce qu'ils apportent.** Zéro faux positif : une fausse clé que personne ne doit utiliser. Si elle sert, c'est qu'elle a fuité.

**Point vérifié qui change la conception.** Le modèle de canarytokens.org repose sur un compte AWS de l'éditeur qui surveille ses propres logs. ClearSOC n'a pas de compte AWS (déploiement local), et sa politique IAM est en **lecture seule** (`docs/aws-iam-policy.json` : GuardDuty en lecture, `cloudtrail:LookupEvents`). Proposition (D2-11) :
- le **client crée lui-même** un utilisateur IAM sans aucun droit (politique « tout refuser » fournie), et une clé ;
- il donne à ClearSOC **l'identifiant de clé seulement** (jamais le secret, qu'il plante où il veut) ;
- ClearSOC interroge `LookupEvents` avec l'attribut **`AccessKeyId`** (lectures **et** écritures, refus compris) dans toutes les régions, pour chaque piège. Aucun droit IAM nouveau.

Un piège GitHub (faux jeton) n'est pas détectable sans le journal d'audit (Enterprise) : Phase 3. Un piège par URL ou DNS exige une adresse publique : Phase 3.

**Délai réel.** CloudTrail livre ses événements en **plusieurs minutes** (souvent 5, jusqu'à 15). Le « voir l'alerte en 30 secondes » du backlog n'est vrai qu'avec le simulateur (section 6).

**Où ils se branchent.** Table `canaries`, `routers/canaries.py` (propriétaire seulement), lecture dans le connecteur AWS (`aws.py`, flux `canary` à part, régions de `AWS_REGIONS`), règles `R-CANARY-USED` (critique) et `R-CANARY-TAMPERED` (critique : `DeleteAccessKey`, `UpdateAccessKey`, `DeleteUser` sur l'utilisateur piège, déjà visibles dans les écritures CloudTrail), page `app/(app)/canaries`, scénario `canary`.

### 1.5 Accès et départs — L

**Ce qu'elle apporte.** Qui a accès à quoi et depuis quand ; les clés dormantes qui se réveillent ; une liste d'hygiène hebdomadaire. Et, dans ClearSOC même, la distinction propriétaire / membre.

**Quatre morceaux, de coûts différents.**
1. **Rôles propriétaire / membre — S.** `MemberRole.OWNER` / `MEMBER` existent déjà (`memberships.role`), mais rien ne les lit : tout membre peut aujourd'hui faire tourner un secret (limite de 2.8 B). Matrice d'autorisation dans `deps.py` (`OwnerPrincipal`), D2-19.
2. **Inventaire durable des identifiants — L.** Table `credential_inventory` (empreinte, masque, fournisseur, titulaire, création, moyen de création, dernier usage, rotation), **hors rétention des événements bruts**. Alimentée par : les événements déjà lus (`CreateAccessKey`, `DeleteAccessKey`, usages) et une lecture IAM (`ListUsers`, `ListAccessKeys`, `GetAccessKeyLastUsed` : **trois droits IAM de plus**, en lecture) ; côté GitHub, membres et collaborateurs extérieurs de l'organisation.
3. **Règle de clé dormante — M.** `R-KEY-DORMANT-WAKES` (warning) : usage d'une clé sans usage depuis 90 jours selon l'inventaire. Critique en combinaison (clé exposée, création d'autres accès, accès à des données sensibles) : règles combinées (1.9). Le pays n'y entre jamais.
4. **Page Accès + liste d'hygiène hebdomadaire — M.** Clés de plus de 90 jours, jamais tournées, créées à la main, inutilisées. Sans notification ; dans le rapport hebdomadaire par e-mail si le SMTP est configuré.

Le bouton **« Départ de X »** exige de relier une personne à ses identités chez chaque fournisseur (table d'identités, saisie à la main) : Phase 3.

**Où elle se branche.** `deps.py`, `routers/team.py` (rôles, invitations), `aws.py` (flux `iam_inventory`, quotidien), `github.py` (flux `members`), `analyst.py` (mise à jour de l'inventaire), nouveau `routers/access.py`, page `app/(app)/access`.

### 1.6 Facture anormale — M

**Ce qu'elle apporte.** La clé AWS fuitée qui transforme 3 000 $ en 10 000 $ en un week-end.

**Point qui change la conception.** L'API Cost Explorer est **payante à l'appel** (à revérifier dans la documentation AWS avant de coder, comme D-12) : contraire au « 0 € par défaut ». Proposition (D2-17) :
- **Régions jamais utilisées** (gratuit, déterministe) : une écriture CloudTrail (`RunInstances`, `CreateFunction`…) dans une région où le compte n'a jamais rien eu. Exige la **lecture multi-région** de CloudTrail (au backlog depuis 3.2) : aujourd'hui une source ne lit qu'une région plus us-east-1, donc elle **ne voit pas** précisément ce signal.
- **Hausse de la facture estimée** : métrique CloudWatch `EstimatedCharges` (us-east-1, alertes de facturation activées par le client), comparée à la même heure de la semaine précédente. Option désactivée par défaut, un droit IAM de plus, coût à vérifier (palier gratuit attendu).
- Cost Explorer : jamais par défaut ; Phase 3 au plus tôt, en option explicite.

**Où elle se branche.** `aws.py` (énumération des régions activées, `account:ListRegions` ou `ec2:DescribeRegions` ; lecture multi-région), table `aws_region_usage` (régions vues par source), règles `R-NEW-REGION` (warning, critique combinée avec une clé exposée ou dormante) et `R-BILLING-SPIKE` (warning).

### 1.7 Page de couverture — S

**Ce qu'elle apporte.** Dire honnêtement ce que ClearSOC voit et ne voit pas : par source, les flux actifs, les fonctionnalités indisponibles (`sync_state.features` → `ApiSource.notice`, déjà là), les régions lues, ce qu'aucun connecteur ne couvre (lectures S3 sans GuardDuty, dépôts privés sans Action, audit log hors Enterprise).

**Dépendances.** À faire **après** le silence, l'Action et le multi-région, sinon la page ment dès sa sortie.

**Où elle se branche.** `GET /coverage` (calculé depuis `sources`, `sync_state`, `GET /connectors`), page `app/(app)/coverage`. Aucune table.

### 1.8 Solidité

#### a. Ancrage externe du journal — M

**Le trou.** La chaîne de `incident_activity` détecte une ligne modifiée ou supprimée **au milieu**, pas une **fin tronquée** par un superuser : la chaîne restante reste cohérente. `organization_activity` et `auth_events` ne sont pas chaînés du tout.

**Proposition (D2-22).** Toutes les heures, l'agent calcule un **point d'ancrage** par organisation (`seq`, `row_hash` de la dernière ligne, heure), **signé Ed25519** avec une clé qui n'est **pas** en base (variable du seul conteneur agents, générée par `init_env.py`). L'ancrage est écrit (1) en base, table `journal_anchors`, (2) dans un fichier en ajout seulement sur un volume à part, (3) dans le rapport hebdomadaire envoyé au propriétaire si le SMTP est configuré, et (4) téléchargeable par le propriétaire. `verify_activity_journal` vérifie la chaîne **et** que le dernier ancrage connu est un préfixe. Option désactivée par défaut : horodatage RFC 3161 par une autorité gratuite (appel sortant, comme `refresh_kev`). Même étape : chaîner `organization_activity` (même mécanisme que 0002).

Limite à dire : un attaquant qui contrôle **toute** la machine (base, volume et clé de signature) peut tout refaire ; seule la copie chez le propriétaire (e-mail, téléchargement) y résiste.

#### b. Vérification d'e-mail et invitations — M

- **Envoi d'e-mails** : SMTP **facultatif** (`SMTP_URL`), aucun fournisseur payant. En développement et en démo, un conteneur Mailpit (profil `dev`). Sans SMTP, le produit fonctionne : lien d'invitation affiché une fois au propriétaire (D-18), pas de vérification (D2-20, D2-21).
- **Invitations** : `POST /team/invitations` (propriétaire), jeton haché (table `invitations` déjà créée en 0001), 7 jours, usage unique, acceptation par un compte connecté via une fonction `SECURITY DEFINER` (sur le modèle de `auth_find_user`).
- **Vérification d'e-mail** : jeton haché, 24 h, à usage unique ; exigée seulement quand le SMTP est configuré.
- Le même canal SMTP sert aussi aux **notifications critiques** (D2-23) et au rapport hebdomadaire.

#### c. Rattachement par similarité (pgvector) — Phase 3

`incidents.embedding` existe (`models/incident.py`, nullable, D-24) mais rien ne le remplit. Il faut un modèle d'embeddings : local (image plus lourde, CPU) ou payant. Et le risque est réel : un attaquant qui rédige ses événements pour qu'ils ressemblent à un incident bénin déjà acquitté **s'y cache**. Proposé en Phase 3, et alors en **suggestion** (« incidents semblables ») sans rattachement automatique (section 2.3).

#### d. Règles combinées et bouton « C'est normal » — M + M

**Règles combinées (1.9 ci-dessous).** Aujourd'hui une règle est une fonction pure d'un événement (`rules.py`, `classify`, première règle qui correspond). Les combinaisons (clé dormante + clé exposée, P1 + attaque sur la ressource, coupure de logs + silence, nouvelle région + clé exposée) portent sur **plusieurs alertes**, parfois sur 30 ou 90 jours : elles s'évaluent dans l'**Analyst**, au niveau de l'incident (et de ses liens), par une table de combinaisons déclarative. Elles ne font que **monter** une sévérité, jamais la baisser.

**« C'est normal »** (D2-16). Table `suppression_rules` ; `alerts.suppressed_by` existe déjà. Appliqué dans le Triage (étape de suppression). Garde-fous pour qu'un attaquant ne se fasse jamais passer pour normal :
- portée **obligatoire et étroite** : règle + ressource + **empreinte de credential** de l'acteur ; jamais une IP ni un pays (un attaquant loue une IP chez le même hébergeur), jamais un nom d'acteur seul (déclaratif) ;
- **jamais** pour les règles critiques par nature : R-SECRET-EXPOSED, R-BRUTEFORCE-SUCCESS, R-CANARY-*, R-LOGGING-DISABLED, et toute combinaison critique ;
- **expiration obligatoire** (7 jours par défaut, 30 au plus) ;
- l'alerte supprimée est **gardée et corrélée** : elle compte pour les combinaisons, et si une alerte non supprimée rejoint le même incident, tout réapparaît ;
- création par le **propriétaire** seulement, journalisée (`organization_activity`), liste visible (« Mis de côté ») ;
- la pré-saisie vient de l'alerte (rien n'est tapé à la main hors la raison, bornée).

#### e. Poller : backoff remis à zéro, et rôle AWS inter-comptes

- **Backoff — S.** Le calendrier du poller est en mémoire (`poller.py`, `_Schedule`, jusqu'à 1 h). L'API ne parle jamais aux agents. Proposition : colonne `sources.credentials_version` (incrémentée par `PUT /sources/{id}/credentials`, dans la transaction), renvoyée par `poller_list_sources()` ; le poller remet le calendrier à zéro quand elle change. Aucun canal nouveau.
- **AssumeRole + ExternalId — M, repoussé en Phase 3** (D2-24 : il suppose un hébergement). Analyse conservée pour la Phase 3. Point qui change la conception : il faut une **identité AWS de ClearSOC** qui assume les rôles des clients. En déploiement local Docker, il n'y en a pas : c'est à l'opérateur de la fournir (clé de l'opérateur ou rôle d'instance). L'`ExternalId` est tiré au hasard par source et **doit être affiché** au client (il le met dans la politique de confiance) : l'API ne relit jamais les credentials, donc l'`ExternalId` va dans une colonne non secrète (`sources.aws_external_id`), pas dans le blob chiffré. Le schéma de credentials est déjà versionné (D-11) ; les clés d'accès restent acceptées.

### 1.9 Règles combinées et liens — M (prérequis de 1.3, 1.5, 1.6)

Listé à part parce que trois fonctions en dépendent. `apps/agents/clearsoc_agents/combinations.py` : liste fermée de combinaisons `(ensemble de règles, entité commune, fenêtre) → sévérité`, évaluée par l'Analyst à la création et au rattachement, et sur les incidents liés (`incident_links`). Test de propriété : ajouter une alerte ne baisse jamais la sévérité ; le pays n'entre jamais ; chaque combinaison a un cas positif, négatif et de limite de fenêtre.

---

## 2. Ordre et découpage

### 2.1 Principe

La numérotation continue celle de la Phase 1 : **prompt 4, 5, 6**, étapes 4.1, 4.2… (D2-1). Chaque prompt se termine par une étape « démo, e2e, docs » qui garde la stack Docker verte et la démo à jour. Ordre guidé par : le rapport effet / coût du backlog, puis les dépendances (rôles avant pièges et exceptions ; SMTP avant notifications et hygiène ; combinaisons avant vulnérabilités et clé dormante ; multi-région avant facture).

### 2.2 Les prompts

**Prompt 4 — Combler les angles morts.**

| Étape | Contenu | Taille | Livré et démontrable à la fin |
|---|---|---|---|
| 4.1 | Socle : rôles propriétaire/membre appliqués partout, `credentials_version` et backoff remis à zéro, `agent_heartbeats`, `attack_placement_stats` | M | Un membre reçoit 403 sur `PUT /sources/{id}/credentials` ; une clé remplacée est essayée au tour suivant ; le bandeau « agents arrêtés » apparaît quand on arrête le conteneur `agents` |
| 4.2 | E-mail facultatif : SMTP, Mailpit (profil `dev`), invitations, vérification d'e-mail, notifications critiques | M | Inviter un collègue, accepter le lien ; avec Mailpit, l'e-mail de vérification et l'e-mail « incident critique » arrivent (sévérité, titre générique, lien : rien d'autre, testé) ; sans SMTP, tout marche avec le lien affiché |
| 4.3 | Réception des rapports CI : `Service.GITHUB_ACTION`, schéma de rapport v1 borné, lots, mapping OCSF, création de la source | M | `scripts/simulate` (ou un script d'essai) envoie un rapport signé : secret exposé → incident critique ; vulnérabilité → alerte |
| 4.4 | L'Action : composite, gitleaks + OSV-Scanner, binaires vérifiés, réduction et masquage dans le runner, workflow d'exemple, analyse statique du workflow | M | Sur le dépôt privé de test, avec le runner éphémère en conteneur (section 2.4), un push contenant une fausse clé AWS donne l'incident dans ClearSOC ; `RUNNER.md` écrit |
| 4.5 | Silence et coupure de logs : job `watch`, `R-SOURCE-SILENT`, `R-LOGGING-DISABLED` | M | Scénario `silent-source` : un `StopLogging` puis plus rien → un incident critique, puis « silencieuse depuis 2 h » sur la page Sources |
| 4.6 | Pièges AWS : table, routes, lecture `LookupEvents` par `AccessKeyId`, `R-CANARY-USED`, `R-CANARY-TAMPERED`, page Pièges | M | Scénario `canary` ; et `-m live_aws_canary` : une vraie clé piège utilisée (`aws sts get-caller-identity`) → incident critique en quelques minutes |
| 4.7 | Démo, e2e, docs : scénarios `silent-source`, `canary`, `ci-report` ; specs e2e des nouvelles pages ; `etat.md`, `architecture.md` | S | `cd e2e && npm run stack` vert 3 fois de suite, `night` inchangé (39 captures intactes) |
| **4.8** | **Point d'étape obligatoire (D2-2)** : rapport de bilan `docs/phase2/bilan-prompt-4.md` (temps passé par étape, ce qui a marché, ce qui a coûté plus que prévu, risques ouverts, ajustements proposés pour le prompt 5). **Le prompt 5 ne commence pas avant que Maxime l'ait lu et validé.** | S | Le rapport, et la réponse de Maxime notée dans `decisions.md` |

**Prompt 5 — Prioriser.**

| Étape | Contenu | Taille | Livré et démontrable à la fin |
|---|---|---|---|
| 5.1 | Règles combinées et `incident_links` | M | Dans `night`, inc-1004 (CVE sur bastion-prod-01) et inc-1005 (brute force réussi sur la même instance) sont liés, et l'incident lié affiche la raison |
| 5.2 | Vulnérabilités qui comptent : `scope` en OCSF, inventaire `vulnerabilities`, priorités P1–P4, page Vulnérabilités, une vulnérabilité n'est un incident que si elle compte | L | Scénario `vuln-noise` : 300 alertes Dependabot → 3 incidents, 297 dans l'inventaire ; widget du matin inchangé par le bruit |
| 5.3 | « C'est normal » : `suppression_rules`, Triage, garde-fous, liste « Mis de côté » | M | Marquer normal un warning ; le même acteur sur la même ressource n'alerte plus ; une clé exposée du même acteur alerte quand même ; à expiration, tout revient |
| 5.4 | CloudTrail multi-région : régions activées, lecture de chacune, `aws_region_usage` | M | Un compte réel : une écriture en ap-south-1 est vue (`-m live_aws`) |
| 5.5 | Facture anormale : `R-NEW-REGION`, option `EstimatedCharges` | M | Scénario `bill-spike` : clé exposée puis instances dans une région jamais utilisée → critique |
| 5.6 | Page Couverture | S | Une source AWS sans GuardDuty et un GitHub sans Secret Protection ni Action apparaissent comme des angles morts, avec la marche à suivre |
| 5.7 | Démo, e2e, docs ; régénération des captures si D2-25 change `night` | S | Stack verte, captures relues |

**Prompt 6 — Accès et preuves.**

| Étape | Contenu | Taille | Livré et démontrable à la fin |
|---|---|---|---|
| 6.1 | Inventaire des identifiants : `credential_inventory`, lecture IAM et membres GitHub, politique IAM étendue et retestée | L | La page Accès liste les clés d'un compte de test, avec créateur, date et dernier usage |
| 6.2 | Clé dormante : `R-KEY-DORMANT-WAKES` et ses combinaisons | M | Scénario `dormant-key` : une clé muette depuis 120 jours sert → warning ; puis la même crée un utilisateur IAM → critique |
| 6.3 | Liste d'hygiène hebdomadaire (page + e-mail si SMTP) | S | Mailpit reçoit le rapport du lundi ; aucune notification instantanée |
| 6.4 | Ancrage externe du journal, chaînage de `organization_activity` | M | Supprimer les 3 dernières lignes du journal en superuser → `verify_activity_journal` le signale grâce à l'ancrage |
| 6.5 | Démo, e2e, docs, bilan de la Phase 2 | S | Stack verte ; `docs/phase2/etat.md` à jour |

### 2.3 Repoussé en Phase 3, et pourquoi

| Élément | Pourquoi |
|---|---|
| Rattachement par similarité (pgvector) | Modèle d'embeddings à ajouter (poids ou coût), risque de dissimulation ; la corrélation par entités couvre déjà l'essentiel |
| Accès AWS par rôle inter-comptes (AssumeRole + ExternalId) | Suppose une identité AWS de ClearSOC, donc un hébergement (D2-24) ; analyse gardée en 1.8 e |
| Bouton « Départ de X » | Exige une table d'identités reliant une personne à ses comptes chez chaque fournisseur ; l'inventaire (6.1) d'abord |
| Préavis d'activité, budget de réveils | Dépend de « C'est normal » et des notifications sortantes, à faire vivre d'abord |
| Vérifications externes de l'Action (TLS, DNS, en-têtes) | Autre nature (appels sortants vers des domaines déclarés), faible lien avec le trou comblé |
| Preuve d'origine de l'Action par OIDC GitHub | Exige `id-token: write` et un appel de l'API vers GitHub (JWKS) : deux exceptions aux règles actuelles |
| Pièges GitHub, URL, DNS | Journal d'audit Enterprise ou adresse publique nécessaires |
| Cost Explorer | Payant |
| Webhooks d'organisation GitHub, scan de secrets par l'API de contenu (D-12) | Adresse publique ; et l'Action couvre déjà le besoin |
| Slack | URL fournie par l'utilisateur = surface SSRF ; e-mail d'abord |
| Exécution réelle des actions de réponse, LLM, rayon d'impact, export SOC 2, proxy d'entreprise, chaînage de `auth_events` | Déjà classés Phase 3 ou sans dépendance avec le reste |

### 2.4 Runner de test de l'Action (D2-3)

**Pourquoi.** edge n'écoute que sur `127.0.0.1:3000` et aucun tunnel n'exposera l'interface de ClearSOC à Internet. Un runner GitHub **sortant** (il ouvre lui-même la connexion vers GitHub et reçoit les jobs) placé sur la même machine peut joindre le webhook en local sans rien exposer.

**Procédure (à écrire en détail dans `integrations/github-action/RUNNER.md` à l'étape 4.4).**
1. **Dépôt de test privé**, dédié, sans autre contenu que des fichiers de test (fausses clés assemblées à l'exécution, manifestes vulnérables). Jamais un dépôt public : un fork pourrait y faire exécuter du code par le runner.
2. **Runner dans un conteneur Linux jetable** (Docker Desktop, image officielle du runner épinglée par digest), **jamais directement sur Windows**. Enregistré en mode **éphémère** (`--ephemeral` : un seul job, puis il se désenregistre) ; le conteneur est lancé avec `--rm` et détruit après le job. Un script `integrations/github-action/runner/run-once` (paramètres fixes, aucune entrée utilisateur passée à une commande) enchaîne : obtenir un jeton d'enregistrement, lancer le conteneur, attendre la fin.
3. **Isolation** :
   - aucun montage du dépôt ClearSOC, du `.env`, du socket Docker ni d'un dossier de l'hôte ;
   - aucune variable de ClearSOC dans le conteneur (seuls le jeton d'enregistrement, à usage unique et valable une heure, et l'URL du dépôt de test) ;
   - réseau : un réseau Docker dédié qui ne joint que GitHub (sortie) et l'entrée du webhook d'edge ; jamais les réseaux `app` ni `data` de `compose.yml` ;
   - utilisateur non root, sans capacité Linux supplémentaire, `--read-only` hors du dossier de travail (tmpfs).
4. **Secret du webhook** : celui de la source `github_action` de test, rangé dans les secrets **du dépôt de test** ; renouvelé (`rotate-secret`) après chaque session d'essai.
5. **Joignabilité** : le conteneur joint le webhook par l'hôte (`host.docker.internal:3000`, `/api/v1/ingest/webhook/<id>` seulement). L'Action exige HTTPS sauf vers une adresse locale déclarée ; cette exception est limitée au test et testée.
6. **Le runner ne sert à rien d'autre** : groupe de runners limité au seul dépôt de test, étiquette dédiée (`clearsoc-test`) exigée par le workflow.

**Risques restants (à écrire aussi dans `RUNNER.md`).**
- Un job exécute le code du dépôt de test : quiconque peut y pousser exécute du code dans le conteneur. D'où dépôt privé, accès limité à Maxime, conteneur jetable.
- Une évasion du conteneur (faille de Docker Desktop ou du noyau de la VM WSL2) atteindrait la machine. Atténuation : image à jour, aucun privilège, aucun montage, durée de vie d'un job.
- Le conteneur peut joindre le webhook local : il peut envoyer des rapports à la source de test (c'est le but) et, sans le secret d'une autre source, rien d'autre (signature).
- Le jeton d'enregistrement passe par le script : jamais écrit sur disque ni dans un log.
- Les journaux du job restent chez GitHub : l'Action n'y écrit aucun secret (3.1).

---

## 3. Modèles de menace

Format : ce qu'on protège, qui attaque, comment, et la parade (avec le test qui la prouvera).

### 3.1 Action GitHub (tourne chez le client)

**À protéger** : le secret du webhook (`whsec_…`), le code et les secrets du client, l'intégrité de ce que ClearSOC reçoit, la chaîne d'approvisionnement de l'Action elle-même.

| Menace | Parade | Preuve |
|---|---|---|
| PR depuis un fork qui lit le secret | Déclencheurs `push`, `schedule`, `workflow_dispatch` seulement ; jamais `pull_request_target` ; sur `pull_request`, le secret est absent → l'Action se termine proprement sans rien envoyer | Test statique du workflow d'exemple et de l'`action.yml` ; essai réel sur un fork (`live_github_action`) |
| Injection par un nom de branche, un titre de commit, un chemin de fichier | Aucune expression `${{ github.* }}` ni `${{ inputs.* }}` dans un `run:` ; tout passe par `env:` ; le script lit ses entrées depuis l'environnement | Test statique (regex sur `run:`), analyse par un linter de workflow épinglé (actionlint, zizmor) en CI |
| Action ou scanner compromis en amont | Pas d'action tierce ; binaires téléchargés par URL de version fixe et vérifiés par SHA-256 écrit dans `action.yml` ; le client référence l'Action par **SHA de commit** | Test : toute URL téléchargée a son empreinte, toute `uses:` est un SHA de 40 caractères |
| Le rapport fuit un secret trouvé | La réduction se fait dans le runner : seul un masque 4 + 4 et, pour une clé AWS, l'**identifiant de clé** sortent (D2-5) ; le rapport brut des scanners n'est ni affiché, ni téléversé en artefact, ni envoyé | Test : un rapport gitleaks contenant un secret donne un rapport ClearSOC où le secret n'apparaît sous aucune forme (y compris base64, hex) |
| Jetons de checkout réutilisés | `permissions: contents: read`, `persist-credentials: false` | Test statique |
| Vol du `whsec` (toute personne qui peut pousser un workflow sur le dépôt peut le lire) | Portée limitée à **une source** ; l'attaquant ne peut qu'**ajouter** des alertes (aucun rapport ne résout, n'ignore ni ne supprime rien ; une vulnérabilité absente d'un scan est « non revue », jamais « corrigée » d'office) ; débit par source ; rotation (`rotate-secret`) | Test serveur : un rapport vide ou « tout corrigé » ne change l'état d'aucun incident |
| Rapport hostile (champ énorme, Unicode invisible, chemin `../`, 10 000 findings) | Schéma strict borné (`StrictModel`, longueurs, nombre de findings par lot, chemin imprimable relatif), `text.bounded`, rejet des doublons de clés JSON (déjà là), 256 Ko par corps | Tests sur le modèle du scénario `hostile` |
| Rejeu d'un rapport | Signature + anti-rejeu existants ; `report_id` + numéro de lot pour l'idempotence | Test : même lot deux fois → une seule alerte |
| L'Action envoie vers une mauvaise URL (MITM, URL modifiée) | HTTPS exigé par l'Action sauf `localhost`, certificat vérifié, pas de redirection suivie | Test du script de l'Action |
| Dépôt usurpé (un dépôt prétend être un autre dans la même organisation) | Le nom de dépôt est **affiché**, jamais une autorisation ; une source par dépôt possible ; OIDC en Phase 3 | Documenté ; texte de l'incident « selon le rapport du dépôt … » |
| OSV-Scanner envoie la liste des dépendances à osv.dev | Assumé et documenté (service public gratuit) ; mode hors ligne en option | Documentation de l'Action |

### 3.2 Pièges

**À protéger** : le secret du piège (le client le garde), la liste des pièges (qui les connaît les évite), la fiabilité de la détection.

| Menace | Parade | Preuve |
|---|---|---|
| Le piège donne de vrais droits | Politique « tout refuser » fournie ; ClearSOC vérifie, si le client lui en donne le droit, que l'utilisateur n'a aucune politique attachée, sinon le piège est affiché « non vérifié » | Test de la politique fournie (JSON) |
| Un membre malveillant ou un compte ClearSOC volé liste les pièges | Pages et routes **propriétaire seulement** ; identifiant de clé chiffré au repos et jamais renvoyé en entier (masque 4 + 4) ; lieu de dépôt (texte libre borné) propriétaire seulement | `test_idor.py`, test de rôle |
| L'attaquant reconnaît un piège | Clé dans le compte du client (pas un compte d'éditeur connu) ; nom d'utilisateur réaliste conseillé | Documentation |
| L'attaquant supprime ou désactive la clé piège | `R-CANARY-TAMPERED` (critique) sur les écritures CloudTrail déjà lues | Test de règle |
| La surveillance s'arrête sans bruit (droits retirés, région oubliée) | Le piège affiche « surveillé jusqu'à … » ; panne de lecture = source en erreur et silence (1.2) ; toutes les régions de `AWS_REGIONS` interrogées | Test : une région en erreur rend le piège « surveillance incomplète » |
| Usage en rafale (inondation) | Une alerte agrégée par piège et par tranche de 5 min (déduplication existante, D-3) | Test |
| « Faux positif » d'un scanner de fuites qui valide la clé | Ce n'est pas un faux positif : la clé a fuité. Le texte dit « utilisée, peut-être par un outil qui teste les clés trouvées » ; la sévérité reste critique | Golden du template |
| La valeur du piège entre dans ClearSOC | La route n'accepte qu'un identifiant de clé (`AKIA` + 16), jamais un secret ; un secret collé par erreur est refusé sans être journalisé | Test d'entrée |

**Limite explicite (D2-11) : la détection n'est pas infaillible.** Un attaquant averti peut tester une clé par des appels qu'AWS **ne journalise pas** dans CloudTrail (certains services ou appels ne sont pas enregistrés, et des techniques connues exploitent ces trous pour vérifier une clé ou en lire le compte sans laisser de trace). Un tel test ne déclenche rien. Conséquences :
- ni le texte des incidents, ni la page Pièges, ni la documentation ne promettent « 100 % », « zéro faux négatif » ou « toute utilisation est détectée » ; la formulation est « une utilisation enregistrée par AWS déclenche une alerte » ;
- « zéro faux positif » reste vrai et peut être dit : une alerte de piège signifie que la clé a fuité ;
- test : `test_canary_texts_never_promise_full_detection` (golden et page : aucune des formulations interdites, liste fermée en français) ;
- la page Pièges affiche cette limite en texte secondaire, avec un lien vers l'aide.

### 3.3 Les autres fonctions, en bref

- **Silence** : un attaquant qui coupe une source avant d'agir ; parade : `R-LOGGING-DISABLED` (trace de la coupure) + silence ; un attaquant qui **inonde** une source pour masquer : bornes et débit existants. Le job `watch` ne lit que les horodatages, jamais de contenu.
- **Vulnérabilités** : un rapport CI forgé qui « corrige » une vulnérabilité ; parade : l'absence ne ferme jamais un incident (3.1). La priorité ne dépend que de faits (KEV local, portée, CVSS, exposition), jamais du pays.
- **« C'est normal »** : section 1.8 d.
- **Inventaire des accès** : contient la carte des identifiants du client ; empreintes et masques seulement, jamais de valeur ; lecture par tout membre (c'est son équipe), export propriétaire seulement (D2-19). Droits IAM ajoutés en lecture seule, retestés contre les appels réels comme `docs/aws-iam-policy.json`.
- **Contenu des e-mails (D2-23)** : un e-mail ne contient que la **sévérité**, un **titre générique** et le **lien** vers l'incident dans ClearSOC (`APP_ORIGIN` + `/incidents/inc-NNNN`). Jamais d'IP, de masque de clé, de nom de ressource, de dépôt, de compte ni d'acteur. Point vérifié : le titre rédigé de l'incident (`incidents.title`) contient souvent le lieu (par exemple le dépôt, `llm/templates/exposed_secret.py`), donc l'e-mail **ne le reprend pas** : il prend un titre d'une liste fermée, choisi par le type de gabarit (« Secret exposé », « Connexion réussie après brute force », « Piège utilisé », « Source silencieuse »…). Même règle pour l'objet de l'e-mail. Test sur Mailpit : `test_emails_carry_only_severity_title_and_link` lit chaque e-mail envoyé (objet, texte, HTML, en-têtes) pour chaque scénario, et refuse toute IP, tout masque, tout identifiant de ressource ou de compte présent dans les données du scénario ; le scénario `hostile` est rejoué pour vérifier qu'aucune valeur hostile n'atteint un e-mail.
- **Invitations et e-mail** : jeton haché, usage unique, expiration ; même réponse pour un e-mail inconnu ; aucun en-tête d'e-mail construit avec un texte utilisateur non nettoyé (injection d'en-têtes) ; adresse du SMTP fixée par l'opérateur, jamais par un utilisateur (SSRF).
- **Ancrage** : clé de signature dans le seul conteneur agents (`SECRET_RECIPIENTS`, test de déploiement) ; une clé volée permet de forger des ancrages, d'où la copie chez le propriétaire.
- **AssumeRole (Phase 3)** : le « confused deputy » (un client fait lire le compte d'un autre) ; parade : `ExternalId` aléatoire par source, jamais choisi par le client, vérifié à la création ; ARN de rôle validé (partition commerciale, format fermé).
- **Facture** : aucune donnée de montant dans les logs ; les montants sont des faits affichés, pas des seuils réglables par n'importe quel membre.

---

## 4. Stratégie de test

### 4.1 Avant le code, à chaque étape

1. Tests de sécurité de l'étape écrits d'abord, rouge constaté, noté dans `docs/phase2/decisions.md` (comme en Phase 1).
2. Garde-fous structurels étendus **au début** de l'étape qui les concerne :
   - `test_idor.py` et `contract/test_contract.py` : chaque nouvelle route (la suite échoue sinon, déjà en place) ;
   - `test_journal_transactions.py` : chaque nouvelle mutation ;
   - `packages/db/tests/test_roles.py` : droits de chaque rôle sur chaque nouvelle table ;
   - **nouveau** : `test_authorization_matrix.py`, une ligne par route (propriétaire, membre, autre organisation), qui échoue si une route n'y figure pas ;
   - `test_country_never_decides.py` : étendu à `combinations.py` et aux nouveaux modules ;
   - `test_architecture.py` : seul `ingest()` écrit `raw_events` (le job `watch` passe par lui).
3. Propriétés (hypothesis, déjà utilisé) : une combinaison ne baisse jamais une sévérité ; « C'est normal » ne supprime jamais une règle de la liste interdite ; un rapport CI ne contient jamais un secret d'entrée.

### 4.2 Par fonction

| Fonction | Tests clés | Marqueur réel |
|---|---|---|
| Action | Statiques sur `action.yml` et le workflow d'exemple ; script de réduction sur des sorties gitleaks et OSV-Scanner enregistrées (fichiers de test, secrets assemblés à l'exécution pour gitleaks) ; schéma partagé testé des deux côtés | `live_github_action` (dépôt privé de test, runner éphémère en conteneur Linux, section 2.4) |
| Silence | Horloge injectée dans le job `watch` ; chaque type de source ; coupure + silence | — |
| Pièges | `FakeAws` étendu (`LookupEvents` par `AccessKeyId`, toutes régions) | `live_aws_canary` |
| Vulnérabilités | KEV figé (instantané versionné), priorités, inventaire, liens | `live_github` (portée réelle) |
| Accès | IAM simulé ; politique IAM rejouée contre les appels réels | `live_aws` |
| Ancrage | Troncature, modification, ancrage forgé sans la clé | — |
| E-mail | Mailpit en conteneur jetable (comme Postgres et Redis dans `conftest.py`) ; contenu de chaque e-mail lu par l'API de Mailpit et vérifié (D2-23) | — |

### 4.3 Démo et e2e

- **`night` est figé** : il porte les 39 captures et le widget du matin. Chaque fonction ajoute **son** scénario (`ci-report`, `silent-source`, `canary`, `vuln-noise`, `bill-spike`, `dormant-key`), dans `SCENARIOS`, avec son test de bout en bout (`apps/api/tests/test_simulator_e2e.py`).
- **Exception connue** : 5.2 (vulnérabilités) et 5.1 (liens) changent `night` (inc-1004 n'est plus un incident « simple » ; un lien apparaît). D2-25 décide si `night` évolue (captures régénérées une fois, après relecture) ou si l'ancien comportement reste pour la démo.
- Le simulateur reste un client HTTP : un piège de démo est créé par l'API (`demo: true`), ses usages arrivent par le webhook de démo en OCSF. Le silence se simule par un horodatage de fin ancré dans le passé (`--anchor`), pas par une attente réelle.
- e2e Docker : une spec par nouvelle page (`e2e/stack/`), valeurs hostiles comprises (`security.spec.ts` étendu). La durée (12 min) monte : séparer `npm run stack` (tout) et `npm run stack:quick` (pages et sécurité, sans rejouer `night`).
- Captures : nouvelles pages capturées sur leur scénario, horloge figée comme 3.7. Rappel conservé : régénération au passage à l'heure d'été.
- `hostile` : étendu aux nouveaux textes (nom de piège, raison de « C'est normal », noms IAM, chemins de fichiers des rapports CI).

---

## 5. Migrations et effet sur la RLS et les rôles

Toutes les nouvelles tables métier : `organization_id NOT NULL`, RLS **forcée**, clés étrangères composites `(organization_id, id)` (modèle de 0004), une ligne de `test_roles.py` par rôle.

| # (prévu) | Contenu | API (`clearsoc_api`) | Agents (`clearsoc_agents`) | Remarque |
|---|---|---|---|---|
| 0015 | `sources.credentials_version` ; `poller_list_sources()` la renvoie | `UPDATE` de cette seule colonne (avec `credentials_encrypted`) | lecture par la fonction | Fonction `SECURITY DEFINER` recréée, propriétaire inchangé |
| 0016 | `agent_heartbeats` (globale) ; `attack_placement_stats` | lecture | écriture | `agent_heartbeats` **sans organisation** : exception à « RLS sur toute table métier », listée dans le test, aucune donnée de client (D2-10) |
| 0017 | `users.email_verified_at`, `email_verifications` ; fonctions d'acceptation d'invitation et de vérification | via fonctions `SECURITY DEFINER` seulement | aucun | `users` a une RLS propre (0003) : ne pas l'élargir, passer par fonctions ; comptes existants : D2-21 |
| 0018 | `Service.GITHUB_ACTION` dans la contrainte de `sources.service` ; `webhook_find_source` accepte ce service | inchangé | inchangé | Changement de contrainte `CHECK` sans réécriture de table |
| 0019 | `canaries` | `INSERT`, `UPDATE` (désactivation), lecture sans l'identifiant chiffré (droits par colonne) | lecture complète | L'API ne relit jamais l'identifiant chiffré, comme pour les credentials |
| 0020 | `incident_links` ; `vulnerabilities` | lecture ; `UPDATE` de l'état « ignorée » | écriture | Journal des changements d'état dans `organization_activity` |
| 0021 | `suppression_rules` ; clé étrangère de `alerts.suppressed_by` | `INSERT`, `UPDATE` (révocation) | lecture | Expiration contrainte en base (`CHECK expires_at <= created_at + 30 jours`) |
| 0022 | `aws_region_usage` ; option de facturation dans `sync_state` | lecture | écriture | — |
| 0023 | `credential_inventory` | lecture | écriture | Empreinte + masque seulement (`CHECK` sur le format du masque) |
| 0024 | `journal_anchors` ; chaînage de `organization_activity` (`prev_hash`, `row_hash`, trigger) | lecture | `INSERT` | Les lignes existantes de `organization_activity` sont chaînées une fois par la migration (rôle d'administration) |
Rôle `clearsoc_maintenance` : `purge_demo_data` étendue aux nouvelles tables de démo (pièges, liens, inventaires), avec son test.

---

## 6. Incohérences et risques avec l'existant

1. **Aucune notification sortante.** La Phase 1 n'envoie rien hors de l'écran (les réglages E-mail et Slack promettent des envois qui n'existent pas). Silence, pièges et facture n'ont de valeur que si quelqu'un est prévenu : d'où l'e-mail en 4.2 (D2-23).
2. **ClearSOC n'est joignable que depuis la machine** (`127.0.0.1:3000`). Ni l'Action ni un webhook réel ne peuvent l'atteindre depuis Internet. Tranché (D2-3) : runner éphémère en conteneur pour le test, aucun tunnel ; un vrai client demandera un hébergement (Phase 3).
3. **Le « 30 secondes » des pièges** est faux sur AWS réel (livraison CloudTrail en minutes). À corriger dans le backlog et dans la démo.
4. **Le lien bastion-prod-01** repose sur une source (Inspector) qui n'existe pas en connecteur et qui est payante. Sur de vraies données, la CVE (dépôt) et l'attaque (instance) ne partagent pas de ressource.
5. **Bruit des vulnérabilités** : aujourd'hui elles peuvent devenir des incidents warning et remplir « alertes à checker ». 5.2 change ce comportement de la Phase 1 (D2-13).
6. **`R-VULN-CRITICAL` est de sévérité warning** : nom trompeur, et une faille KEV reste warning (noté à la relecture du 2026-11-08). Renommer coûte des golden ; à décider avec 5.2 (D2-14).
7. **La portée Dependabot est lue puis perdue** (`github.py`) : il faut un champ OCSF de plus.
8. **Silence mal défini pour les sources interrogées** (CloudTrail en écriture seule, Dependabot calme) : un silence compté en événements crierait au loup chaque week-end. D2-8.
9. **Rôles présents mais inactifs** : tout membre peut faire tourner un secret aujourd'hui. À corriger **avant** pièges et exceptions (4.1).
10. **AssumeRole suppose un hébergement** (une identité AWS de ClearSOC) qui n'existe pas en local. Tranché (D2-24) : Phase 3.
11. **Facture : Cost Explorer payant** ; et « région jamais utilisée » invisible tant que CloudTrail ne lit qu'une région (5.4 avant 5.5).
12. **Corrélation à 15 minutes** : trop courte pour clé dormante (90 jours) et CVE + attaque (30 jours). Ne pas l'allonger (bruit, D-28) : utiliser l'inventaire et `incident_links`.
13. **Webhook : 256 Ko par corps**, une requête = un événement aujourd'hui. Un rapport de gros dépôt dépasse : lots numérotés (4.3), sous la limite de 120 requêtes par minute et par source.
14. ~~La CI n'a jamais tourné sur GitHub~~ : levée, elle a tourné, verte du premier coup (3 jobs, 6 min 51 s, constaté par Maxime). Reste : les jetons fins sur les endpoints d'organisation ne sont pas confirmés (`live_github`), à vérifier avant 6.1.
15. **`UNPLACED` est un compteur de processus** : perdu au redémarrage (corrigé en 4.1).
16. **Durée des e2e** (12 min) et des scénarios (4 min 30 pour `night`, limite de 300 requêtes par minute) : chaque scénario de plus allonge la stack ; découpage proposé en section 4.3.
17. **Nouveaux droits IAM** (inventaire, régions, facturation) : la promesse « politique minimale » de `docs/aws-iam-policy.json` devient une politique par fonctionnalité ; les fonctions facultatives doivent se dégrader en `report_feature` (refus = indisponible, pas une erreur de source), comme en 3.1 et 3.2.
18. **Loggers botocore à WARNING** : le flux `canary` interroge par identifiant de clé ; un passage en DEBUG ferait apparaître ces identifiants dans les logs. Le test existant doit couvrir le nouveau client.

---


## 7. Décisions

25 décisions sur 26 sont tranchées ; **D2-12** (fréquence de lecture des pièges) n'a pas été citée par Maxime : recommandation appliquée provisoirement, à confirmer avant l'étape 4.6. Leur énoncé, la recommandation, le choix de Maxime et le statut final sont dans `docs/phase2/decisions.md`, qui l'emporte sur ce plan en cas d'écart.
