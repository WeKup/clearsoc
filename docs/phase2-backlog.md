# ClearSOC — Backlog Phase 2 et 3

> Issu du relevé du 7 nov. 2026 (Reddit, Hacker News, avis PeerSpot et G2, rapports sur l'épuisement des analystes SOC).
> Rien de tout cela ne s'ajoute pendant la Phase 1. Ces fonctionnalités se branchent sur des éléments déjà prévus (règles sur OCSF, étape de suppression du Triage, `incident_entities`), donc aucune refonte n'est nécessaire.

## En tête de liste : Action GitHub ClearSOC (noté à l'étape 3.1, rien de codé)

**Pourquoi.** Le secret scanning de GitHub n'est gratuit que sur les dépôts publics : sur un
dépôt privé, il demande GitHub Secret Protection (payant, D-12). Le connecteur 3.1 le constate
et affiche « indisponible avec votre offre GitHub ». L'Action comble ce trou sans rien coûter
au client.

**Quoi.** Une action GitHub fournie au client, lancée dans **sa** CI (à chaque `push` et
planifiée), qui exécute des scanners open source et envoie les résultats au **webhook signé**
de ClearSOC (2.5) :
- **gitleaks** pour les secrets ;
- **OSV-Scanner** pour les dépendances ;
- un **scanner IaC** (Terraform, Kubernetes, Dockerfile) ;
- des **vérifications externes** de ses propres domaines : TLS, DNS, en-têtes HTTP.

**Exigences (sécurité de la chaîne d'approvisionnement).**
- Toutes les actions et images utilisées **épinglées par SHA** (jamais par étiquette).
- **Permissions minimales** : `permissions: contents: read`, rien d'autre.
- **Aucun secret** hormis celui du webhook (`whsec_…`, dans les secrets du dépôt).
- **Aucune interpolation d'entrée non fiable** dans une commande (`${{ github.event.* }}`,
  noms de branche, titres) : passer par des variables d'environnement.
- **Pas de `pull_request_target`** : une PR d'un fork ne doit jamais voir le secret.
- Côté ClearSOC : les résultats arrivent par le webhook existant (signature, anti-rejeu,
  bornes), un secret détecté y est masqué comme en 3.1 (4 + 4 caractères), jamais en clair.

## Notés à l'étape 3.2 (connecteur AWS, rien de codé)

- **Accès AWS par rôle IAM inter-comptes** (`sts:AssumeRole` avec `ExternalId`) à la place des
  clés d'accès longue durée. C'est la méthode standard pour un SaaS : le client crée un rôle qui
  fait confiance au compte de ClearSOC, aucune clé ne quitte son compte, les identifiants sont
  temporaires, et l'`ExternalId` propre à chaque organisation protège contre le « confused
  deputy » (un autre client qui ferait lire le rôle d'autrui par ClearSOC). Le schéma de
  credentials est déjà versionné pour l'accueillir (D-11). Les clés d'accès restent pour la
  Phase 1 (démo locale).
- **Réinitialiser le backoff du poller après un remplacement de credentials** : aujourd'hui, une
  source en échec depuis longtemps peut attendre jusqu'à 1 h avant que le poller essaie la
  nouvelle clé (backoff gardé en mémoire). Le remplacement devrait la rendre immédiatement due.
- **CloudTrail multi-région** : les événements de services globaux sont lus en us-east-1 depuis
  la 3.2, mais certaines connexions à la console (compte root, endpoint global avec cookie
  d'alias) sont enregistrées en us-east-2, us-west-2, eu-north-1 ou ap-southeast-2 ; et une
  source ne suit qu'une région pour le reste. Lire toutes les régions activées du compte.
- **Proxy d'entreprise** : un réglage explicite, identique pour tous les connecteurs (GitHub,
  AWS), au lieu des variables d'environnement, aujourd'hui volontairement ignorées.

## Douleurs relevées et réponses prévues

| Douleur relevée | Fonctionnalité | Phase | S'appuie sur |
|---|---|---|---|
| Alerte GuardDuty envoyée à un alias e-mail que personne ne lit ; clé AWS fuitée, 3 000 $ de facture devenus plus de 10 000 $ en un week-end | **Facture anormale** : régions jamais utilisées et dépenses en hausse par rapport à la semaine précédente, traitées comme un incident. **Test de la chaîne d'alerte** : fausse alerte hebdomadaire à acquitter | 2 | `agents/rules.py`, Briefing |
| Un attaquant coupe les logs (CloudTrail) et personne ne le voit | **Silence suspect** : une source qui se tait devient un incident | 2 | `agents/poller.py`, Triage |
| Réveillé à 2 h pour un dev qui lançait un script | **Préavis d'activité** qui rétrograde les alertes concernées, tracé dans le journal. **Budget de réveils** : seuls les critiques confirmés réveillent | 2 | Étape de suppression du Triage |
| Régler les règles prend du temps qu'on n'a pas | **Bouton « C'est normal »** : exception pré-remplie, limitée à une ressource et un acteur, avec expiration. **Page Règles** : les plus bruyantes et celles qui n'ont jamais rien attrapé | 2 | `alerts.suppressed_by`, `incident_activity` |
| Dependabot, « machine à bruit » ; l'analyse d'accessibilité de GitHub est en préversion, limitée à JS/TS et à Enterprise Cloud | **Vulnérabilités qui comptent** : 300 alertes réduites à 3 en croisant dépendance de prod ou de dev, présence dans le catalogue CISA KEV et exposition à Internet, avec la suite à faire | 2 | Catalogue KEV (étape 2.7), `agents/rules.py` |
| Un prestataire parti en 2023 gardait VPN et droits admin | **Page Accès** : qui a accès à quoi et depuis quand ; clés AWS inutilisées depuis 90 jours. **Bouton « Départ de X »**, qui alimente aussi la preuve de revue d'accès SOC 2 | 3 | `incident_entities`, `memberships` |
| Un MDR perçu comme une case à cocher de conformité, avec des menaces ratées | **Page Couverture** : ce que ClearSOC voit et ne voit pas. **Pièges (canary tokens)** : fausses clés AWS ou GitHub, zéro faux positif. **Rayon d'impact** d'une clé fuitée | 2 (pièges) puis 3 | Règles OCSF, `ingest()` |

## Notés à l'étape 3.3 (géolocalisation, rien de codé)

Rattaché à la page **Accès et départ**.

- **Inventaire durable des identifiants et règle de clé dormante.**
  - **Inventaire** : pour chaque clé, créateur, date de création, moyen de création (CI,
    infrastructure as code, console manuelle), origine, dernier usage. Conservé au-delà de la
    purge des événements bruts (7 jours) : c'est une table à part, pas une vue sur les
    événements.
  - **Jugement avec toute l'histoire de la clé**, pas seulement la fenêtre de 15 minutes de la
    corrélation : chaque usage est lu à la lumière de ce que l'inventaire sait de la clé.
  - **Règle « clé dormante qui se réveille »** au niveau **Attention**. Elle passe **Critique**
    en combinaison avec : clé exposée, création d'autres accès, accès à des données sensibles.
  - **Liste d'hygiène hebdomadaire, sans notification** : clés de plus de 90 jours, jamais
    tournées, créées à la main, inutilisées.
  - **Le pays n'est jamais un critère à lui seul** : un attaquant peut créer la clé depuis le
    pays de sa cible et ne l'utiliser que des mois plus tard. (Cohérent avec la décision 3.3 :
    le pays ne sert qu'à l'affichage.)

## Ordre de priorité (rapport effet sur coût)

1. **Action GitHub ClearSOC** (ci-dessus) : comble l'absence de secret scanning gratuit sur les dépôts privés, avec l'infrastructure de la Phase 1 (webhook signé).
2. **Pièges** : quelques jours de travail, zéro faux positif, et la meilleure démo possible (planter une clé, l'utiliser, voir l'alerte en 30 secondes).
3. **Facture anormale et silence suspect** : propres aux développeurs, absents des SOC abordables.
4. **Vulnérabilités qui comptent** : prolonge le catalogue KEV déjà prévu.
5. **Accès et départ** : renforce aussi l'export de preuves SOC 2.
6. **« C'est normal », préavis d'activité, budget de réveils** : la réponse directe à la plainte la plus fréquente.

## Où chaque fonctionnalité se branche

| Fonctionnalité | Emplacement |
|---|---|
| Action GitHub ClearSOC | Dépôt séparé de l'action ; réception par `routers/webhook.py` et `clearsoc_connectors/webhook.py` (mapping) |
| Pièges | `packages/connectors/` (source interne `canary`), règle `R-CANARY-USED` dans `agents/rules.py` |
| Facture anormale | `packages/connectors/aws.py` (lecture du coût), règle dans `agents/rules.py` |
| Silence suspect | `agents/poller.py`, règle « aucun événement depuis X » |
| Préavis, « C'est normal », budget de réveils | `agents/triage.py` (étape de suppression), nouvelle table des exceptions, page Règles |
| Vulnérabilités qui comptent | `agents/rules.py` et catalogue KEV |
| Accès et départ | `incident_entities`, `memberships`, nouveau routeur `routers/access.py` |
| Couverture | Page front lue depuis `GET /connectors` |

## Notes issues de la relecture des textes (2026-11-08)

- **Vulnérabilités qui comptent : croiser les CVE d'une ressource avec ses incidents.** Une CVE
  pèse plus lourd quand la même ressource est attaquée. Exemple du scénario `night` :
  bastion-prod-01 porte CVE-2024-6387 (regreSSHion, inc-1004) **et** subit un brute force suivi
  d'une connexion réussie (inc-1005). En Phase 1, les deux incidents restent séparés (plus de
  15 minutes d'écart) et rien ne les rapproche.
- **Niveaux à rediscuter avec les règles de Phase 2** :
  - une ressource exposée **et** attaquée (exposition publique + brute force corrélé, sans
    connexion réussie) reste au niveau Attention ;
  - une faille présente au catalogue CISA KEV reste au niveau Attention (R-VULN-HIGH ou
    R-VULN-CRITICAL), comme toute vulnérabilité.

## Barre latérale cible

Incidents, Sources, Accès, Vulnérabilités, Pièges, Règles, Couverture, Rapports.

## Sources

- Tines, burnout des analystes SOC : https://www.tines.com/blog/why-soc-burnout-persists-even-as-security-teams-add-more-tools/
- Reddit, alertes de 2 h et Splunk : https://reddit.sentinel-team.org/posts/1s0xjoh/snapshots/2026-03-22T22%3A36%3A20.196743Z
- Reddit, cercle vicieux du tuning : https://reddit.sentinel-team.org/posts/1rjswft/snapshots/2026-03-06T23%3A28%3A09.928764Z
- Reddit, avis sur Arctic Wolf : https://reddit.sentinel-team.org/posts/1refh38/snapshots/2026-02-28T00%3A40%3A02.980228Z
- Reddit, accès d'un ancien prestataire : https://reddit.sentinel-team.org/posts/1skauc1/snapshots/2026-04-13T16%3A03%3A22.312809Z
- PeerSpot, GuardDuty : https://www.peerspot.com/questions/what-needs-improvement-with-amazon-guardduty
- HackerNoon, clé AWS fuitée : https://hackernoon.com/how-a-leaked-aws-key-burned-$10k-in-48-hours-and-why-cost-explorer-missed-it
- The Register, Dependabot : https://www.theregister.com/2026/02/24/github_dependabot_noise_machine/
- GitHub, accessibilité Dependabot : https://github.blog/changelog/2026-10-28-prioritize-dependabot-alerts-with-reachability-analysis/
- 6clicks, limites de Vanta : https://www.6clicks.com/resources/blog/understanding-vantas-limitations-insights-from-real-user-experiences