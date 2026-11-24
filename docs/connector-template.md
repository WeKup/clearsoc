# Ajouter un connecteur

> Premier jet (étape 2.5), complété aux étapes 3.1 (GitHub) et 3.2 (AWS).
> Exemples complets : `clearsoc_connectors/github.py` (API HTTP, httpx) et `clearsoc_connectors/aws.py` (SDK, boto3), avec leurs tests. Outils communs : `clearsoc_connectors/sanitize.py`.

Un connecteur fait trois choses : **s'authentifier, récupérer des événements, les traduire en OCSF**. Tout le reste (retry, limite de débit, reprise du backfill, statut de la source, écriture en base, publication, déduplication, corrélation, UI) est fourni par le socle. S'il faut toucher aux agents pour ajouter une source, c'est que le connecteur fait trop.

## 1. Fichiers à créer

| Fichier | Contenu |
|---|---|
| `packages/connectors/clearsoc_connectors/<service>.py` | La classe du connecteur |
| `packages/connectors/tests/test_<service>.py` | Ses tests (section 6) |
| `packages/connectors/tests/fixtures/<service>/*.json` | Réponses d'API **enregistrées**, anonymisées |
| `packages/shared/clearsoc_shared/enums.py` | La valeur dans `Service` (et la contrainte `ck_sources_service_valid` par migration) |
| `packages/connectors/clearsoc_connectors/registry.py` | Une ligne dans `_CONNECTORS` |
| `apps/web/src/lib/services.ts` | L'entrée côté front (étape 3.5) : libellé, logo monochrome, champs du formulaire, texte d'aide |

## 2. La classe

```python
class AcmeConnector(BaseConnector):
    SERVICE = Service.ACME
    DISPLAY_NAME = "Acme"
    REQUIRED_PERMISSIONS = (
        Permission("alerts:read", "Lire les alertes de sécurité, sans pouvoir les modifier."),
    )
    RATE_LIMIT = RateLimit(max_calls=30, per_seconds=60)  # en dessous de la limite de l'API
    POLL_INTERVAL = timedelta(minutes=5)
    BACKFILL_DAYS = 90  # ce que l'API permet, 90 au plus

    async def connect(self) -> None: ...  # client HTTP, hôtes en liste blanche
    async def validate_permissions(self) -> PermissionReport: ...
    async def fetch_page(self, *, since, cursor, backfill) -> Page: ...
    def normalize(self, record: RawRecord) -> OcsfEvent: ...
    async def disconnect(self) -> None: ...
```

- **`REQUIRED_PERMISSIONS`** : la liste **exacte** de ce qui est demandé, chacune avec une phrase qui dit pourquoi (20 caractères au moins, vérifié au démarrage). Elle est publiée telle quelle par `GET /connectors` : c'est la promesse faite au client. Un connecteur en `POLL` sans permission déclarée est refusé par le registre.
- **`validate_permissions`** : vérifier ce qui est vérifiable (scopes d'un jeton, simulation de politique IAM) et refuser une credential qui a des droits d'écriture **détectables**. Dire honnêtement ce qui ne l'est pas (risque R-3).
- **`fetch_page`** : **une** page, et le curseur de la suivante (`None` = fin). Le curseur est opaque pour le socle, mais doit être une chaîne JSON-sérialisable et stable : il est sauvegardé en base après chaque page. `backfill=True` pour l'historique, `False` pour le polling courant.
- **`normalize`** : fonction pure, sans réseau. Lève `ValueError` ou `OcsfValidationError` pour un événement inexploitable : il est écarté et compté, la synchronisation continue.
- Appels supplémentaires dans `fetch_page` (détail d'un finding…) : les faire passer par `await self.call(...)` pour bénéficier de la limite de débit et du retry.

## 3. Erreurs

| Situation | Lever | Effet |
|---|---|---|
| Timeout, 5xx, limite de débit de la source | `TransientError(message, retry_after=…)` | Retry avec backoff exponentiel et gigue (`RETRY`), `retry_after` respecté jusqu'à 15 min |
| Credential révoquée, droits retirés, fonctionnalité **indispensable** absente | `PermanentError(message)` | Pas de retry, source en `error` |
| Service désactivé chez le client (GuardDuty sans détecteur dans la région) | `report_feature(nom, available=False, message=…)` | Comme une fonctionnalité facultative : source `online`, `notice`, autres flux continués |
| Fonctionnalité **facultative** absente de l'offre ou du jeton (secret scanning sans Secret Protection, journal d'audit hors Enterprise) | `await self.report_feature(nom, available=False, message=…)`, puis passer au flux suivant | La source reste `online` ; le message est publié dans `ApiSource.notice` (`feature_notice`) ; les autres flux continuent. Il disparaît dès que la fonctionnalité répond (`available=True`) |
| Bug | (rien) | Source en `error` avec un message générique, l'exception remonte |

Le message est **montré à l'utilisateur** et stocké dans `sources.error` : il doit dire quoi faire (« Le jeton a expiré. Créez-en un nouveau avec le scope `security_events`. »). Il ne doit **jamais** contenir de secret, d'URL signée ni de réponse brute de l'API. Le texte d'une exception non prévue n'est jamais stocké ni logué, seulement son type.

## 4. Mapping vers OCSF

Remplir le sous-ensemble de `clearsoc_shared/ocsf.py` et rien d'autre (tout champ inconnu est refusé) :

| Champ | Règle |
|---|---|
| (tout texte) | Passe par `sanitize.text` / `sanitize.trim` : caractères invisibles retirés, secrets masqués, longueur bornée. |
| `class_uid`, `category_uid`, `activity_id` | Classe OCSF officielle la plus proche (Detection Finding 2004, Vulnerability Finding 2002, Authentication 3002…). Pas de valeur inventée. |
| `severity_id` | Sévérité de la source traduite en 0–6. Elle ne décide pas seule de la sévérité finale : ce sont les règles R-… (2.6). |
| `status_id` | Issue de l'activité : `2` (échec) pour une connexion refusée. Sans lui, R-BRUTEFORCE ne compte rien. |
| `time` | Date de l'événement chez la source, avec fuseau. Jamais l'heure de réception si la source en fournit une. |
| `message` | Une phrase lisible, tronquée par le schéma. |
| `actor`, `src_endpoint`, `resource` | Qui, d'où, sur quoi. Ces champs alimentent la corrélation entre sources. |
| `finding` | Titre, types, CVSS, CVE pour les vulnérabilités et secrets. |
| `vulnerabilities[].cve.uid` | **La CVE, toujours ici** quand la source la donne (champ structuré, jamais extraite d'un titre), et la même dans `finding.cve_uids` (lue par les templates). |
| `metadata` | `service`, `product`, et **`original_event_id`** (indispensable à la déduplication). Le même événement lu par deux chemins (région de la source et us-east-1) doit garder le même identifiant. |
| `finding.uid` | Identité du finding chez la source, **stable d'une mise à jour à l'autre** (identifiant GuardDuty). Une réémission du même finding est rattachée sans nouvelle notification si la sévérité ne monte pas. |

Le payload brut est conservé dans `raw_events.payload` (borné : profondeur 6, 64 clés par objet, 256 Ko). Une réponse d'API dépasse vite ces bornes (l'objet `repository` de GitHub a plus de 64 clés) : le connecteur la **réduit aux champs qu'il utilise** avant de la confier au socle (`raw_record` de GitHub), en nettoie les textes et y **masque tout secret** (un secret détecté n'entre jamais en clair dans le payload). Rien de ce qui n'est pas mappé n'est interprété.

**Une alerte fermée** (corrigée, ignorée, résolue) reste une information : pas de `cvss_score`, pas de type `secret-exposed`, `severity_id = 1`, `activity_id = 3` (Close). Sinon les règles la traiteraient comme une alerte ouverte.

**Textes** : `finding.title` et `message` en français, construits à partir des champs structurés. Un titre en anglais de la source (résumé d'un avis GHSA, nom d'un type de secret) n'est pas repris.

Les agents ne lisent que l'OCSF : **aucune logique propre à la source** ne doit être nécessaire en aval. Si une règle a besoin d'une information, elle doit exister dans l'OCSF.

**Ce que lisent les règles du Triage** (`apps/agents/clearsoc_agents/rules.py`). Pour qu'un événement soit classé, le connecteur doit produire exactement ces valeurs (constantes dans `clearsoc_shared/ocsf.py`) :

| Règle | Sévérité | Condition OCSF |
|---|---|---|
| R-SECRET-EXPOSED | critique | `category_uid = 2` et `finding.types` contient `secret-exposed` (`FindingType.SECRET_EXPOSED`) |
| R-BRUTEFORCE-SUCCESS | critique | `class_uid = 3002`, `status_id = 1` (connexion réussie), IP source : plus de 10 échecs de la même IP dans l'organisation sur les 5 minutes qui précèdent |
| R-VULN-CRITICAL | warning | `class_uid = 2002` et `finding.cvss_score ≥ 9` |
| R-VULN-HIGH | warning | `class_uid = 2002` et `7 ≤ finding.cvss_score < 9` |
| R-SOURCE-HIGH | critique | `severity_id ≥ 4`, hors `class_uid = 2002` |
| R-PUBLIC-EXPOSURE | warning | `category_uid = 2` et `finding.types` contient `public-exposure` |
| R-BRUTEFORCE | warning | `class_uid = 3002`, `status_id = 2`, IP source : plus de 10 en 5 min |

Un événement qui ne correspond à aucune règle devient une alerte `info`. Une vulnérabilité sans `cvss_score` reste `info` : ne pas inventer de score.

**Identifiant d'une credential** : au moment où la valeur COMPLÈTE est lue, avant tout masquage, `protect_credential(valeur, self.context.entity_salt)` (`clearsoc_shared/fingerprint.py`) donne `masked` → `credential_uid` (affichage) et `fingerprint` → `credential_fingerprint` (corrélation, HMAC-SHA256 salé par organisation). La valeur complète n'est ensuite conservée nulle part. Un masque seul ne corrèle jamais (deux clés peuvent le partager) : sans valeur complète, pas d'empreinte, pas de corrélation. GitHub (3.1) le fait pour le secret détecté ; AWS (3.2) le fera pour `accessKeyId`, et la même clé donnera la même empreinte des deux côtés.

**Ce qui relie deux alertes en un incident** (Analyst, `correlation.py`) : la même IP source, la même ressource (`resource.uid`, sinon `resource.name`) ou la même credential (`finding.credential_fingerprint` d'un secret exposé, `actor.credential_fingerprint` d'un appel), sur 15 minutes. Pour que la clé exposée et son usage se rejoignent, le connecteur doit empreinter **le même identifiant des deux côtés** (l'ID complet de la clé d'accès, jamais son secret), avec `protect_credential`. Seule l'empreinte salée par organisation est conservée.

**Ce qui place une attaque sur la carte** (Analyst, D-16) : une alerte critique ou warning, avec une IP source publique, dont le type se lit dans l'OCSF. Échec d'authentification (`class_uid = 3002`, `status_id = 2`) ou R-BRUTEFORCE → brute force ; `finding.types` contenant `recon` → scan, `ddos` → DDoS, `api-abuse` → abus d'API. L'origine vient de `src_endpoint.geo` si le connecteur la connaît, sinon de la géolocalisation locale (3.3). La cible est la région de la source (`sources.region`, table `clearsoc_shared/regions.py`).

**Ce que lisent les templates de texte** (`apps/agents/clearsoc_agents/llm/templates/`, 2.7). Un template n'écrit jamais un fait absent des données : un champ non rempli, c'est une phrase en moins. Tous ces champs sont facultatifs, mais chacun rend le texte plus précis :

| Champ OCSF | Ce qu'il permet d'écrire | Exemple de source |
|---|---|---|
| `finding.title` | Le constat de la source, cité, et le titre de l'incident. **En français** quand le connecteur connaît le type de finding (types GuardDuty, secret scanning) ; tel quel pour un avis de sécurité (titre GHSA). | « Clé d'accès AWS exposée dans un commit public » |
| `finding.credential_uid` | Le secret exposé, **masqué par le connecteur** (`AKIA••••MPLE`, `protect_credential`). Son préfixe donne le type de secret et les gestes de révocation (`clearsoc_shared/credentials.py`). Ne sert pas à corréler. | ID de la clé d'accès |
| `finding.credential_fingerprint`, `actor.credential_fingerprint` | Rien à l'écran : la corrélation entre une clé exposée et son usage. Empreinte salée de la valeur complète (`protect_credential`). | secret de l'alerte, `accessKeyId` |
| `finding.validity` | `active` ou `inactive`, si la source vérifie le secret. Sans lui, aucun texte ne dit qu'un secret est valide. | `validity` du secret scanning |
| `finding.file_path`, `finding.commit_uid` | Où le secret ou la dépendance a été trouvé : « dans le fichier config/.env (commit a3f9c1e) ». | emplacement de l'alerte, manifeste Dependabot |
| `resource.visibility` | `public`, `private`, `internal` : la raison « le dépôt est public ». | visibilité du dépôt |
| `finding.package` (`name`, `version`, `fixed_in_version`) | « sharp 0.32.5 → corrigé en 0.32.6 » et l'étape de mise à jour. Sans `fixed_in_version`, le playbook propose une mitigation. | dépendance de l'alerte Dependabot, paquet Inspector |
| `actor.credential_uid` | La clé utilisée par l'acteur (masquée) : « avec la clé AKIA••••MPLE ». | `accessKeyId` d'un finding |
| `count`, `start_time`, `end_time` | Le volume et la durée d'une activité agrégée : « 214 lectures en 3 minutes ». | compteur et fenêtre d'un finding GuardDuty |
| `src_endpoint.geo.country_name` | Le pays de l'adresse : « 198.51.100.23 (Pays-Bas) ». | géolocalisation (3.3) |
| `finding.types` contient `exfiltration` | Choisit le texte « lecture massive » pour un finding jugé grave (R-SOURCE-HIGH). Ne change pas la sévérité. | `Exfiltration:S3/*` |

Le catalogue CISA KEV n'est pas un champ : les templates le consultent eux-mêmes (instantané local) à partir de `finding.cve_uids`.

## 5. Types d'événements : 5 au minimum

Chaque connecteur couvre au moins 5 types d'événements, chacun avec son `event_type` (`<service>.<objet>.<action>`, minuscules) et sa fixture. Exemple GitHub (D-12) : secret détecté, secret résolu ou révoqué, alerte Dependabot ouverte, alerte Dependabot corrigée ou ignorée, événement d'audit log.

## 6. Tests attendus

Aucun appel réseau en test : réponses enregistrées (`httpx.MockTransport` pour HTTP, comme `github_support.FakeGithub` ; pour un SDK, de faux clients pour les réponses malformées, `aws_support.FakeAws`, et le `Stubber` de botocore pour vérifier les paramètres contre le modèle officiel, `aws_support.StubbedAws`). Tests réels facultatifs sous un marqueur (`-m live_<service>`), avec des variables d'environnement dédiées.

- [ ] `normalize` : un test par type d'événement, contre sa fixture (champs OCSF exacts).
- [ ] Un événement malformé est écarté sans arrêter la synchronisation.
- [ ] Pagination : toutes les pages sont lues, le curseur avance.
- [ ] Backfill interrompu puis repris : aucune page déjà ingérée n'est relue (voir `test_base_connector.py`).
- [ ] `TransientError` sur 429/5xx avec `retry_after` lu dans la réponse ; `PermanentError` sur 401/403 avec un message actionnable.
- [ ] `validate_permissions` refuse une credential en écriture (simulée).
- [ ] Hôte hors liste blanche refusé.
- [ ] Aucun secret dans les logs ni dans `sources.error` (capture des logs).
- [ ] Le registre accepte la classe (`check_connector`) et `describe_connectors()` publie ses permissions.
- [ ] Contrat OCSF sur chaque événement produit (relu à l'identique par `parse_ocsf`) et classification attendue par les règles du Triage.
- [ ] Propriétés (Hypothesis) : pour une réponse quelconque, `normalize` refuse (`ValueError`) ou produit un événement valide, sans aucun secret planté en clair.
- [ ] Fonctionnalité facultative absente : source `online`, message dans `notice`, les autres flux lus.
- [ ] Limite de débit de la source (`Retry-After`, en-têtes propres à la source) bornée et respectée.

## 7. Ce qu'on ne fait jamais dans un connecteur

- Écrire dans `raw_events` ou publier sur Redis directement : **tout passe par `ingest()`** (un test d'architecture le vérifie).
- Prendre l'organisation ailleurs que dans `context.source`.
- Laisser l'utilisateur ou l'environnement choisir un endpoint : une région en liste blanche, l'endpoint officiel déduit par le SDK et vérifié à la connexion (AWS : `ignore_configured_endpoint_urls`, ni FIPS ni dual-stack).
- Laisser un SDK faire ses propres reprises (botocore : `total_max_attempts: 1`) ou journaliser ses requêtes signées (fixer ses loggers à WARNING : botocore écrit l'en-tête `Authorization` en DEBUG).
- Suivre une URL lue dans un événement ou une réponse (SSRF), y compris un en-tête `Link` de pagination : n'en garder que le curseur et reconstruire l'URL. Vérifier l'hôte de chaque requête avant d'y ajouter la credential, ne suivre aucune redirection, borner délais, taille de réponse et nombre de pages.
- Lancer un sous-processus.
- Garder des credentials en clair hors de `context.credentials`, ou les loguer.

## Cas particulier : connecteur en push

Une source qui **envoie** ses événements (webhook) déclare `MODE = ConnectorMode.PUSH`, n'a pas de `REQUIRED_PERMISSIONS` (on ne lit rien chez le client), et `poll()` / `backfill()` lui sont refusés. La vérification de l'appel entrant (signature, anti-rejeu, limites) est faite par l'API : voir `apps/api/clearsoc_api/routers/webhook.py` et `scripts/webhook_demo.py`.
