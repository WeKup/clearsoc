# Aperçu des textes d'incident (provider `template`)

> Généré par `uv run python -m scripts.preview_texts`. Ne pas modifier à la main.
> Catalogue CISA KEV : instantané 2026.11.06 (publié le 6 nov. 2026).

## Scénario `night`

Nuit mixte : 2 incidents critiques, 5 à surveiller, le reste en information. Deux sources restent sans incident (« RAS sur 2 sources »).

### inc-1000 · Attention · CVE-2023-4863 : sharp vulnérable dans acme-corp/web-app

Titre brut de la source (alerte déclencheuse) : sharp vulnerability in libwebp dependency CVE-2023-4863

Template : `vuln_critical` · règles : R-VULN-HIGH · 1 alerte · sources : acme-corp · détecté le 31 oct. 22:30:41 UTC

**Ce qui s'est passé**

Le dépôt acme-corp/web-app utilise sharp 0.32.5 (services/image-renderer/package.json), vulnérable à CVE-2023-4863 (CVSS 8,8). L'alerte a été remontée par la source acme-corp à 22:30 UTC.

**Impact**

La faille est exploitée par des attaquants (catalogue CISA KEV) : la mise à jour du paquet sharp ne doit pas attendre.

**Composant concerné**

```
sharp 0.32.5 → corrigé en 0.32.6
CVE-2023-4863 · CVSS 8,8
acme-corp/web-app · services/image-renderer/package.json
CISA KEV · ajoutée le 13 sept. 2023
```

**Pourquoi c'est suspect**

1. [R-VULN-HIGH] Le score CVSS de CVE-2023-4863 est de 8,8 sur 10, dans la tranche haute (7 à 9) : une faille sérieuse, sans être du plus haut niveau.
2. [fact:kev] CVE-2023-4863 figure au catalogue CISA des vulnérabilités activement exploitées depuis le 13 sept. 2023 : des attaques réelles l'utilisent.
3. [fact:fix-available] Une version corrigée existe (sharp 0.32.6) : la correction ne dépend que d'une mise à jour de votre côté.
4. [fact:severity] Une vulnérabilité est un risque à corriger, pas une attaque en cours, et ClearSOC n'a reçu aucun signal d'exploitation sur cette ressource, d'où le niveau Attention.

**Playbook**

1. **Mettre à jour sharp** — Passez sharp de 0.32.5 à 0.32.6 ou plus récent dans services/image-renderer/package.json, puis régénérez le fichier de verrouillage des dépendances.
2. **Redéployer** — Reconstruisez et redéployez ce qui est construit depuis acme-corp/web-app, puis vérifiez la version réellement en production.
3. **Chercher des traces d'exploitation** — La faille étant activement exploitée, examinez les journaux des services construits à partir du dépôt acme-corp/web-app sur toute la période où la version vulnérable était en production.
4. **Chercher les autres copies** — Recherchez sharp 0.32.5 dans vos autres dépôts, images et machines : la même version peut être embarquée ailleurs.
5. **Automatiser les correctifs** — Activez les propositions automatiques de mise à jour de sécurité, pour que les prochaines versions corrigées arrivent sans attendre une alerte.

### inc-1001 · Attention · Instance analytics-db-01 exposée publiquement, brute force depuis 192.0.2.150

Titre brut de la source (alerte déclencheuse) : Port PostgreSQL 5432 ouvert à 0.0.0.0/0 par la règle allow-postgres-debug

Template : `public_exposure` · règles : R-PUBLIC-EXPOSURE, R-BRUTEFORCE · 2 alertes · sources : acme-analytics-prod · détecté le 31 oct. 22:58:10 UTC

**Ce qui s'est passé**

L'instance analytics-db-01 est exposée à Internet depuis 22:58 UTC : la source signale « Port PostgreSQL 5432 ouvert à 0.0.0.0/0 par la règle allow-postgres-debug ». Sept minutes plus tard, 192.0.2.150 a dépassé le seuil de brute force sur la même ressource, avec au moins 85 échecs d'authentification en 5 minutes.

**Impact**

L'exposition est déjà visée : 192.0.2.150 essaie des mots de passe sur l'instance analytics-db-01. Tant que l'exposition dure, l'accès repose sur la solidité de ces mots de passe.

**Ressource exposée**

```
analytics-db-01
constat : « Port PostgreSQL 5432 ouvert à 0.0.0.0/0 par la règle allow-postgres-debug »
modifié par m.leroy@acme.example · 31 oct. 22:58:10 UTC
192.0.2.150 · au moins 85 échecs en 5 min
```

**Pourquoi c'est suspect**

1. [R-PUBLIC-EXPOSURE] La configuration rend l'instance analytics-db-01 accessible à tout Internet (« Port PostgreSQL 5432 ouvert à 0.0.0.0/0 par la règle allow-postgres-debug »), ce qui est rarement voulu hors d'un site public.
2. [R-BRUTEFORCE] L'exposition est déjà visée : 192.0.2.150 a dépassé le seuil de brute force (10 échecs en 5 minutes) 7 minutes après l'ouverture, sur la même ressource.
3. [fact:no-auth-success] Aucune connexion réussie depuis 192.0.2.150 n'a été remontée, d'où le niveau Attention.

**Playbook**

1. **Fermer l'accès public** — Restreignez les règles qui ouvrent l'instance analytics-db-01 à tout Internet aux seules adresses qui en ont besoin (réseau interne, VPN).
2. **Bloquer 192.0.2.150** — Refusez 192.0.2.150 au pare-feu, puis changez les mots de passe des comptes de l'instance analytics-db-01.
3. **Auditer les accès depuis 22:58 UTC** — Parcourez les journaux d'accès de l'instance analytics-db-01 depuis 22:58 UTC pour repérer toute connexion venant de l'extérieur.
4. **Corriger à la source** — Retrouvez le changement qui a ouvert l'accès (m.leroy@acme.example) et corrigez-le là où il est défini (code d'infrastructure, console), sinon il reviendra au prochain déploiement.
5. **Empêcher la récidive** — Ajoutez un contrôle qui refuse toute ressource publique avant déploiement (politique d'organisation ou vérification en CI).

### inc-1002 · Attention · Brute force depuis 203.0.113.77 (compte cloud 412958307716)

Titre brut de la source (alerte déclencheuse) : Échecs d'authentification répétés depuis la même adresse IP

Template : `ssh_bruteforce` · règles : R-BRUTEFORCE · 3 alertes · sources : prod-eu-west-3 · détecté le 31 oct. 23:49:33 UTC

**Ce qui s'est passé**

De 23:49 à 23:58 UTC, 203.0.113.77 (Viêt Nam) a enchaîné les échecs d'authentification sur le compte cloud 412958307716, avec au moins 231 échecs en 5 minutes. Aucune connexion réussie depuis cette adresse n'a été remontée par vos sources.

**Impact**

Un compte protégé par un second facteur résiste à cette attaque ; un compte à mot de passe seul peut céder à la prochaine tentative.

**Activité observée**

```
203.0.113.77 (Viêt Nam)
au moins 231 échecs en 5 min · seuil 10
cible : le compte cloud 412958307716
aucune connexion réussie remontée
```

**Pourquoi c'est suspect**

1. [R-BRUTEFORCE] Le volume dépasse l'erreur humaine : au moins 231 échecs en 5 minutes depuis la même adresse, pour un seuil de 10.
2. [fact:repeated] L'attaque dure : le seuil a été franchi à 3 reprises en 9 minutes (de 23:49 à 23:58 UTC). Ce n'est pas un pic isolé.
3. [fact:no-auth-success] Aucune connexion réussie depuis 203.0.113.77 n'a été remontée, d'où le niveau Attention.

**Playbook**

1. **Bloquer 203.0.113.77** — Refusez 203.0.113.77 au pare-feu ou dans les règles d'accès qui protègent le compte cloud 412958307716, le temps de l'enquête.
2. **Vérifier les comptes visés** — Contrôlez que les utilisateurs visés sur le compte cloud 412958307716 ont un mot de passe robuste et un second facteur ; désactivez ceux qui ne servent plus.
3. **Chercher une connexion réussie** — Recherchez dans les journaux du compte cloud 412958307716 toute authentification réussie depuis 203.0.113.77, de 23:49 à 23:58 UTC et dans les jours précédents.
4. **Réduire la surface** — Le compte cloud 412958307716 accepte des tentatives venues d'Internet : limitez son accès aux adresses de confiance (VPN, réseau interne).
5. **Bloquer automatiquement** — Activez un blocage automatique après quelques échecs (fail2ban, verrouillage de compte) pour arrêter la prochaine vague sans intervention.

### inc-1003 · Attention · Bucket acme-prod-exports exposé publiquement

Titre brut de la source (alerte déclencheuse) : Bucket lisible par tous : la politique autorise s3:GetObject à n'importe quel principal

Template : `public_exposure` · règles : R-PUBLIC-EXPOSURE · 1 alerte · sources : prod-eu-west-3 · détecté le 1er nov. 00:41:12 UTC

**Ce qui s'est passé**

Depuis 00:41 UTC, le bucket acme-prod-exports est exposé publiquement, d'après le constat « Bucket lisible par tous : la politique autorise s3:GetObject à n'importe quel principal ». La modification est attribuée à deploy-bot.

**Impact**

Tant que l'exposition dure, le bucket acme-prod-exports est à la portée de n'importe quel scanner d'Internet.

**Ressource exposée**

```
acme-prod-exports
constat : « Bucket lisible par tous : la politique autorise s3:GetObject à n'importe quel… »
modifié par deploy-bot · 1er nov. 00:41:12 UTC
```

**Pourquoi c'est suspect**

1. [R-PUBLIC-EXPOSURE] La configuration rend le bucket acme-prod-exports accessible à tout Internet (« Bucket lisible par tous : la politique autorise s3:GetObject à n'importe quel principal »), ce qui est rarement voulu hors d'un site public.
2. [fact:actor] Le changement est identifié : il vient de deploy-bot à 00:41 UTC, ce qui permet de retrouver le déploiement ou la personne en cause.
3. [fact:severity] ClearSOC n'a reçu aucun signal d'accès malveillant au bucket acme-prod-exports, d'où le niveau Attention.

**Playbook**

1. **Fermer l'accès public** — Réactivez le blocage de l'accès public sur acme-prod-exports et retirez toute règle de la politique du bucket qui autorise tout le monde.
2. **Auditer les accès depuis 00:41 UTC** — Parcourez les journaux d'accès du bucket acme-prod-exports depuis 00:41 UTC pour repérer toute lecture ou écriture venant de l'extérieur.
3. **Corriger à la source** — Retrouvez le changement qui a ouvert l'accès (deploy-bot) et corrigez-le là où il est défini (code d'infrastructure, console), sinon il reviendra au prochain déploiement.
4. **Évaluer les données exposées** — Listez ce que contient le bucket acme-prod-exports ; s'il s'agit de données personnelles, prévenez votre DPO.
5. **Empêcher la récidive** — Ajoutez un contrôle qui refuse toute ressource publique avant déploiement (politique d'organisation ou vérification en CI).

### inc-1004 · Attention · CVE-2024-6387 : openssh-server vulnérable dans bastion-prod-01

Titre brut de la source (alerte déclencheuse) : CVE-2024-6387 - openssh-server

Template : `vuln_critical` · règles : R-VULN-HIGH · 1 alerte · sources : prod-eu-west-3 · détecté le 1er nov. 01:04:00 UTC

**Ce qui s'est passé**

La vulnérabilité CVE-2024-6387 (CVSS 8,1) touche openssh-server 1:9.2p1-2+deb12u2, utilisé par l'instance bastion-prod-01. L'alerte a été remontée par la source prod-eu-west-3 à 01:04 UTC.

**Impact**

Faille de gravité élevée : le risque réel dépend de ce qui peut atteindre le paquet openssh-server sur l'instance bastion-prod-01. Aucune exploitation n'est recensée au catalogue CISA KEV.

**Composant concerné**

```
openssh-server 1:9.2p1-2+deb12u2 → corrigé en 1:9.2p1-2+deb12u3
CVE-2024-6387 · CVSS 8,1
bastion-prod-01
```

**Pourquoi c'est suspect**

1. [R-VULN-HIGH] Le score CVSS de CVE-2024-6387 est de 8,1 sur 10, dans la tranche haute (7 à 9) : une faille sérieuse, sans être du plus haut niveau.
2. [fact:not-kev] CVE-2024-6387 ne figure pas au catalogue CISA des vulnérabilités exploitées (instantané du 6 nov. 2026) : aucune exploitation n'y est recensée.
3. [fact:fix-available] Une version corrigée existe (openssh-server 1:9.2p1-2+deb12u3) : la correction ne dépend que d'une mise à jour de votre côté.
4. [fact:severity] Une vulnérabilité est un risque à corriger, pas une attaque en cours, et ClearSOC n'a reçu aucun signal d'exploitation sur cette ressource, d'où le niveau Attention.

**Playbook**

1. **Mettre à jour openssh-server** — Installez openssh-server 1:9.2p1-2+deb12u3 ou plus récent sur l'instance bastion-prod-01 avec le gestionnaire de paquets du système.
2. **Redémarrer le service** — Après la mise à jour, redémarrez les services qui utilisent le paquet openssh-server sur l'instance bastion-prod-01, puis vérifiez la version chargée.
3. **Évaluer l'exposition** — Vérifiez si la partie vulnérable du paquet openssh-server est atteignable depuis Internet sur l'instance bastion-prod-01, et notez la conclusion dans l'incident.
4. **Chercher les autres copies** — Recherchez openssh-server 1:9.2p1-2+deb12u2 dans vos autres dépôts, images et machines : la même version peut être embarquée ailleurs.
5. **Automatiser les correctifs** — Activez les propositions automatiques de mise à jour de sécurité, pour que les prochaines versions corrigées arrivent sans attendre une alerte.

### inc-1005 · Critique · Connexion réussie après brute force depuis 203.0.113.42 (bastion-prod-01)

Titre brut de la source (alerte déclencheuse) : Échecs d'authentification répétés depuis la même adresse IP

Template : `ssh_bruteforce` · règles : R-BRUTEFORCE-SUCCESS, R-BRUTEFORCE · 2 alertes · sources : prod-eu-west-3 · détecté le 1er nov. 02:20:20 UTC

**Ce qui s'est passé**

De 02:20 à 02:24 UTC, 203.0.113.42 (Chine) a enchaîné les échecs d'authentification sur l'instance bastion-prod-01, avec au moins 150 échecs en 5 minutes. Une connexion a ensuite réussi depuis la même adresse à 02:25 UTC sur le compte deploy.

**Impact**

Une connexion a réussi après une série d'échecs : considérez le compte deploy comme compromis tant que cette connexion n'est pas expliquée.

**Activité observée**

```
203.0.113.42 (Chine)
au moins 150 échecs en 5 min · seuil 10
cible : l'instance bastion-prod-01
connexion réussie : deploy · 1er nov. 02:25:10 UTC
```

**Pourquoi c'est suspect**

1. [R-BRUTEFORCE-SUCCESS] Une connexion a réussi depuis 203.0.113.42 à 02:25 UTC sur le compte deploy, alors que la même adresse venait de dépasser le seuil de brute force : cela peut indiquer qu'un mot de passe a été trouvé, d'où le niveau Critique.
2. [R-BRUTEFORCE] Le volume dépasse l'erreur humaine : au moins 150 échecs en 5 minutes depuis la même adresse, pour un seuil de 10.

**Playbook**

1. **Bloquer 203.0.113.42** — Refusez 203.0.113.42 au pare-feu ou dans les règles d'accès qui protègent l'instance bastion-prod-01, le temps de l'enquête.
2. **Couper la session ouverte** — Fermez les sessions éventuellement encore ouvertes par le compte deploy depuis 02:25 UTC, puis changez son mot de passe et ses clés.
3. **Examiner l'activité après la connexion** — Listez les commandes, accès et modifications du compte deploy sur l'instance bastion-prod-01 depuis 02:25 UTC.
4. **Réduire la surface** — L'instance bastion-prod-01 accepte des tentatives venues d'Internet : limitez son accès aux adresses de confiance (VPN, réseau interne).
5. **Bloquer automatiquement** — Activez un blocage automatique après quelques échecs (fail2ban, verrouillage de compte) pour arrêter la prochaine vague sans intervention.

### inc-1006 · Critique · Clé d'accès AWS exposée dans acme-corp/api-gateway puis utilisée

Titre brut de la source (alerte déclencheuse) : Clé d'accès AWS exposée dans un commit public

Template : `exposed_secret` · règles : R-SECRET-EXPOSED, R-SOURCE-HIGH · 2 alertes · sources : acme-corp, prod-eu-west-3 · détecté le 1er nov. 03:41:05 UTC

**Ce qui s'est passé**

À 03:41 UTC, une clé d'accès AWS (AKIA••••MPLE) a été repérée en clair dans le fichier config/.env du dépôt acme-corp/api-gateway (commit a3f9c1e). Huit minutes plus tard, elle a été utilisée par le compte deploy-bot depuis 198.51.100.23 (Pays-Bas), puis a servi à 214 lectures en 3 minutes sur le bucket acme-prod-uploads.

**Impact**

La clé a déjà servi depuis une adresse externe : considérez-la comme compromise et révoquez-la avant toute autre action.

**Secret concerné**

```
clé d'accès AWS · AKIA••••MPLE
acme-corp/api-gateway · config/.env
commit a3f9c1e · dépôt public · validité : active
utilisée depuis 198.51.100.23 · deploy-bot
```

**Pourquoi c'est suspect**

1. [R-SECRET-EXPOSED] Le secret est identifié (clé d'accès AWS) et il est écrit en clair dans le fichier config/.env du dépôt acme-corp/api-gateway (commit a3f9c1e). Le retirer du fichier ne suffit pas : l'historique Git en garde une copie.
2. [fact:public] Le dépôt est public : n'importe qui peut lire le commit, et des robots parcourent en continu les nouveaux commits publics à la recherche de clés.
3. [fact:active] La source a vérifié que la clé est toujours active : elle fonctionne pour quiconque l'a copiée.
4. [fact:credential] Le secret a déjà servi : AKIA••••MPLE a été utilisée par le compte deploy-bot depuis 198.51.100.23 (Pays-Bas) 8 minutes après la détection, pour 214 lectures en 3 minutes sur le bucket acme-prod-uploads.

**Playbook**

1. **Désactiver la clé d'accès** — Désactivez AKIA••••MPLE dans IAM, créez une nouvelle clé pour le même usage, puis supprimez l'ancienne une fois le remplacement vérifié.
2. **Vérifier l'usage de la clé d'accès AWS** — Listez dans CloudTrail les appels signés avec AKIA••••MPLE depuis 03:41 UTC, en priorité ceux qui ne viennent pas de vos adresses habituelles.
3. **Lister les données lues** — Exportez les journaux d'accès du bucket acme-prod-uploads depuis 03:49 UTC pour savoir exactement ce qui a été lu avec cette clé, puis repérez les données personnelles concernées.
4. **Stocker le secret hors du dépôt** — Placez la nouvelle valeur dans le gestionnaire de secrets de votre CI ou de votre hébergeur, et remplacez-la dans config/.env par une référence à ce secret.
5. **Purger l'historique Git** — Retirez le secret de l'historique du dépôt acme-corp/api-gateway à partir du commit a3f9c1e avec git filter-repo, puis demandez à l'équipe de recloner le dépôt.

## Scénario `quiet`

Nuit calme : uniquement des informations, aucun incident. L'interface doit afficher « Nuit calme ».

Aucun incident : seules des alertes d'information ont été produites.

## Scénario `ssh-bruteforce`

Brute force SSH sur le bastion de production, puis une connexion réussie depuis la même adresse.

### inc-1000 · Critique · Connexion réussie après brute force depuis 203.0.113.42 (bastion-prod-01)

Titre brut de la source (alerte déclencheuse) : Échecs d'authentification répétés depuis la même adresse IP

Template : `ssh_bruteforce` · règles : R-BRUTEFORCE-SUCCESS, R-BRUTEFORCE · 6 alertes · sources : prod-eu-west-3 · détecté le 31 oct. 23:49:45 UTC

**Ce qui s'est passé**

De 23:49 à 00:06 UTC, 203.0.113.42 (Chine) a enchaîné les échecs d'authentification sur l'instance bastion-prod-01, avec au moins 121 échecs en 5 minutes. Une connexion a ensuite réussi depuis la même adresse à 00:06 UTC sur le compte deploy.

**Impact**

Une connexion a réussi après une série d'échecs : considérez le compte deploy comme compromis tant que cette connexion n'est pas expliquée.

**Activité observée**

```
203.0.113.42 (Chine)
au moins 121 échecs en 5 min · seuil 10
cible : l'instance bastion-prod-01
connexion réussie : deploy · 1er nov. 00:06:52 UTC
```

**Pourquoi c'est suspect**

1. [R-BRUTEFORCE-SUCCESS] Une connexion a réussi depuis 203.0.113.42 à 00:06 UTC sur le compte deploy, alors que la même adresse venait de dépasser le seuil de brute force : cela peut indiquer qu'un mot de passe a été trouvé, d'où le niveau Critique.
2. [R-BRUTEFORCE] Le volume dépasse l'erreur humaine : au moins 121 échecs en 5 minutes depuis la même adresse, pour un seuil de 10.
3. [fact:repeated] L'attaque dure : le seuil a été franchi à 5 reprises en 17 minutes (de 23:49 à 00:06 UTC). Ce n'est pas un pic isolé.

**Playbook**

1. **Bloquer 203.0.113.42** — Refusez 203.0.113.42 au pare-feu ou dans les règles d'accès qui protègent l'instance bastion-prod-01, le temps de l'enquête.
2. **Couper la session ouverte** — Fermez les sessions éventuellement encore ouvertes par le compte deploy depuis 00:06 UTC, puis changez son mot de passe et ses clés.
3. **Examiner l'activité après la connexion** — Listez les commandes, accès et modifications du compte deploy sur l'instance bastion-prod-01 depuis 00:06 UTC.
4. **Réduire la surface** — L'instance bastion-prod-01 accepte des tentatives venues d'Internet : limitez son accès aux adresses de confiance (VPN, réseau interne).
5. **Bloquer automatiquement** — Activez un blocage automatique après quelques échecs (fail2ban, verrouillage de compte) pour arrêter la prochaine vague sans intervention.

## Scénario `exposed-key`

Clé d'accès AWS poussée dans un commit public, puis utilisée depuis une adresse externe sept minutes plus tard (6 min 47 s, arrondi comme dans les textes).

### inc-1000 · Critique · Clé d'accès AWS exposée dans acme-corp/api-gateway puis utilisée

Titre brut de la source (alerte déclencheuse) : Clé d'accès AWS exposée dans un commit public

Template : `exposed_secret` · règles : R-SECRET-EXPOSED, R-SOURCE-HIGH · 2 alertes · sources : acme-corp, prod-eu-west-3 · détecté le 1er nov. 03:41:05 UTC

**Ce qui s'est passé**

Une clé d'accès AWS (AKIA••••MPLE) a été détectée en clair dans le fichier config/.env du dépôt acme-corp/api-gateway (commit a3f9c1e) à 03:41 UTC. Sept minutes plus tard, elle a été utilisée par le compte deploy-bot depuis 198.51.100.23 (Pays-Bas).

**Impact**

La clé a déjà servi depuis une adresse externe : considérez-la comme compromise et révoquez-la avant toute autre action.

**Secret concerné**

```
clé d'accès AWS · AKIA••••MPLE
acme-corp/api-gateway · config/.env
commit a3f9c1e · dépôt public · validité : active
utilisée depuis 198.51.100.23 · deploy-bot
```

**Pourquoi c'est suspect**

1. [R-SECRET-EXPOSED] Le secret est identifié (clé d'accès AWS) et il est écrit en clair dans le fichier config/.env du dépôt acme-corp/api-gateway (commit a3f9c1e). Le retirer du fichier ne suffit pas : l'historique Git en garde une copie.
2. [fact:public] Le dépôt est public : n'importe qui peut lire le commit, et des robots parcourent en continu les nouveaux commits publics à la recherche de clés.
3. [fact:active] La source a vérifié que la clé est toujours active : elle fonctionne pour quiconque l'a copiée.
4. [fact:credential] Le secret a déjà servi : AKIA••••MPLE a été utilisée par le compte deploy-bot depuis 198.51.100.23 (Pays-Bas) 7 minutes après la détection.

**Playbook**

1. **Désactiver la clé d'accès** — Désactivez AKIA••••MPLE dans IAM, créez une nouvelle clé pour le même usage, puis supprimez l'ancienne une fois le remplacement vérifié.
2. **Stocker le secret hors du dépôt** — Placez la nouvelle valeur dans le gestionnaire de secrets de votre CI ou de votre hébergeur, et remplacez-la dans config/.env par une référence à ce secret.
3. **Vérifier l'usage de la clé d'accès AWS** — Listez dans CloudTrail les appels signés avec AKIA••••MPLE depuis 03:41 UTC, en priorité ceux qui ne viennent pas de vos adresses habituelles.
4. **Purger l'historique Git** — Retirez le secret de l'historique du dépôt acme-corp/api-gateway à partir du commit a3f9c1e avec git filter-repo, puis demandez à l'équipe de recloner le dépôt.
5. **Bloquer la récidive** — Ajoutez une détection de secrets avant chaque push sur acme-corp/api-gateway (hook pre-commit et protection côté forge) pour refuser ce type de commit.

## Scénario `mass-download`

Le compte deploy-bot liste les buckets, puis lit 214 objets du bucket acme-prod-uploads en trois minutes depuis une adresse externe.

### inc-1000 · Critique · Lecture massive du bucket acme-prod-uploads par deploy-bot

Titre brut de la source (alerte déclencheuse) : Appel ListBuckets depuis une adresse de la liste de menaces (UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom)

Template : `mass_download` · règles : R-SOURCE-HIGH · 2 alertes · sources : prod-eu-west-3 · détecté le 1er nov. 03:47:52 UTC

**Ce qui s'est passé**

Le compte deploy-bot a effectué 214 lectures en 3 minutes sur le bucket acme-prod-uploads avec la clé AKIA••••MPLE depuis 198.51.100.23 (Pays-Bas), de 03:49 à 03:52 UTC. La source signale « Lecture anormale d'objets S3 par deploy-bot (Exfiltration:S3/AnomalousBehavior) ». Juste avant, à 03:47 UTC, la même source avait signalé « Appel ListBuckets depuis une adresse de la liste de menaces (UnauthorizedAccess:IAMUser/MaliciousIPCaller.Custom) ».

**Impact**

Si ces lectures ne sont pas légitimes, les données du bucket acme-prod-uploads sont déjà entre d'autres mains : la question est de savoir quelles données.

**Données concernées**

```
acme-prod-uploads
214 lectures en 3 minutes
deploy-bot · AKIA••••MPLE
198.51.100.23 (Pays-Bas)
```

**Pourquoi c'est suspect**

1. [R-SOURCE-HIGH] La source juge l'activité grave : « Lecture anormale d'objets S3 par deploy-bot (Exfiltration:S3/AnomalousBehavior) », au niveau de gravité élevé.
2. [fact:volume] Le rythme est celui d'un script : 214 lectures en 3 minutes, soit environ 71 par minute, bien plus qu'une consultation manuelle.
3. [fact:actor] Les lectures sont faites sous l'identité deploy-bot (clé AKIA••••MPLE) : si ce compte ne lit pas d'habitude le bucket acme-prod-uploads, ses accès sont probablement entre d'autres mains.

**Playbook**

1. **Couper l'accès** — Désactivez la clé AKIA••••MPLE du compte deploy-bot pour arrêter les lectures en cours, puis remplacez-la.
2. **Bloquer 198.51.100.23** — Refusez 198.51.100.23 dans la politique d'accès du bucket acme-prod-uploads ou au pare-feu, en attendant la fin de l'enquête.
3. **Lister les objets lus** — Exportez les journaux d'accès du bucket acme-prod-uploads de 03:49 à 03:52 UTC pour savoir exactement quelles données ont été lues.
4. **Évaluer les données** — Repérez les données personnelles parmi ce qui a été lu : une notification à la CNIL peut être requise sous 72 h.
5. **Retrouver l'origine de l'accès** — Établissez comment le compte deploy-bot a obtenu ses accès (clé exposée, poste compromis, dépendance piégée) pour fermer la porte d'entrée.

## Scénario `cve-critical`

Alerte Dependabot critique : contournement d'autorisation dans le middleware Next.js (CVSS 9,1).

### inc-1000 · Attention · CVE-2025-29927 : next vulnérable dans acme-corp/dashboard

Titre brut de la source (alerte déclencheuse) : Authorization Bypass in Next.js Middleware

Template : `vuln_critical` · règles : R-VULN-CRITICAL · 1 alerte · sources : acme-corp · détecté le 1er nov. 02:12:37 UTC

**Ce qui s'est passé**

Le dépôt acme-corp/dashboard utilise next 14.2.20 (apps/dashboard/package.json), vulnérable à CVE-2025-29927 (CVSS 9,1). L'alerte a été remontée par la source acme-corp à 02:12 UTC.

**Impact**

Faille de gravité critique : le risque réel dépend de l'usage que fait le dépôt acme-corp/dashboard du paquet next. Aucune exploitation n'est recensée au catalogue CISA KEV.

**Composant concerné**

```
next 14.2.20 → corrigé en 14.2.25
CVE-2025-29927 · CVSS 9,1
acme-corp/dashboard · apps/dashboard/package.json
```

**Pourquoi c'est suspect**

1. [R-VULN-CRITICAL] Le score CVSS de CVE-2025-29927 atteint 9,1 sur 10, au sommet de l'échelle : la faille est grave par nature, avant même de savoir si elle est atteignable chez vous.
2. [fact:not-kev] CVE-2025-29927 ne figure pas au catalogue CISA des vulnérabilités exploitées (instantané du 6 nov. 2026) : aucune exploitation n'y est recensée.
3. [fact:fix-available] Une version corrigée existe (next 14.2.25) : la correction ne dépend que d'une mise à jour de votre côté.
4. [fact:severity] Une vulnérabilité est un risque à corriger, pas une attaque en cours, et ClearSOC n'a reçu aucun signal d'exploitation sur cette ressource, d'où le niveau Attention.

**Playbook**

1. **Mettre à jour next** — Passez next de 14.2.20 à 14.2.25 ou plus récent dans apps/dashboard/package.json, puis régénérez le fichier de verrouillage des dépendances.
2. **Redéployer** — Reconstruisez et redéployez ce qui est construit depuis acme-corp/dashboard, puis vérifiez la version réellement en production.
3. **Évaluer l'exposition** — Vérifiez si la partie vulnérable du paquet next est atteignable depuis Internet dans les services construits depuis le dépôt acme-corp/dashboard, et notez la conclusion dans l'incident.
4. **Chercher les autres copies** — Recherchez next 14.2.20 dans vos autres dépôts, images et machines : la même version peut être embarquée ailleurs.
5. **Automatiser les correctifs** — Activez les propositions automatiques de mise à jour de sécurité, pour que les prochaines versions corrigées arrivent sans attendre une alerte.

## Scénario `hostile`

Clé d'accès AWS exposée puis utilisée, dont TOUS les textes venus des sources sont hostiles (balises script, attributs on*, javascript:, guillemets, entités). Sert aux tests de bout en bout : rien ne doit s'exécuter, tout doit s'afficher comme du texte.

### inc-1000 · Critique · Clé d'accès AWS exposée dans acme-corp/‹img src=x… puis utilisée

Titre brut de la source (alerte déclencheuse) : <svg onload=window.__xss=1>Clé d'accès AWS exposée</svg>

Template : `exposed_secret` · règles : R-SECRET-EXPOSED, R-SOURCE-HIGH · 2 alertes · sources : <img src=x onerror="window.__xss=1">acme, </script><script>window.__xss=1</script> · détecté le 1er nov. 03:41:05 UTC

**Ce qui s'est passé**

Une clé d'accès AWS (AKIA••••MPLE) a été détectée en clair dans le fichier javascript:window.__xss=1//.env du dépôt acme-corp/‹img src=x onerror=window.__xss=1› (commit a3f9c1e) à 03:41 UTC. Sept minutes plus tard, elle a été utilisée par le compte " onfocus="window.__xss=1" autofocus=" depuis 198.51.100.23 (‹i onclick=window.__xss=1›Pays-Bas‹/i›).

**Impact**

La clé a déjà servi depuis une adresse externe : considérez-la comme compromise et révoquez-la avant toute autre action.

**Secret concerné**

```
clé d'accès AWS · AKIA••••MPLE
acme-corp/‹img src=x onerror=window.__xss=1› · javascript:window.__xss=1//.env
commit a3f9c1e · dépôt public · validité : active
utilisée depuis 198.51.100.23 · " onfocus="window.__xss=1" autofocus="
```

**Pourquoi c'est suspect**

1. [R-SECRET-EXPOSED] Le secret est identifié (clé d'accès AWS) et il est écrit en clair dans le fichier javascript:window.__xss=1//.env du dépôt acme-corp/‹img src=x onerror=window.__xss=1› (commit a3f9c1e). Le retirer du fichier ne suffit pas : l'historique Git en garde une copie.
2. [fact:public] Le dépôt est public : n'importe qui peut lire le commit, et des robots parcourent en continu les nouveaux commits publics à la recherche de clés.
3. [fact:active] La source a vérifié que la clé est toujours active : elle fonctionne pour quiconque l'a copiée.
4. [fact:credential] Le secret a déjà servi : AKIA••••MPLE a été utilisée par le compte " onfocus="window.__xss=1" autofocus=" depuis 198.51.100.23 (‹i onclick=window.__xss=1›Pays-Bas‹/i›) 7 minutes après la détection.

**Playbook**

1. **Désactiver la clé d'accès** — Désactivez AKIA••••MPLE dans IAM, créez une nouvelle clé pour le même usage, puis supprimez l'ancienne une fois le remplacement vérifié.
2. **Stocker le secret hors du dépôt** — Placez la nouvelle valeur dans le gestionnaire de secrets de votre CI ou de votre hébergeur, et remplacez-la dans javascript:window.__xss=1//.env par une référence à ce secret.
3. **Vérifier l'usage de la clé d'accès AWS** — Listez dans CloudTrail les appels signés avec AKIA••••MPLE depuis 03:41 UTC, en priorité ceux qui ne viennent pas de vos adresses habituelles.
4. **Purger l'historique Git** — Retirez le secret de l'historique du dépôt acme-corp/‹img src=x onerror=window.__xss=1› à partir du commit a3f9c1e avec git filter-repo, puis demandez à l'équipe de recloner le dépôt.
5. **Bloquer la récidive** — Ajoutez une détection de secrets avant chaque push sur acme-corp/‹img src=x onerror=window.__xss=1› (hook pre-commit et protection côté forge) pour refuser ce type de commit.
