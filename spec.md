> **Document historique : passation du front avant le backend, dépassé.** L'API, l'authentification et la base existent désormais. Voir `docs/architecture.md`.

# ClearSOC — Spécification front-end pour le backend

Document de passation. Le **design et le front-end sont terminés** (`apps/web/`). Tout ce que l'on voit à l'écran
tourne aujourd'hui sur des **données de démo** et des **états locaux** ; il n'y a ni API, ni authentification, ni base.
Ce document décrit ce qui existe, les objets que l'UI manipule, et ce que le backend doit fournir pour remplacer les mocks.

- Les sections 1 à 6 décrivent **l'existant** (vérifié dans le code).
- Les sections 7 à 9 sont des **propositions** (API, temps réel, sécurité) à discuter : rien de tout cela n'est implémenté.
- Pour le design system : `skills/clearsoc-design-system.md`. Pour les règles produit et visuelles : `CLAUDE.md`.

## 1. Produit

Plateforme SOC cloud-native pour petites équipes tech (1 à 50 développeurs) : on connecte ses sources cloud
(**AWS, GCP, GitHub**), l'IA trie les alertes, et l'utilisateur ne reçoit que ce qui compte, avec le contexte pour agir.
Positionnement : « le Linear/Notion de la cybersécurité ». Interface en **français**, thème **sombre uniquement**.

## 2. Stack et lancement

| | |
|---|---|
| Framework | Next.js **16** (App Router, Turbopack), React 19, TypeScript strict |
| Style | Tailwind **3**, tokens dans `tailwind.config.ts` |
| Animation | Framer Motion (UI) ; **canvas + `requestAnimationFrame`** pour la carte |
| Carte | `d3-geo`, `topojson-client`, `world-atlas` (aucun appel réseau) |
| Icônes / polices | `lucide-react` ; `geist` (Sans + Mono) |
| Utilitaires | `class-variance-authority`, `clsx`, `tailwind-merge` |

```bash
cd apps/web
npm install
npm run dev        # http://localhost:3000
npm run typecheck  # tsc --noEmit
npm run build && npm start
```

Notes : `params` de route est **asynchrone** (Next 15+) : `params: Promise<{ id: string }>`, à `await` dans une page
ou `generateMetadata` asynchrone. La config reste dans `next.config.mjs`. En Next 16, `middleware.ts` s'appelle `proxy.ts`.
Montée 14 → 16 faite en Phase 1 (correctif de sécurité, voir `docs/phase1/decisions.md`, D-1).
Alias d'import `@/` → `apps/web/src/`.

Régression visuelle : `cd e2e && npm install && npm run visual` (captures Playwright de chaque écran,
comparées à des références ; `npm run visual:update` pour les régénérer après relecture).

## 3. Arborescence

```
clearsoc/
├── CLAUDE.md                     règles produit + identité visuelle (palette, typo, motion)
├── spec.md                       ce document
├── skills/
│   ├── clearsoc-design-system.md design system complet tel qu'implémenté (tokens, composants, motion, a11y)
│   ├── bento-ui.md               référence de grille (adaptée : radius 12px, pas d'ombres)
│   ├── accessibility-audit.md    méthode d'audit WCAG
│   └── find-animation-opportunities.md  méthode d'audit d'animation
└── apps/web/
    ├── package.json · tsconfig.json · tailwind.config.ts · postcss.config.js · next.config.mjs
    └── src/
        ├── app/                              ROUTES (App Router)
        │   ├── layout.tsx                    html lang="fr", polices Geist, <Providers><AppLayout>
        │   ├── globals.css                   fond « blueprint », scrollbars, base
        │   ├── page.tsx                      /               Dashboard
        │   ├── incidents/page.tsx            /incidents      liste complète + filtre de sévérité
        │   ├── incidents/[id]/page.tsx       /incidents/:id  détail (génère les routes depuis INCIDENT_DETAILS)
        │   ├── sources/page.tsx              /sources        grille de sources + modale d'ajout
        │   ├── map/page.tsx                  /map            carte des attaques plein écran
        │   ├── settings/page.tsx             /settings       profil, équipe, notifications, intégrations
        │   └── [section]/page.tsx            placeholder pour /veille et /terminal uniquement
        ├── components/
        │   ├── Providers.tsx                 MotionConfig (reducedMotion="user")
        │   ├── atoms/                        Badge, Button, Field, Input, Textarea, ServiceLogo, StatusDot, Switch, Tooltip
        │   ├── molecules/                    SeverityBadge, IncidentCard, IncidentFeed, MetricCard, SourceCard,
        │   │                                 NightSummary, MapPreview, AiSummary, Timeline, ReasoningCard, Playbook,
        │   │                                 FilterGroup, SettingsSection
        │   ├── layout/                       AppLayout, Sidebar, SidebarContent, SidebarNav, Header, CommandPalette
        │   ├── dashboard/Dashboard.tsx       assemblage de la page d'accueil
        │   ├── incident/                     IncidentsPage, IncidentDetail, IncidentHeader
        │   ├── sources/                      SourcesPage, AddSourceModal
        │   ├── map/                          AttackMap, AttackCanvas, AttackPanel
        │   └── settings/SettingsPage.tsx
        ├── lib/
        │   ├── nav.ts                        entrées de navigation (+ `placeholder`, `soon`)
        │   ├── severity.ts                   type Severity, libellés, ordre de tri, couleurs
        │   ├── format.ts                     formatTimestampUtc / formatTimeUtc (déterministes, UTC)
        │   ├── attack-map.ts                 rendu canvas de la carte (projection, points, arcs)
        │   ├── sparkline.ts · cn.ts
        │   └── demo/                         ← TOUTES LES DONNÉES MOCKÉES (à remplacer par l'API)
        │       ├── dashboard.ts              incidents (8) + résumé de la nuit
        │       ├── sources.ts                3 sources
        │       ├── attacks.ts                6 attaques + helpers de période
        │       └── incidents/                détail de chaque incident (types.ts, index.ts, inc-XXXX.ts × 8)
        └── utils/motion.ts                   presets d'animation (ne concerne pas le backend)
```

## 4. Écrans, routes et données consommées

| Route | Ce que l'écran montre | Source des données aujourd'hui | Interactions réelles |
|---|---|---|---|
| `/` | Widget « Pendant que tu dormais » ; 4 métriques ; aperçu de carte ; feed des incidents | `lib/demo/dashboard.ts` + valeurs en dur dans `Dashboard.tsx` | clic sur une ligne du widget → `/incidents` |
| `/incidents` | Total + liste en grille ; filtre sévérité (Toutes / Critique / Attention / Info) | `lib/demo/dashboard.ts` (`incidents`) | filtrage **côté client** |
| `/incidents/:id` | Titre, statut, 3 actions, résumé IA, chronologie, raisonnement IA, playbook | `lib/demo/incidents/` | Acknowledge / Resolve / Escalate (état local) ; cases du playbook (état local) |
| `/sources` | Cartes de sources (statut, dernière synchro, erreur) ; bouton « Ajouter une source » | `lib/demo/sources.ts` | modale d'ajout : service → clé + région/organisation ; la source apparaît en « synchronisation en cours » |
| `/map` | Carte du monde en points, arcs d'attaque animés, panneau latéral, filtres | `lib/demo/attacks.ts` | filtres période / type / sévérité ; survol d'une attaque = mise en avant sur la carte ; pause de l'animation |
| `/settings` | Profil (lecture seule), équipe (vide), notifications (3 interrupteurs), lien vers Sources | valeurs en dur dans `SettingsPage.tsx` | interrupteurs (état local) ; « Inviter un membre » sans effet |
| `/veille`, `/terminal` | « Bientôt disponible » | — | — |
| global | Palette de commandes (⌘K / Ctrl+K), fil d'Ariane, drawer mobile | `CommandPalette.tsx` (liste en dur) | recherche **client** sur incidents / sources / actions ; navigation |

Éléments d'interface sans backend ni écran associé (boutons présents, sans effet) : cloche de notifications du header,
avatar du header, « Inviter un membre », ligne d'erreur de source (« reconnectez la source » : aucun bouton de reconnexion).

## 5. Modèle de données (ce que l'UI attend)

Types TypeScript tels qu'ils existent. Les dates sont des **chaînes ISO 8601 en UTC** (`2026-11-01T03:42:17Z`) ;
l'UI les affiche toujours en UTC.

```ts
type Severity = "critical" | "warning" | "safe" | "info";   // libellés FR : Critique, Attention, Sûr, Info
type Service  = "aws" | "gcp" | "github";

interface Incident {
  id: string;                       // "inc-4821"
  severity: Severity;
  title: string;
  detectedAt: string;               // ISO
  source: { service: Service; name: string };   // ex. { github, "acme-corp/api-gateway" }
  cve?: string;                     // "CVE-2024-6387"
  ip?: string;                      // IP source de l'attaque
}

interface IncidentDetail extends Incident {          // /incidents/:id
  summary: {                                          // généré par l'IA
    happened: string;                                 // 1-2 phrases
    impact: string;                                   // 1 ligne ; teinte selon severity
    exposed: { heading: string; lines: string[] };    // bloc mono : bucket, comptes, composants…
  };
  timeline: Array<{
    id: string; at: string; title: string;
    source: { service: Service; name: string };
    trigger?: boolean;                                // un seul : l'événement déclencheur
  }>;                                                 // ordre chronologique
  reasoning: string[];                                // 3-4 raisons (« Pourquoi c'est suspect »)
  playbook: Array<{ id: string; title: string; description: string }>;   // 4-5 étapes
}

type SourceStatus = "online" | "offline" | "syncing" | "error";
interface Source {
  id: string;
  service: Service;
  name: string;                     // "Production", "Organisation acme-corp"
  account: string;                  // identifiant technique : "412958307716 · eu-west-3"
  status: SourceStatus;
  lastSyncAt: string;               // ISO
  error?: string;                   // message actionnable, affiché si status === "error"
}

type AttackType = "brute-force" | "scan" | "ddos" | "api-abuse";
interface Attack {
  id: string; ip: string;
  country: { name: string; code: string };          // code ISO 2 lettres, affiché en badge (pas d'emoji)
  origin: [lon: number, lat: number];               // géolocalisation de l'IP (à fournir par le backend)
  target: { name: string; coords: [number, number] };   // ex. "prod-eu-west-3" (Paris)
  type: AttackType;
  label: string;                    // "SSH Brute Force", "IAM Login", "DDoS"…
  severity: "critical" | "warning"; // seules ces deux valeurs sont tracées sur la carte
  at: string;                       // ISO
}
```

Données agrégées affichées sur le Dashboard (aujourd'hui en dur) :

| Bloc | Champs | Définition à implémenter |
|---|---|---|
| Widget du matin | `period` (« 23h → 8h »), `critical`, `warning`, `safeSources` | nombre d'incidents critiques / d'alertes ouverts sur la fenêtre de nuit, et nombre de sources sans anomalie. Si `critical = 0` et `warning = 0` : l'UI affiche « Nuit calme ». |
| Incidents actifs | valeur + tendance (« 3 de plus qu'hier ») | incidents non résolus ; comparaison à la veille |
| Temps de réponse moyen | minutes + tendance (« 22 % vs semaine ») | délai détection → prise en charge ; comparaison sur 7 jours |
| Sources connectées | `connectées / total` | sources ni `offline` ni `error` / total |
| Dernier incident critique | heures + « il y a 4h 18min » | ancienneté du dernier incident `critical` |

Réglages utilisateur (page Settings) : profil `{ name, email, avatar }` en lecture seule (« vient de votre fournisseur
d'identité ») ; préférences de notification `{ email: boolean, slack: boolean, criticalOnly: boolean }` ;
équipe = liste de membres (vide dans la démo) + invitation.

## 6. Comportements et règles métier déjà codés dans l'UI

- **Tri du feed** : sévérité (`critical` < `warning` < `info` < `safe`), puis date décroissante.
- **Statut d'un incident** (état local) : `open` → `acknowledged` | `escalated` | `resolved`.
  *Acknowledge* n'est possible que depuis `open` ; *Resolve* tant que non résolu ; *Escalate* tant que ni escaladé ni résolu.
  Un statut « Résolu » passe le badge en vert. Aucune persistance, aucun historique d'audit côté UI.
- **Playbook** : chaque étape se coche/décoche ; compteur « n / total ». À persister **par utilisateur et par incident**.
- **Sévérité** : jamais portée par la couleur seule (icône + libellé). Les couleurs sont réservées à la sévérité.
- **Carte** : filtres période (24 h / 7 j / 30 j) calculés par rapport à une date de référence figée (`DEMO_NOW` dans `lib/demo/attacks.ts`) ;
  la période par défaut est 7 j. Type : tous / brute force / scan / DDoS / abus API.
- **Ajout de source** : champs obligatoires (clé, et région pour AWS/GCP ou organisation pour GitHub) ; la clé est saisie dans un champ
  mot de passe et **n'est jamais conservée côté front** ; la source créée est ajoutée en statut `syncing`.
  Textes d'aide actuels : AWS « jamais de droits d'écriture », GCP « rôle Lecteur suffit », GitHub « jeton à granularité fine, en lecture seule ».
- **Palette de commandes** : recherche insensible à la casse et aux accents sur libellé + détail ; groupes Incidents / Sources / Actions.
- **Accessibilité** : WCAG 2.1 AA visé (focus visible, contrastes calculés, modales avec focus piégé, `prefers-reduced-motion`,
  pause de l'animation de la carte). Détails dans `skills/clearsoc-design-system.md`, section 6.

## 7. API proposée (à valider)

Proposition REST JSON, préfixe `/api/v1`, authentifiée. Les formes de réponse reprennent les types de la section 5.

| Besoin de l'UI | Endpoint proposé |
|---|---|
| Utilisateur courant (nom, e-mail, avatar) | `GET /me` |
| Données du Dashboard (widget + 4 métriques) | `GET /dashboard` → `{ night: {...}, metrics: {...} }` |
| Liste d'incidents, filtrable | `GET /incidents?severity=&status=&cursor=&limit=` |
| Détail d'un incident (résumé IA, chronologie, raisonnement, playbook) | `GET /incidents/{id}` |
| Actions de traitement | `POST /incidents/{id}/acknowledge` · `/resolve` · `/escalate` |
| Progression du playbook | `GET` / `PUT /incidents/{id}/playbook-progress` → `{ done: string[] }` |
| Sources | `GET /sources` · `POST /sources` · `POST /sources/{id}/reconnect` |
| Attaques pour la carte | `GET /attacks?period=24h\|7d\|30d&type=&severity=` |
| Recherche (palette) | `GET /search?q=` → incidents, sources, actions |
| Préférences de notification | `GET` / `PUT /me/notification-preferences` |
| Équipe | `GET /team` · `POST /team/invitations` |
| Mises à jour en direct | `GET /stream` (SSE ou WebSocket) : nouveaux incidents, changements de statut de source, nouvelles attaques |

Points d'attention pour les contrats :
- Renvoyer les dates en **ISO 8601 UTC avec `Z`**. Les identifiants d'incident sont des chaînes (`inc-4821`).
- Le résumé IA doit respecter la **structure** `happened / impact / exposed{heading, lines}` : le front ne rend pas de texte libre long.
- Fournir la **géolocalisation** (`origin`) et le **pays** de chaque IP côté serveur ; le front ne fait aucun appel GeoIP.
- Le feed et la carte chargent aujourd'hui toute la liste : prévoir la pagination (curseur) pour `/incidents` et une limite pour `/attacks`.

## 8. Remplacer les mocks : où brancher

| À remplacer | Fichier | Détail |
|---|---|---|
| Incidents du feed | `lib/demo/dashboard.ts` (`incidents`) | utilisé par `/`, `/incidents`, et pour assembler les détails |
| Résumé de la nuit + métriques | `lib/demo/dashboard.ts` (`NIGHT`) et valeurs en dur dans `components/dashboard/Dashboard.tsx` | |
| Détails d'incident | `lib/demo/incidents/` | `index.ts` assemble `INCIDENT_DETAILS` ; la page `/incidents/[id]` utilise `generateStaticParams` + `dynamicParams = false` : à passer en rendu dynamique avec l'API |
| Sources | `lib/demo/sources.ts`, état local dans `SourcesPage.tsx` (`useState`) | `AddSourceModal.onAdd` crée aujourd'hui l'objet côté client : à remplacer par `POST /sources` |
| Attaques | `lib/demo/attacks.ts` | `DEMO_NOW` est une date figée : utiliser l'heure serveur |
| Statut d'incident | `IncidentHeader.tsx` (`useState<Status>`) | brancher sur les 3 actions |
| Étapes cochées | `Playbook.tsx` (`useState`) | persister |
| Préférences de notification | `SettingsPage.tsx` (`NotificationsSection`) | persister |
| Résultats de la palette | `layout/CommandPalette.tsx` (tableau `ITEMS`) | brancher sur la recherche |
| Utilisateur | « Maxim » en dur dans `SidebarContent.tsx` et `SettingsPage.tsx` ; e-mail d'exemple | brancher sur `/me` |
| Liens vers les incidents | `IncidentCard` construit `${hrefBase}/${id}` | l'id doit être stable et URL-safe |

Les pages sont des composants clients alimentés par props : le plus simple est de charger les données dans les `page.tsx`
(composants serveur) et de les passer aux composants existants, dont les props ne changeront pas.

## 9. Sécurité et exigences non fonctionnelles

- **Secrets des sources** : la clé saisie dans la modale doit transiter en HTTPS vers le backend, être stockée chiffrée (coffre/KMS), jamais journalisée, jamais renvoyée au front. Imposer des droits **lecture seule** et le vérifier à la connexion.
- **Authentification et rôles** : l'UI suppose un utilisateur connecté ; prévoir SSO/OIDC (le profil est présenté comme géré par le fournisseur d'identité) et des rôles (qui peut résoudre, escalader, inviter, ajouter une source).
- **Audit** : tracer qui a pris en charge, résolu ou escaladé un incident, et quand (l'UI n'affiche pas encore cet historique).
- **Multi-tenant** : isoler strictement les données par organisation (incidents, sources, attaques).
- **Volumétrie** : la carte et le feed dessinent des listes complètes ; viser des centaines d'attaques maximum par requête.
- **Fraîcheur** : le feed, le statut des sources et la carte sont pensés « en direct » ; sans temps réel, prévoir un rafraîchissement périodique.
- **Vie privée** : les IP sont affichées en clair ; les résumés IA peuvent mentionner des données personnelles (cf. mention CNIL 72 h dans la démo).

## 10. Limites connues et points ouverts

- Données de démo cohérentes entre elles (mêmes IP, horaires, compteurs) mais volontairement figées : l'« heure actuelle » est fixée à 08:00 UTC le 1ᵉʳ novembre 2026 (Dashboard et carte).
- Incohérence de démo assumée : le widget dit « RAS sur 2 sources » alors que la métrique affiche « 2 / 3 sources connectées » (la source GitHub est en erreur).
- Cible de la carte `prod-eu-west-3` placée à Paris (c'est bien la région `eu-west-3`) ; l'énoncé initial parlait d'Irlande (`eu-west-1`).
- Le filtre « Abus API » de la carte a été ajouté, car « API Abuse » ne rentre ni dans brute force, ni dans scan, ni dans DDoS.
- Pas de tests unitaires front. Régression visuelle et console propre vérifiées par Playwright (`e2e/visual/`).
- Accessibilité : audit sur le code et sur des calculs de contraste ; **aucun test avec lecteur d'écran ni outil automatique (axe/Lighthouse)**. Écarts P2/P3 listés dans le skill du design system.
- ~~`npm install` signale 2 vulnérabilités (1 haute, 1 critique)~~ : corrigé en Phase 1 (montée vers Next 16, `npm audit` à 0).
- Les actions « Escalate », la cloche de notifications et l'avatar du header n'ont pas de comportement défini : à spécifier avec le produit.
- Le dépôt Git est local : 26 commits, rien n'a été poussé.
