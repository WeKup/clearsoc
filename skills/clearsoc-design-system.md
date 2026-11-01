---
name: clearsoc-design-system
description: Design system et guide d'implémentation pour ClearSOC. Utiliser quand on construit ou modifie un composant, une page ou une feature de ClearSOC.
---

# ClearSOC — Design system

Référence de ce qui **existe dans le code** (`apps/web/`). En cas de doute sur une valeur, la source de vérité est
`tailwind.config.ts` (tokens), `src/utils/motion.ts` (motion) et `CLAUDE.md` (identité et règles produit).
Ce document décrit comment les utiliser ; il ne les remplace pas.

Direction visuelle : **« Blanc Linear »** — dark-only, noir/gris/blanc, la couleur n'apparaît **que** pour la sévérité.
Quand l'utilisateur voit de la couleur, quelque chose se passe.

## 0. Stack et contraintes techniques

- Next.js **16** (App Router, Turbopack), React 19, **Tailwind 3**, TypeScript strict (`noUncheckedIndexedAccess`), Framer Motion 14, lucide-react.
- Syntaxe Next 16 : `params` asynchrone (`{ params }: { params: Promise<{ id: string }> }`, puis `const { id } = await params` dans une page `async`). La config reste dans `next.config.mjs`. Le middleware s'appelle `proxy.ts`.
- Régression visuelle : `e2e/visual/` (Playwright). Toute modification d'un composant doit garder les captures identiques, sauf changement visuel voulu et relu.
- Tailwind **v3** : `@tailwind base/components/utilities`, pas de `@import "tailwindcss"` ni de `@theme`.
- Alias `@/` → `src/`. Polices : `geist` (`GeistSans`, `GeistMono`) injectées en variables CSS dans `app/layout.tsx`.
- `<html lang="fr">`, thème dark uniquement (`color-scheme: dark`).
- Textes de l'UI en **français**. Données de démo réalistes (vraies IP, CVE, services cloud), jamais de lorem ipsum.

## 1. Tokens

Tout passe par les tokens de `tailwind.config.ts`. **Pas de valeurs arbitraires de couleur** (`text-[#666]`) : si une
valeur manque, on ajoute un token. Exceptions assumées : les teintes de blanc/sévérité en opacité (`bg-white/[0.04]`,
`bg-severity-critical/[0.06]`) et quelques dimensions ponctuelles (`h-[180px]`, `rounded-[4px]` pour le badge pays).

### Couleurs

| Token | Valeur | Usage |
|---|---|---|
| `bg` | `#0A0A0A` | fond de page |
| `bg-elevated` | `#111111` | cards, sidebar, modales, panneaux |
| `bg-subtle` | `#161616` | hover de card, sections |
| `bg-well` | `#1A1A1A` | inputs, blocs de code/mono |
| `line` | `rgba(255,255,255,0.06)` | bordure de card |
| `line-hover` | `rgba(255,255,255,0.10)` | bordure de card au survol |
| `line-strong` | `#333333` | bordure de bouton secondary |
| `fg` | `#FAFAFA` | texte principal |
| `fg-secondary` | `#888888` | texte secondaire **et tout texte informatif discret** |
| `fg-muted` | `#555555` | **décoratif uniquement** (icônes, séparateurs). Contraste 2,3–2,7:1 : ne jamais l'utiliser pour du texte |
| `fg-inactive` / `fg-hover` | `#888888` / `#FAFAFA` | item de nav inactif / survolé |
| `avatar` | `#222222` | placeholder d'avatar |
| `severity-critical` | `#FF4545` | critique |
| `severity-warning` | `#FFBA18` | attention |
| `severity-safe` | `#46E891` | sûr / en ligne |
| `severity-info` | `#5B8AF5` | info |
| `btn-primary` / `btn-primary-hover` | `#E8E8E8` / `#FAFAFA` | bouton primary |
| `brand-aws` / `-gcp` / `-github` | `#FF9900` / `#4285F4` / `#FAFAFA` | monogrammes de services, fond teinté seulement |

Règles de couleur :
- **Aucun gradient décoratif, aucun violet, aucune couleur d'accent.** (Seuls gradients tolérés : la grille de fond du `body`, et le halo radial du dot « comète » sur le canvas de la carte.)
- Le texte coloré par la sévérité reste lisible (≥ 5:1 sur `#111`) ; la couleur ne porte jamais le sens seule : toujours icône + libellé (`SeverityBadge`).
- Pas de couleurs saturées sur de grandes surfaces : les fonds de sévérité sont des voiles de 2 à 10 %.
- Voiles de card : `bg-tint-critical` (3 %), `bg-tint-online` (2 %), `bg-tint-error` (2 %). Lignes du widget du matin : `bg-severity-*/[0.08]`.

### Typographie

Polices : `font-sans` = Geist Sans (UI), `font-mono` = Geist Mono (**toute donnée technique** : IP, CVE, hash, timestamps, clés, noms de bucket/région).

| Token | Taille / interligne | Usage |
|---|---|---|
| `text-caption` | 11px / 1.5 | libellés discrets, badges, timestamps |
| `text-body-sm` | 13px / 1.5 | boutons, texte de card, nav |
| `text-body` | 14px / 1.5 | texte courant |
| `text-subtitle` | 16px / 1.5 | titres de card, logo |
| `text-title` | 20px / 1.2 | titres de modale, h1 mobile |
| `text-heading` | 28px / 1.2 | h1 de page |
| `text-hero` | 40px / 1.2 | réservé |

Graisses : 400 courant, 500 (`font-medium`) labels et boutons, 600 (`font-semibold`) titres. Les gros chiffres des MetricCards
utilisent `text-4xl font-semibold tabular-nums`. Un `leading-[1.6]` est utilisé pour le texte généré (`AiSummary`).

### Spacing et radius

- Échelle : 4, 8, 12, 16, 20, 24, 32, 48, 64 px (= `1, 2, 3, 4, 5, 6, 8, 12, 16` de Tailwind). Gap de grille standard : `gap-4` (16) ; entre sections de page : `gap-6` (24) ; colonnes de page : `lg:gap-x-8`.
- Radius : `rounded-badge` 6 (badges) · `rounded-control` 8 (boutons, inputs, lignes) · `rounded-card` 12 (cards, modales, panneaux) · `rounded-container` 16 (max) · `rounded-full` (dots, avatars uniquement). **Jamais au-delà de 16px.** Le bento « Apple » (32px) de `skills/bento-ui.md` n'est PAS appliqué.
- Largeurs de page : `mx-auto max-w-6xl px-4 sm:px-6`. Sidebar 240px (`w-60`), panneau de la carte 340px, palette 640px, modale 480px.

### Ombres et effets

Pas de drop shadow classique. Tokens : `shadow-glow` (hover discret), `shadow-button` (primary au survol), `shadow-glow-critical|warning|safe|info`
(badges de sévérité), `shadow-glow-neutral` (dot « syncing »). Overlays : `bg-black/50 backdrop-blur-overlay backdrop-saturate-180`.
Fond de page : grille « blueprint » `repeating-linear-gradient` à 2 % de blanc tous les 64px (dans `globals.css`).

### Motion (tokens Tailwind)

Durées : `duration-micro` 150 · `small` 200 · `medium` 300 · `large` 400 · `xlarge` 500. Easings : `ease-out` = `cubic-bezier(0.16,1,0.3,1)`, `ease-in-out` = `cubic-bezier(0.77,0,0.175,1)`.
Animations CSS : `animate-enter`, `animate-exit`, `animate-enter-small`, `animate-fade-in`, `animate-fade-in-small`, `animate-fade-out`, `animate-pulse-soft` (0.4↔1, 2 s).
`future.hoverOnlyWhenSupported` est activé : les `hover:` ne s'appliquent pas sur écran tactile.

## 2. Motion (`src/utils/motion.ts`)

**Toujours utiliser les presets, jamais d'animation ad hoc.** Chaque preset a une variante `*Reduced` (fade seul, sans translate).
`<MotionConfig reducedMotion="user">` (`components/Providers.tsx`) coupe déjà les transforms ; pour choisir un preset `*Reduced` ou couper une boucle d'opacité, utiliser `usePrefersReducedMotion()` (`lib/use-prefers-reduced-motion.ts`), **jamais `useReducedMotion()` de Framer** : il vaut `null` au serveur, ce qui crée un écart d'hydratation (contenu figé à `translateY(8px)`). Contrôle : `cd e2e && npm run dev-checks`.

| Preset | Usage |
|---|---|
| `fadeSlideUp` / `fadeSlideDown` | entrée / sortie standard (opacity 0 + translateY 8px) |
| `fadeSlideUpDelayed(order)` | section de page, délai = rang × 100 ms |
| `staggerContainer` + `staggerItem` | groupe d'éléments, 50 ms entre items |
| `staggerContainerAt(step, delay)` | même chose, pas variable (widget du matin : 80 ms) |
| `listItem(index)` | card de feed/grille, délai = index × 50 ms, plafonné à 10 |
| `scalePress` | feedback de tap (0.97, 150 ms) — **boutons secondary et danger seulement** |
| `cardHover` + `cardRestStyle` | bordure + glow de card au survol (Framer anime les 4 bordures séparément) |
| `expandCollapse` | accordéon (hauteur auto + fade, 300 ms) ; le conteneur est `overflow-hidden` |
| `drawer` + `overlayFade` | drawer mobile (400 ms entrée / 320 ms sortie) dans `AnimatePresence` |
| `scaleIn` | état unique rare (« Nuit calme ») |
| `pulseGlow` | dot « syncing » (opacité 0.4↔1, 2 s) |
| `pageTransition` | défini, non utilisé aujourd'hui |

Valeurs CSS équivalentes : `motionCss`. Sortie = entrée × 0.8 (320 ms).

### Règles

- **Ne PAS animer** : la palette de commandes (instantanée, 0 ms), les modales d'ajout (instantanées), le changement de valeur d'une MetricCard (swap, pas de comptage), les badges de sévérité, le contenu d'un feed au scroll (premier montage seulement), le filtrage/tri d'une liste.
- Animer uniquement `transform` et `opacity`. Pas de boucle infinie sur du contenu à lire.
- La carte des attaques est en **canvas + `requestAnimationFrame`** (`lib/attack-map.ts`), pas en Framer Motion. Elle a un bouton pause (WCAG 2.2.2) et un rendu statique en `prefers-reduced-motion`.
- **Piège connu** : ne jamais faire passer une prop `animate`/`initial` de définie à indéfinie pendant qu'une animation tourne (un ancien « EntranceProvider » laissait les cards à `opacity: 0`). Les entrées jouent au montage, c'est tout.
- Hover de card : Framer gère la bordure et le glow ; le CSS ne gère que le fond (`transition-[background-color]`), sinon les deux se battent.
- Feedback de pression des petits contrôles (filtres, icônes du header) : `active:scale-[0.98]` en CSS, 150 ms.
- Le bouton **primary n'a aucun scale**, ni au hover ni au tap : fond `#E8E8E8` → `#FAFAFA` + `shadow-button`.

## 3. Composants

Un composant = un fichier. Serveur par défaut ; `"use client"` seulement pour interactions, état ou animations.

### Atoms (`components/atoms/`)

| Composant | Usage |
|---|---|
| `Button` | `variant` primary (action principale, une par vue) · secondary · danger ; `size` sm/md/lg (lg = 44px tactile) ; `loading` (ghost + spinner, `aria-busy`), `icon`. Disabled : opacité 0.3. |
| `Badge` | `variant` critical/warning/safe/info (avec glow) ou neutral. Pour une sévérité, préférer `SeverityBadge`. Neutre « discret » : `bg-white/[0.06] text-fg-secondary`. |
| `Input` / `Textarea` | `label`, `hint`, `error`, `mono` (données brutes). Reliés via `Field` (`aria-describedby`, `role="alert"` sur l'erreur). |
| `Switch` | interrupteur on/off (`role="switch"`, `aria-checked`). Props : `checked`, `onChange`, `labelledBy`, `describedBy?`. Allumé = blanc (`bg-btn-primary`, comme le bouton primary), éteint = contour `fg-secondary` ; la position du bouton change aussi, donc l'état n'est jamais porté par la couleur seule. Toujours le placer à côté d'un libellé visible dont l'id est passé en `labelledBy`. |
| `StatusDot` | `status` online/offline/syncing/error, `showLabel`. « syncing » = blanc qui respire (pas de couleur). |
| `ServiceLogo` | `service` aws/gcp/github, `size` sm/md. Monogramme teinté. `SERVICE_NAME` donne le nom complet. |
| `Tooltip` | texte court, `side`, `delay`. Fondu seul. Escape ferme. |

### Molecules (`components/molecules/`)

| Composant | Usage |
|---|---|
| `SeverityBadge` | **toujours** pour afficher une sévérité : icône + libellé + glow. |
| `IncidentCard` / `IncidentFeed` | ligne de feed (bordure gauche 2px pour critique/warning, voile rouge 3 % pour critique) ; le feed trie par sévérité puis date, grille 2 colonnes `lg`, `role="feed"`. Titre = lien étiré sur la card. |
| `MetricCard` | KPI : label, `value`, `unit`, `trend` (`direction`, `label`, `tone` critical/safe), sparkline décorative. À placer dans une grille parente : la card occupe 3 rangées en sous-grille (`row-span-3 grid-rows-subgrid`) pour aligner label/chiffre/tendance ; l'espacement vertical passe par `mb-4` + `-mb-4` sur le conteneur. |
| `SourceCard` | source cloud : statut (voile vert/rouge 2 %), erreur actionnable, dernière synchro. |
| `NightSummary` | widget « Pendant que tu dormais » : 3 lignes par sévérité (critique d'abord), stagger 80 ms ; une seule ligne « Nuit calme » si rien. |
| `MapPreview` | aperçu de carte (placeholder + lien vers `/map`). |
| `AiSummary` | contenu IA structuré en brief (ce qui s'est passé / impact / données exposées), fond `white/[0.02]`. |
| `Timeline` | événements chronologiques ; le déclencheur a un dot plus gros, coloré. |
| `ReasoningCard` | disclosure fermé par défaut (`expandCollapse`). |
| `Playbook` | étapes numérotées avec cases à cocher (état local). |
| `SettingsSection` | bloc de la page Settings : titre `h2`, description, contenu (card standard, `aria-labelledby`). |
| `FilterGroup` | groupe de boutons ghost (`aria-pressed`) ; actif = `bg-white/[0.06]`. |

### Layout (`components/layout/`)

`AppLayout` (lien d'évitement, sidebar fixe 240px + contenu, ⌘K/Ctrl+K) · `Sidebar` / `SidebarContent` / `SidebarNav` (desktop fixe, **drawer mobile** modal avec focus piégé) ·
`Header` (fil d'Ariane, hint ⌘K, notifications, avatar ; transparent, sans bordure) · `CommandPalette` (instantanée, combobox/listbox).
La navigation vit dans `lib/nav.ts` (`placeholder: true` = servi par `app/[section]`).

### Pages et blocs de page

`dashboard/Dashboard` · `incident/IncidentsPage`, `IncidentDetail`, `IncidentHeader` · `sources/SourcesPage`, `AddSourceModal` ·
`map/AttackMap`, `AttackCanvas`, `AttackPanel` · `settings/SettingsPage` (squelette statique : champs du profil désactivés, « Inviter » sans effet, interrupteurs en état local).
Routes : `/` · `/incidents` · `/incidents/[id]` (les 8 incidents de démo ; id inconnu = 404) · `/sources` · `/map` · `/settings` · `/veille`, `/terminal` (seuls placeholders, `placeholder: true` dans `lib/nav.ts`).
Une page ne doit pas être masquée par `app/[section]` : n'y laisser que les écrans sans page dédiée.

### Quand utiliser quoi

- Afficher un niveau de gravité → `SeverityBadge`. Un statut de source → `StatusDot`. Une donnée technique → `font-mono`.
- Une liste d'incidents → `IncidentFeed`. Une grille de KPI → `MetricCard` dans une grille 2/4 colonnes.
- Une action principale → `Button` primary (une seule par vue) ; action secondaire → secondary ; action destructive ou d'escalade → danger.
- Un contenu repliable → `ReasoningCard` / `expandCollapse`. Une modale → copier `AddSourceModal` (instantanée, focus piégé).
- Un filtre → `FilterGroup`. Une grande vue plein écran → hauteur `h-[calc(100dvh-3.5rem)]`, sans scroll de page (cf. `AttackMap`).

## 4. Conventions de code

- Tailwind utility classes uniquement. CSS custom seulement pour les keyframes (dans `tailwind.config.ts`) et `globals.css` (fond, scrollbars).
- `cn()` (`lib/cn.ts`) pour fusionner les classes. **tailwind-merge ne connaît pas les tokens custom** : toute nouvelle taille de texte, `bg-image` ou ombre custom doit être déclarée dans `lib/cn.ts`, sinon `text-body-sm` efface `text-fg`.
- Variantes de composants avec `class-variance-authority` (cf. `Button`, `Badge`).
- Données de démo dans `lib/demo/*` (`dashboard.ts`, `sources.ts`, `attacks.ts`, `incidents/`) ; elles doivent rester cohérentes entre elles (mêmes IP, horaires, compteurs).
- **`lib/demo/incidents/`** : le détail de chaque incident, un fichier par incident (`inc-4821.ts`, `inc-4819.ts`, `inc-4818.ts`, `inc-4815.ts`, `inc-4813.ts`, `inc-4811.ts`, `inc-4809.ts`, `inc-4806.ts`), plus `types.ts` et `index.ts`.
  - Un fichier exporte un `IncidentBody` : `summary` (`happened`, `impact`, `exposed: { heading, lines[] }`), `timeline` (événements ISO, un seul `trigger`), `reasoning` (3-4 raisons), `playbook` (étapes `step-N`).
  - L'**incident lui-même** (titre, sévérité, source, date, IP/CVE) n'est jamais dupliqué : `index.ts` l'assemble depuis la liste de `lib/demo/dashboard.ts` pour que feed et détail ne divergent pas. `INCIDENT_DETAILS` est la table exportée ; importer les types depuis `@/lib/demo/incidents`.
  - Pour ajouter un incident : l'ajouter à `dashboard.ts`, créer son `inc-XXXX.ts`, l'enregistrer dans `BODIES` (`index.ts`). La page `/incidents/[id]` génère ses routes depuis `INCIDENT_DETAILS` et passe `key={id}` à `IncidentDetail` pour ne pas partager l'état (statut, étapes cochées) entre deux incidents.
  - `exposed.heading` s'adapte à l'incident (« Données exposées », « Comptes ciblés », « Secret concerné », « Composants concernés »…) ; la ligne d'impact de `AiSummary` prend la teinte de la sévérité.
- Dates : `formatTimestampUtc` / `formatTimeUtc` (`lib/format.ts`) — déterministes en UTC, donc identiques serveur/client (pas de mismatch d'hydratation). Les aléas décoratifs sont seedés (`lib/sparkline.ts`).
- Chaque page exporte un `metadata.title` du type `"Page · ClearSOC"` ; les données dynamiques passent par `generateMetadata`.
- Mobile : sidebar → drawer, grilles → une colonne. Cibles tactiles ≥ 44px pour les actions principales (`size="lg"`).
- Workflow git : commits au nom du développeur, uniquement sur demande explicite (voir `CLAUDE.md`).

## 5. Do / Don't visuels

**Do**
- Fond `#0A0A0A`, cards `#111` avec bordure `line`, hover `line-hover`.
- Bouton primary blanc discret (13px, 500), secondary transparent bordure `#333`, danger transparent bordure `rgba(255,69,69,0.2)`.
- Une icône lucide (`size-4`, `aria-hidden`) à côté du texte, jamais seule sans libellé accessible.
- Glow blanc très subtil au survol des éléments interactifs.
- Chiffres en `tabular-nums`, données techniques en mono.

**Don't**
- Pas de gradient, de violet, de couleur d'accent, de couleur saturée sur une grande surface.
- Pas de bordure épaisse, d'ombre lourde, de radius > 16px, de « bento bubble ».
- Pas de scale sur le bouton primary. Pas d'emoji de drapeau (ils ne s'affichent pas sous Windows) : badge mono avec le code pays.
- Pas de texte informatif en `fg-muted`. Pas de valeur de couleur arbitraire dans un composant.
- Pas d'animation sur la palette de commandes, les changements de données ou le filtrage d'une liste.

## 6. Accessibilité (WCAG 2.1 AA) — patterns en place

- **Focus visible** : `focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-fg/50` (5:1 ; `/30` était trop faible). Sur une card dont le lien est étiré : `has-[:focus-visible]:ring-2`.
- **Contrastes** : texte informatif ≥ 4,5:1 (`fg` 17–19:1, `fg-secondary` 4,9–5,6:1, sévérités ≥ 5:1). Bordure d'une case à cocher : `border-fg-secondary` (3:1).
- **Sévérité** : jamais la couleur seule (icône + libellé, `sr-only` pour la source). Tendances : flèche + texte `sr-only`.
- **Landmarks et titres** : lien d'évitement « Aller au contenu » → `<main id="main">` ; un `h1` par page (visible ou `sr-only`) ; `<nav aria-label>`, `aria-current="page"`.
- **Modales et drawer** : `role="dialog"` + `aria-modal` + `aria-labelledby`, focus piégé (Tab/Maj+Tab), Escape ferme, retour du focus à l'élément déclencheur, arrière-plan `inert` sous le drawer.
- **Palette** : combobox (`aria-expanded`, `aria-controls`, `aria-activedescendant`, `aria-autocomplete="list"`) + listbox en groupes.
- **Interrupteur** : `role="switch"` + `aria-checked`, nommé par `aria-labelledby` (libellé visible) et décrit par `aria-describedby` ; focus visible `ring-fg/50`.
- **Disclosure** : `button` avec `aria-expanded` / `aria-controls` dans un titre.
- **Formulaires** : `<label>` relié, `aria-invalid`, erreur en `role="alert"`, aide via `aria-describedby`.
- **Annonces** : `role="status"` pour le résultat d'un filtre ; le focus passe au statut quand un bouton se désactive.
- **Listes** : `role="feed"` avec `aria-posinset` / `aria-setsize` ; `<time dateTime>` pour les dates (jamais sans attribut).
- **Mouvement** : `prefers-reduced-motion` honoré (Framer via `MotionConfig`, CSS via `motion-reduce:`, canvas statique) ; toute animation > 5 s a un bouton pause.
- **Éléments décoratifs** : `aria-hidden` (sparklines, canvas, icônes, filets). L'information du canvas de la carte est dans le panneau latéral.

Écarts connus (P2/P3 non traités) : `lang="en"` sur les termes anglais (Acknowledge, Settings, Map, soon), focus sur le premier champ invalide après validation,
`aria-controls` du disclosure pointant vers un panneau absent quand il est replié, tooltip non survolable, `role="feed"` sans navigation Page Up/Down.
Aucun test avec lecteur d'écran ni axe n'a été fait : à valider avant une certification.
