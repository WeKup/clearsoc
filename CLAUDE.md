# ClearSOC

## Architecture
Monorepo. App principale dans apps/web/ (Next.js 16 App Router, 
React 19, Tailwind 3, TypeScript strict, Framer Motion).
Le design system (tokens, composants, motion) vit dans apps/web/src/.

## Produit
Plateforme SOC cloud-native pour petites équipes tech (1-50 devs).
"Le Linear/Notion de la cybersec." Tu branches tes sources cloud 
(AWS, GCP, GitHub), l'IA trie les alertes, tu reçois uniquement 
ce qui compte avec le contexte pour agir.
Cible : startups/PME tech ET grands comptes.

## Identité visuelle — NE DÉVIE JAMAIS

### Palette — Direction "Blanc Linear"
- Fond principal : #0A0A0A
- Fond élevé (cards, sidebar) : #111111
- Fond subtle (sections, hover) : #161616
- Fond input : #1A1A1A
- Bordures cards : 1px solid rgba(255,255,255,0.06), hover → 0.1
- Texte principal : #FAFAFA
- Texte secondaire : #888888
- Texte muted : #555555 — fg-muted (#555) est réservé aux éléments
  décoratifs (icônes, séparateurs). Tout texte informatif utilise
  fg-secondary (#888) minimum pour respecter WCAG AA.
- Accent d'action : blanc #E8E8E8 (boutons primary), hover → #FAFAFA + glow
- Sévérité critique : #FF4545
- Sévérité warning : #FFBA18
- Sévérité safe : #46E891
- Sévérité info : #5B8AF5
- AUCUN GRADIENT dans l'UI. AUCUN VIOLET. AUCUNE COULEUR D'ACCENT.
- La couleur n'apparaît QUE dans les badges/indicateurs de sévérité.
  Quand l'utilisateur voit de la couleur = quelque chose se passe.

### Typographie
- UI : Geist Sans (fallback: Inter, system-ui)
- Données techniques (IP, timestamps, hashes, CVE, logs) : Geist Mono
- Scale : 11px caption / 13px body-sm / 14px body / 16px subtitle / 
  20px title / 28px heading / 40px hero
- Weights : 400 regular, 500 medium (labels, boutons), 600 semibold (titres)
- Line-height : 1.5 body, 1.2 headings

### Spacing & Radius
- Scale : 4, 8, 12, 16, 20, 24, 32, 48, 64
- Radius : 6px badges / 8px boutons-inputs / 12px cards-modals / 16px max
- Jamais au-delà de 16px

### Shadows & Effects
- Pas de drop shadows classiques
- Glow blanc hover : 0 0 16px rgba(255,255,255,0.1)
- Backdrop blur overlays : backdrop-filter: blur(16px) saturate(180%)
- Badges sévérité : box-shadow 0 0 8px rgba(couleur, 0.2)
- Grid pattern fond : repeating-linear-gradient rgba(255,255,255,0.02) 64px

### Motion — Apple-style, lent et élégant
- Ease-out : cubic-bezier(0.16, 1, 0.3, 1)
- Ease-in-out modals : cubic-bezier(0.77, 0, 0.175, 1)
- Durées : 150ms micro / 200ms small / 300ms medium / 400-500ms large
- Stagger : 50ms entre items
- Entrée : opacity 0 + translateY(8px) → settled
- Sortie : inverse × 0.8
- EXCEPTION : Command Palette = instantané, 0ms
- prefers-reduced-motion : garder fades, retirer translates
- Presets dans utils/motion.ts — TOUJOURS les utiliser, jamais ad hoc

### NE PAS animer
- Command Palette (instantané)
- Changements de données MetricCards (swap, pas de counting)
- Badges de sévérité (toujours visibles immédiatement)
- Contenu du feed au scroll (seulement au premier montage)

### Boutons
- Primary : fond #E8E8E8, texte #0A0A0A, font-weight 500, 
  font-size 13px, py-2. Hover : fond #FAFAFA + glow blanc. Pas de scale.
- Secondary : transparent, border #333, texte #FAFAFA
- Danger : transparent, border rgba(255,69,69,0.2), texte #FF4545
- Loading : ghost border #333 + spinner blanc + texte #888
- Disabled : opacity 0.3, cursor not-allowed
- Focus ring : blanc rgba(250,250,250,0.5)

### Cards
- Toutes : border 1px solid rgba(255,255,255,0.06), radius 12px, fond #111
- Hover : border rgba(255,255,255,0.1)
- IncidentCard critique : fond rgba(255,69,69,0.03) + border-left 2px #FF4545
- IncidentCard warning : border-left 2px #FFBA18
- SourceCard en ligne : fond rgba(70,232,145,0.02)
- SourceCard erreur : fond rgba(255,69,69,0.02)
- MetricCards : chiffre text-4xl font-semibold + sparkline SVG décorative

### Conventions code
- Composants serveur par défaut, "use client" si interactions/animations
- Tailwind utility classes, pas de CSS custom sauf keyframes
- TypeScript strict
- Chaque composant = un fichier séparé
- Framer Motion pour animations complexes (stagger, springs, layout)
- CSS transitions pour le reste
- Données réalistes (vraies IP, CVE, services cloud), jamais lorem ipsum
- Mobile responsive : sidebar → drawer, grilles → single column
- JAMAIS bordures épaisses, JAMAIS shadows lourdes, JAMAIS couleurs 
  saturées sur grandes surfaces

### Références visuelles
- Mood : Raycast (dark chaleureux, pas corporate)
- Layout : Linear (feed, sidebar)
- Boutons : Linear (blanc sur noir, discrets)
- Motion : Apple (lent, élégant)
- Texture : Raycast devs page (grid subtil en fond)

## Écrans du projet (dans l'ordre de build)
Front terminé (écrans 1 à 8). Phase 1 backend terminée.
Points d'entrée : docs/architecture.md (carte du projet) et
docs/phase1/etat.md (état et décisions à retenir).
1. Design system + composants atoms/molecules
2. Sidebar + AppLayout + CommandPalette + Header
3. Dashboard — widget "Pendant que tu dormais" + grille bento 
   métriques + feed incidents + mini-map preview
4. Incident Detail — résumé IA + timeline + playbook + actions
5. Sources — grille + modal ajout
6. Attack Map — globe pointillés + lignes animées
7. Audit animation (lis skills/find-animation-opportunities.md)
8. Audit accessibilité WCAG 2.1 AA (lis skills/accessibility-audit.md)

## Skills de référence
Quand tu travailles sur une phase spécifique, lis le skill 
correspondant AVANT de coder :
- Grille dashboard / layout bento → lis skills/bento-ui.md
- Audit animations → lis skills/find-animation-opportunities.md
- Audit accessibilité → lis skills/accessibility-audit.md

## Widget "Pendant que tu dormais" (Phase 3)
LE premier élément vu chaque matin. Structure :
- Header : "Pendant que tu dormais" + timestamp (ex: "23h → 8h")
- 3 lignes, une par sévérité :
  - 🔴 "2 incidents critiques" — fond rgba(255,69,69,0.08), 
    texte #FF4545, cliquable
  - 🟡 "5 alertes à checker" — fond rgba(255,186,24,0.08), 
    texte #FFBA18, cliquable
  - 🟢 "RAS sur 3 sources" — fond rgba(70,232,145,0.08), 
    texte #46E891
- Chaque ligne : badge count + label + chevron
- Animation : stagger 80ms, slide-up + fade, rouge en premier
- Si tout est vert : une seule ligne "Nuit calme ✓", scale-in
- Card : fond #111, radius 12px, padding 20px, aucune bordure

## Commits
- Commits au nom de Maxime uniquement
- Aucune mention de Claude, ni en co-auteur, ni dans les messages 
  de commit, ni nulle part
- Ne commite que quand on te le demande explicitement
- Format : "type: description" (feat, fix, polish, refactor, docs)