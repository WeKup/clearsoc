import type { MotionProps, TargetAndTransition, Variants } from "framer-motion";

/**
 * ClearSOC — presets de motion.
 *
 * Usage : <motion.div {...fadeSlideUp} />
 *
 * - Tous utilisent l'ease-out principal cubic-bezier(0.16, 1, 0.3, 1).
 * - Chaque preset a une variante `*Reduced` (fade seul, aucun translate).
 *   <MotionConfig reducedMotion="user"> (cf. components/Providers.tsx) applique déjà
 *   ce comportement aux transforms ; les variantes explicites servent quand on veut
 *   choisir soi-même (usePrefersReducedMotion(), jamais useReducedMotion() de Framer,
 *   qui crée un écart d'hydratation).
 * - Ce fichier n'importe que des types de framer-motion : il peut être lu depuis
 *   un composant serveur ; seuls les <motion.*> doivent vivre dans un composant client.
 * - Les valeurs brutes pour le CSS (quand Framer Motion est overkill) sont dans `motionCss`.
 */

/* -------------------------------------------------------------------------- */
/* Valeurs de base                                                            */
/* -------------------------------------------------------------------------- */

export const EASE_OUT: [number, number, number, number] = [0.16, 1, 0.3, 1];
export const EASE_IN_OUT: [number, number, number, number] = [0.77, 0, 0.175, 1];

/** Durées en secondes (Framer Motion). */
export const DURATION = {
  micro: 0.15, // hover, press feedback
  small: 0.2, // tooltips, hover de card
  medium: 0.3, // dropdowns, popovers, accordéons
  large: 0.4, // entrées standard
  exit: 0.32, // sorties : 400ms × 0.8
  page: 0.5, // transitions de page
} as const;

export const OFFSET_Y = 8;
export const STAGGER = 0.05; // 50ms entre items
/** Au-delà de ce rang, plus de délai supplémentaire : le feed ne doit jamais faire attendre. */
export const STAGGER_CAP = 10;

/** Valeurs brutes pour CSS / Tailwind / styles inline. */
export const motionCss = {
  easeOut: "cubic-bezier(0.16, 1, 0.3, 1)",
  easeInOut: "cubic-bezier(0.77, 0, 0.175, 1)",
  duration: {
    micro: "150ms",
    small: "200ms",
    medium: "300ms",
    large: "400ms",
    exit: "320ms",
    page: "500ms",
  },
  offsetY: "8px",
  staggerMs: 50,
  pulse: { min: 0.4, max: 1, cycle: "2s" },
  card: {
    border: "rgba(255, 255, 255, 0.06)",
    borderHover: "rgba(255, 255, 255, 0.1)",
    glowRest: "0 0 20px rgba(255, 255, 255, 0)",
    glowHover: "0 0 20px rgba(255, 255, 255, 0.04)",
  },
} as const;

const enter = { duration: DURATION.large, ease: EASE_OUT };
const exit = { duration: DURATION.exit, ease: EASE_OUT };

/* -------------------------------------------------------------------------- */
/* 1. fadeSlideUp — entrée standard                                           */
/* -------------------------------------------------------------------------- */

export const fadeSlideUp = {
  initial: { opacity: 0, y: OFFSET_Y },
  animate: { opacity: 1, y: 0 },
  transition: enter,
} satisfies MotionProps;

export const fadeSlideUpReduced = {
  initial: { opacity: 0 },
  animate: { opacity: 1 },
  transition: enter,
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 2. fadeSlideDown — sortie (inverse, 320ms)                                 */
/*    <motion.div {...fadeSlideUp} {...fadeSlideDown}> dans <AnimatePresence> */
/* -------------------------------------------------------------------------- */

export const fadeSlideDown = {
  exit: { opacity: 0, y: OFFSET_Y, transition: exit },
} satisfies MotionProps;

export const fadeSlideDownReduced = {
  exit: { opacity: 0, transition: exit },
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 3 + 4. staggerContainer / staggerItem                                      */
/*    Parent : <motion.ul {...staggerContainer}>                              */
/*    Enfant : <motion.li {...staggerItem}>                                   */
/* -------------------------------------------------------------------------- */

export const staggerContainer = {
  variants: {
    hidden: {},
    visible: { transition: { staggerChildren: STAGGER } },
  } satisfies Variants,
  initial: "hidden",
  animate: "visible",
} satisfies MotionProps;

export const staggerItem = {
  variants: {
    hidden: { opacity: 0, y: OFFSET_Y },
    visible: { opacity: 1, y: 0, transition: enter },
  } satisfies Variants,
} satisfies MotionProps;

export const staggerItemReduced = {
  variants: {
    hidden: { opacity: 0 },
    visible: { opacity: 1, transition: enter },
  } satisfies Variants,
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 5. scalePress — feedback bouton (scale 0.97 au tap, 150ms)                 */
/* -------------------------------------------------------------------------- */

export const scalePress = {
  whileTap: {
    scale: 0.97,
    transition: { duration: DURATION.micro, ease: EASE_OUT },
  },
} satisfies MotionProps;

/** Reduced : pas de scale, le feedback passe par les états CSS (hover/focus). */
export const scalePressReduced = {} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 6. cardHover — bordure + glow subtil (200ms)                               */
/*    À combiner avec style={cardRestStyle} : Framer anime le glow depuis un  */
/*    état de repos explicite (animer depuis "none" n'interpole pas).         */
/* -------------------------------------------------------------------------- */

export const cardRestStyle = {
  boxShadow: motionCss.card.glowRest,
} as const;

const cardHoverTarget = {
  // Les 4 côtés séparément : une card peut garder une bordure gauche colorée (sévérité).
  borderTopColor: motionCss.card.borderHover,
  borderRightColor: motionCss.card.borderHover,
  borderBottomColor: motionCss.card.borderHover,
  borderLeftColor: motionCss.card.borderHover,
  boxShadow: motionCss.card.glowHover,
  transition: { duration: DURATION.small, ease: EASE_OUT },
} satisfies TargetAndTransition;

export const cardHover = { whileHover: cardHoverTarget } satisfies MotionProps;

/** Reduced : la bordure change (pas de mouvement), on garde l'effet. */
export const cardHoverReduced = cardHover;

/* -------------------------------------------------------------------------- */
/* 7. pageTransition — fade + slide, 500ms                                    */
/* -------------------------------------------------------------------------- */

export const pageTransition = {
  initial: { opacity: 0, y: OFFSET_Y },
  animate: {
    opacity: 1,
    y: 0,
    transition: { duration: DURATION.page, ease: EASE_OUT },
  },
  exit: {
    opacity: 0,
    y: -OFFSET_Y,
    transition: { duration: DURATION.page * 0.8, ease: EASE_OUT },
  },
} satisfies MotionProps;

export const pageTransitionReduced = {
  initial: { opacity: 0 },
  animate: {
    opacity: 1,
    transition: { duration: DURATION.page, ease: EASE_OUT },
  },
  exit: {
    opacity: 0,
    transition: { duration: DURATION.page * 0.8, ease: EASE_OUT },
  },
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 8. listItem — item de feed, slide-up + fade, délai selon l'index           */
/*    Joué au montage uniquement (premier chargement), jamais au scroll.      */
/* -------------------------------------------------------------------------- */

export function listItem(index = 0) {
  return {
    initial: { opacity: 0, y: OFFSET_Y },
    animate: {
      opacity: 1,
      y: 0,
      transition: { ...enter, delay: Math.min(index, STAGGER_CAP) * STAGGER },
    },
  } satisfies MotionProps;
}

export function listItemReduced(index = 0) {
  return {
    initial: { opacity: 0 },
    animate: {
      opacity: 1,
      transition: { ...enter, delay: Math.min(index, STAGGER_CAP) * STAGGER },
    },
  } satisfies MotionProps;
}

/* -------------------------------------------------------------------------- */
/* 9. expandCollapse — accordéon / disclosure (height auto + fade, 300ms)     */
/*    Le conteneur doit avoir overflow-hidden.                                */
/* -------------------------------------------------------------------------- */

const expandTransition = { duration: DURATION.medium, ease: EASE_OUT };

export const expandCollapse = {
  variants: {
    collapsed: { height: 0, opacity: 0, transition: expandTransition },
    expanded: { height: "auto", opacity: 1, transition: expandTransition },
  } satisfies Variants,
  initial: "collapsed",
  animate: "expanded",
  exit: "collapsed",
} satisfies MotionProps;

/** Reduced : fade seul, la hauteur change sans animation. */
export const expandCollapseReduced = {
  variants: {
    collapsed: { height: 0, opacity: 0, transition: { duration: 0 } },
    expanded: { height: "auto", opacity: 1, transition: expandTransition },
  } satisfies Variants,
  initial: "collapsed",
  animate: "expanded",
  exit: "collapsed",
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 10. pulseGlow — boucle subtile (StatusDot "syncing")                       */
/*     Opacité 0.4 ↔ 1, cycle complet de 2s (2 × 1s en aller-retour).         */
/* -------------------------------------------------------------------------- */

export const pulseGlow = {
  initial: { opacity: 0.4 },
  animate: { opacity: 1 },
  transition: {
    duration: 1,
    ease: EASE_OUT,
    repeat: Infinity,
    repeatType: "reverse",
  },
} satisfies MotionProps;

/** Reduced : pas de boucle, le point reste plein. */
export const pulseGlowReduced = {
  initial: { opacity: 1 },
  animate: { opacity: 1 },
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 11. drawer + overlayFade — sidebar mobile (panneau 400ms, sortie 320ms)    */
/*     Backdrop : fade seul. Panneau : slide depuis la gauche.                */
/*     À placer dans <AnimatePresence>.                                       */
/* -------------------------------------------------------------------------- */

export const overlayFade = {
  initial: { opacity: 0 },
  animate: { opacity: 1, transition: enter },
  exit: { opacity: 0, transition: exit },
} satisfies MotionProps;

export const drawer = {
  initial: { x: "-100%" },
  animate: { x: 0, transition: enter },
  exit: { x: "-100%", transition: exit },
} satisfies MotionProps;

/** Reduced : pas de translate, le panneau apparaît en fondu. */
export const drawerReduced = {
  initial: { opacity: 0 },
  animate: { opacity: 1, transition: enter },
  exit: { opacity: 0, transition: exit },
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* 12. staggerContainerAt — stagger au pas variable (widget : 80ms)           */
/*     Même usage que staggerContainer, avec staggerItem sur les enfants.     */
/* -------------------------------------------------------------------------- */

export function staggerContainerAt(step: number, delay = 0) {
  return {
    variants: {
      hidden: {},
      visible: { transition: { staggerChildren: step, delayChildren: delay } },
    } satisfies Variants,
    initial: "hidden",
    animate: "visible",
  } satisfies MotionProps;
}

/* -------------------------------------------------------------------------- */
/* 13. fadeSlideUpDelayed — section de page, délai = rang × 100ms             */
/* -------------------------------------------------------------------------- */

const SECTION_STEP = 0.1;

export function fadeSlideUpDelayed(order = 0) {
  return {
    initial: { opacity: 0, y: OFFSET_Y },
    animate: { opacity: 1, y: 0, transition: { ...enter, delay: order * SECTION_STEP } },
  } satisfies MotionProps;
}

export function fadeSlideUpDelayedReduced(order = 0) {
  return {
    initial: { opacity: 0 },
    animate: { opacity: 1, transition: { ...enter, delay: order * SECTION_STEP } },
  } satisfies MotionProps;
}

/* -------------------------------------------------------------------------- */
/* 14. scaleIn — apparition d'un état unique ("Nuit calme")                   */
/* -------------------------------------------------------------------------- */

export const scaleIn = {
  initial: { opacity: 0, scale: 0.96 },
  animate: { opacity: 1, scale: 1, transition: enter },
} satisfies MotionProps;

/** Reduced : fade seul. */
export const scaleInReduced = {
  initial: { opacity: 0 },
  animate: { opacity: 1, transition: enter },
} satisfies MotionProps;

/* -------------------------------------------------------------------------- */
/* Variantes reduced regroupées                                               */
/* -------------------------------------------------------------------------- */

export const reducedPresets = {
  fadeSlideUp: fadeSlideUpReduced,
  fadeSlideDown: fadeSlideDownReduced,
  staggerItem: staggerItemReduced,
  scalePress: scalePressReduced,
  cardHover: cardHoverReduced,
  pageTransition: pageTransitionReduced,
  listItem: listItemReduced,
  expandCollapse: expandCollapseReduced,
  pulseGlow: pulseGlowReduced,
  drawer: drawerReduced,
} as const;
