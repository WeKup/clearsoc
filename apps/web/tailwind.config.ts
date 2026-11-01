import type { Config } from "tailwindcss";

/**
 * ClearSOC — design tokens. Direction "Blanc Linear".
 * Source de vérité unique : toute valeur visuelle vient d'ici.
 *
 * Règle de couleur : la couleur n'existe que dans les badges de sévérité
 * (+ bordure gauche des incidents critiques/warning, bouton danger, monogrammes
 * de services). Tout le reste est blanc / gris / noir.
 */
const config: Config = {
  // Pas de :hover collant sur écran tactile
  future: { hoverOnlyWhenSupported: true },
  content: ["./src/**/*.{ts,tsx}"],
  theme: {
    // Radius : jamais au-delà de 16px (pas de "bento bubble").
    borderRadius: {
      none: "0",
      badge: "6px", // badges, tags
      control: "8px", // boutons, inputs
      card: "12px", // cards, modals, panels
      container: "16px", // gros containers
      full: "9999px", // uniquement pour les dots / avatars
    },
    extend: {
      colors: {
        bg: {
          DEFAULT: "#0A0A0A", // fond principal
          elevated: "#111111", // cards, sidebar
          subtle: "#161616", // sections, hover
          well: "#1A1A1A", // input / well
        },
        line: {
          DEFAULT: "rgba(255, 255, 255, 0.06)", // bordure de card
          hover: "rgba(255, 255, 255, 0.1)", // bordure de card au survol
          strong: "#333333", // bordure de bouton secondary
        },
        fg: {
          DEFAULT: "#FAFAFA",
          secondary: "#888888",
          muted: "#555555",
          inactive: "#888888", // item de nav inactif (AA : #666 ne faisait que 3,3:1)
          hover: "#FAFAFA", // item de nav au survol
        },
        avatar: "#222222", // placeholder d'avatar
        severity: {
          critical: "#FF4545",
          warning: "#FFBA18",
          safe: "#46E891",
          info: "#5B8AF5",
        },
        // Bouton primary : #E8E8E8 au repos (le blanc pur flashe), #FAFAFA au survol
        btn: {
          primary: "#E8E8E8",
          "primary-hover": "#FAFAFA",
        },
        // Monogrammes de services (fond teinté uniquement)
        brand: {
          aws: "#FF9900",
          gcp: "#4285F4",
          github: "#FAFAFA",
        },
      },
      fontFamily: {
        sans: ["var(--font-geist-sans)", "Inter", "system-ui", "sans-serif"],
        mono: [
          "var(--font-geist-mono)",
          "ui-monospace",
          "SFMono-Regular",
          "monospace",
        ],
      },
      // Scale typo : 11 / 13 / 14 / 16 / 20 / 28 / 40
      fontSize: {
        caption: ["11px", { lineHeight: "1.5" }],
        "body-sm": ["13px", { lineHeight: "1.5" }],
        body: ["14px", { lineHeight: "1.5" }],
        subtitle: ["16px", { lineHeight: "1.5" }],
        title: ["20px", { lineHeight: "1.2" }],
        heading: ["28px", { lineHeight: "1.2" }],
        hero: ["40px", { lineHeight: "1.2" }],
      },
      // Spacing : 4, 8, 12, 16, 20, 24, 32, 48, 64 (= échelle Tailwind 1,2,3,4,5,6,8,12,16).
      // On étend plutôt qu'on remplace, pour garder h-9 / h-11 (cibles tactiles).
      boxShadow: {
        none: "none",
        // Glow blanc très subtil (hover des éléments interactifs)
        glow: "0 0 20px rgba(255, 255, 255, 0.04)",
        "glow-neutral": "0 0 8px rgba(250, 250, 250, 0.25)",
        // Bouton primary au survol (il s'éclaircit + halo, pas de scale)
        button: "0 0 16px rgba(255, 255, 255, 0.1)",
        // Badges de sévérité : léger glow de leur couleur
        "glow-critical": "0 0 8px rgba(255, 69, 69, 0.2)",
        "glow-warning": "0 0 8px rgba(255, 186, 24, 0.2)",
        "glow-safe": "0 0 8px rgba(70, 232, 145, 0.2)",
        "glow-info": "0 0 8px rgba(91, 138, 245, 0.2)",
      },
      backgroundImage: {
        // Voile de sévérité sur une card (se superpose au fond #111)
        "tint-critical":
          "linear-gradient(rgba(255, 69, 69, 0.03), rgba(255, 69, 69, 0.03))",
        // Voiles de statut des SourceCards : le statut doit se sentir, pas juste se lire
        "tint-online":
          "linear-gradient(rgba(70, 232, 145, 0.02), rgba(70, 232, 145, 0.02))",
        "tint-error":
          "linear-gradient(rgba(255, 69, 69, 0.02), rgba(255, 69, 69, 0.02))",
      },
      backdropBlur: {
        overlay: "16px",
      },
      backdropSaturate: {
        180: "1.8",
      },
      // Motion — miroir CSS de src/utils/motion.ts (motionCss)
      transitionTimingFunction: {
        out: "cubic-bezier(0.16, 1, 0.3, 1)",
        "in-out": "cubic-bezier(0.77, 0, 0.175, 1)",
      },
      transitionDuration: {
        micro: "150ms", // hover, press feedback
        small: "200ms", // tooltips, badges
        medium: "300ms", // dropdowns, popovers
        large: "400ms", // modals, panels, pages
        xlarge: "500ms",
      },
      keyframes: {
        // Entrée : opacity 0 + translateY(8px) → settled
        enter: {
          from: { opacity: "0", transform: "translateY(8px)" },
          to: { opacity: "1", transform: "translateY(0)" },
        },
        exit: {
          from: { opacity: "1", transform: "translateY(0)" },
          to: { opacity: "0", transform: "translateY(8px)" },
        },
        // Variante reduced-motion : on garde le fade, on retire le translate
        "fade-in": {
          from: { opacity: "0" },
          to: { opacity: "1" },
        },
        "fade-out": {
          from: { opacity: "1" },
          to: { opacity: "0" },
        },
        // Respiration d'une ligne active (miroir de motionCss.pulse : 0.4 ↔ 1, cycle 2 s)
        "pulse-soft": {
          "0%, 100%": { opacity: "0.4" },
          "50%": { opacity: "1" },
        },
      },
      // Animations CSS : pour les cas où Framer Motion est overkill (tooltips…)
      animation: {
        enter: "enter 400ms cubic-bezier(0.16, 1, 0.3, 1) both",
        exit: "exit 320ms cubic-bezier(0.16, 1, 0.3, 1) both",
        "enter-small": "enter 200ms cubic-bezier(0.16, 1, 0.3, 1) both",
        "fade-in": "fade-in 400ms cubic-bezier(0.16, 1, 0.3, 1) both",
        "fade-in-small": "fade-in 200ms cubic-bezier(0.16, 1, 0.3, 1) both",
        "fade-out": "fade-out 320ms cubic-bezier(0.16, 1, 0.3, 1) both",
        "pulse-soft": "pulse-soft 2s ease-in-out infinite",
      },
    },
  },
  plugins: [],
};

export default config;
