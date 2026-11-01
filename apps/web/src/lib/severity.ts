export type Severity = "critical" | "warning" | "safe" | "info";

/** Libellés visibles + lus par les lecteurs d'écran (la couleur seule ne porte jamais le sens). */
export const SEVERITY_LABEL: Record<Severity, string> = {
  critical: "Critique",
  warning: "Attention",
  safe: "Sûr",
  info: "Info",
};

/** Ordre de tri du feed : critique d'abord. */
export const SEVERITY_RANK: Record<Severity, number> = {
  critical: 0,
  warning: 1,
  info: 2,
  safe: 3,
};

/** Couleurs hex, pour les valeurs que Framer Motion doit connaître (bordure gauche). */
export const SEVERITY_HEX: Record<Severity, string> = {
  critical: "#FF4545",
  warning: "#FFBA18",
  safe: "#46E891",
  info: "#5B8AF5",
};
