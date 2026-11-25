import type { Severity } from "@/lib/severity";

export type AttackType = "brute-force" | "scan" | "ddos" | "api-abuse";
export type Period = "24h" | "7d" | "30d";

export type LonLat = readonly [lon: number, lat: number];

export interface AttackTarget {
  name: string;
  /** Absente pour une source sans région : l'attaquant s'affiche, sans ligne vers une cible. */
  coords: LonLat | null;
}

export interface Attack {
  id: string;
  ip: string;
  /** Pays d'origine : code ISO (badge) + nom (lu par les lecteurs d'écran). */
  country: { name: string; code: string };
  origin: LonLat;
  target: AttackTarget;
  type: AttackType;
  /** Libellé affiché ("SSH Brute Force", "IAM Login"…). */
  label: string;
  severity: Extract<Severity, "critical" | "warning">;
  /** ISO 8601 */
  at: string;
}

export const TYPE_LABEL: Record<AttackType, string> = {
  "brute-force": "Brute force",
  scan: "Scan",
  ddos: "DDoS",
  "api-abuse": "Abus API",
};

export const PERIOD_HOURS: Record<Period, number> = {
  "24h": 24,
  "7d": 24 * 7,
  "30d": 24 * 30,
};
