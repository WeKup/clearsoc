import type { Severity } from "@/lib/severity";

export type AttackType = "brute-force" | "scan" | "ddos" | "api-abuse";
export type Period = "24h" | "7d" | "30d";

export type LonLat = readonly [lon: number, lat: number];

export interface AttackTarget {
  name: string;
  coords: LonLat;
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

/** Date de référence de la démo (les périodes sont calculées par rapport à elle). */
export const DEMO_NOW = "2026-11-01T08:00:00Z";

export const PERIOD_HOURS: Record<Period, number> = {
  "24h": 24,
  "7d": 24 * 7,
  "30d": 24 * 30,
};

const PROD: AttackTarget = { name: "prod-eu-west-3", coords: [2.35, 48.86] }; // Paris
const ACME: AttackTarget = { name: "acme-corp", coords: [-77.49, 39.04] }; // Ashburn, US-East

/* Données de démo : à remplacer par l'API. */
export const attacks: Attack[] = [
  {
    id: "atk-1",
    ip: "185.220.101.34",
    country: { name: "Allemagne", code: "DE" },
    origin: [8.68, 50.11], // Francfort
    target: PROD,
    type: "brute-force",
    label: "SSH Brute Force",
    severity: "critical",
    at: "2026-11-01T07:42:08Z",
  },
  {
    id: "atk-2",
    ip: "103.152.220.44",
    country: { name: "Chine", code: "CN" },
    origin: [116.4, 39.9], // Pékin
    target: PROD,
    type: "brute-force",
    label: "IAM Login",
    severity: "warning",
    at: "2026-10-31T23:58:04Z",
  },
  {
    id: "atk-3",
    ip: "45.155.205.233",
    country: { name: "Russie", code: "RU" },
    origin: [37.62, 55.75], // Moscou
    target: ACME,
    type: "scan",
    label: "Port Scan",
    severity: "warning",
    at: "2026-10-31T22:10:33Z",
  },
  {
    id: "atk-4",
    ip: "91.240.118.72",
    country: { name: "Ukraine", code: "UA" },
    origin: [30.52, 50.45], // Kyiv
    target: PROD,
    type: "ddos",
    label: "DDoS",
    severity: "critical",
    at: "2026-11-01T07:55:19Z",
  },
  {
    id: "atk-5",
    ip: "23.94.12.88",
    country: { name: "États-Unis", code: "US" },
    origin: [-118.24, 34.05], // Los Angeles
    target: ACME,
    type: "api-abuse",
    label: "API Abuse",
    severity: "warning",
    at: "2026-10-29T14:20:07Z",
  },
  {
    id: "atk-6",
    ip: "141.98.11.41",
    country: { name: "Lituanie", code: "LT" },
    origin: [25.28, 54.69], // Vilnius
    target: PROD,
    type: "brute-force",
    label: "IAM Login",
    severity: "warning",
    at: "2026-10-18T09:30:52Z",
  },
];
