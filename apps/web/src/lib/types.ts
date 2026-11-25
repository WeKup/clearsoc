/**
 * Contrat de l'API ClearSOC (`/api/v1`) : la forme exacte des réponses JSON.
 *
 * Types seulement : aucun composant ne les importe encore (branchement du front en 3.5,
 * via `lib/api.ts`). Ils sont la référence des tests de contrat de l'API (D-8) : un JSON
 * Schema en est généré (`apps/api/tests/contract/api-schema.json`) et chaque réponse est
 * validée contre lui. Modifier ce fichier impose de régénérer le schéma (le test vérifie
 * l'empreinte de ce fichier).
 *
 * Conventions : dates ISO 8601 UTC avec `Z` ; nombres bruts, la mise en forme reste côté
 * front (D-7) ; un champ facultatif est absent plutôt que `null`, sauf mention contraire.
 */

/**
 * Date ISO 8601 UTC, à la seconde, avec `Z` (`2026-11-01T03:42:17Z`).
 * @pattern ^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$
 */
export type ApiDateTime = string;

/**
 * Identifiant public d'un incident, propre à l'organisation (D-5).
 * @pattern ^inc-[1-9][0-9]{3,8}$
 */
export type ApiIncidentId = string;

/**
 * UUID (sources, attaques, membres).
 * @pattern ^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$
 */
export type ApiUuid = string;

/**
 * Curseur opaque de pagination : à renvoyer tel quel, jamais à interpréter.
 * @pattern ^[A-Za-z0-9_-]{16,512}$
 */
export type ApiCursor = string;

export type ApiSeverity = "critical" | "warning" | "safe" | "info";
export type ApiService = "aws" | "gcp" | "github" | "webhook";
export type ApiIncidentStatus = "open" | "acknowledged" | "escalated" | "resolved";
export type ApiSourceStatus = "online" | "offline" | "syncing" | "error";
export type ApiAttackType = "brute-force" | "scan" | "ddos" | "api-abuse";
export type ApiMemberRole = "owner" | "member";

/** [longitude, latitude] */
export type ApiLonLat = [number, number];

/** Liste paginée par curseur. `nextCursor` vaut `null` sur la dernière page. */
export interface ApiPage<T> {
  items: T[];
  nextCursor: ApiCursor | null;
  /** Nombre total d'éléments avec les mêmes filtres. */
  total: number;
}

/** Liste courte, non paginée. */
export interface ApiList<T> {
  items: T[];
}

/** Toute erreur : un code stable, jamais de message technique. */
export interface ApiError {
  error: string;
  /** 422 : champs du schéma en cause (`body.name`, `query.limit`…). */
  fields?: string[];
}

// --- Utilisateur ---------------------------------------------------------------------------

/** `GET /me` */
export interface ApiMe {
  id: ApiUuid;
  name: string;
  email: string;
  avatar: string | null;
}

/** `GET` et `PUT /me/notification-preferences` */
export interface ApiNotificationPreferences {
  email: boolean;
  slack: boolean;
  criticalOnly: boolean;
}

// --- Incidents -----------------------------------------------------------------------------

export interface ApiSourceRef {
  service: ApiService;
  name: string;
}

/** Élément du feed (`GET /incidents`, `/dashboard`, `/search`). */
export interface ApiIncident {
  id: ApiIncidentId;
  severity: ApiSeverity;
  title: string;
  detectedAt: ApiDateTime;
  source: ApiSourceRef;
  /** @pattern ^CVE-\d{4}-\d{4,19}$ */
  cve?: string;
  ip?: string;
}

export interface ApiTimelineEvent {
  id: ApiUuid;
  at: ApiDateTime;
  title: string;
  source: ApiSourceRef;
  /** Présent (et vrai) sur le seul événement déclencheur. */
  trigger?: true;
}

export interface ApiPlaybookStep {
  id: string;
  title: string;
  description: string;
}

export interface ApiIncidentSummary {
  happened: string;
  impact: string;
  exposed: { heading: string; lines: string[] };
}

/** `GET /incidents/{id}` : forme plate de la spec, plus `status` (D-8). */
export interface ApiIncidentDetail extends ApiIncident {
  status: ApiIncidentStatus;
  summary: ApiIncidentSummary;
  timeline: ApiTimelineEvent[];
  /**
   * @minItems 2
   * @maxItems 4
   */
  reasoning: string[];
  playbook: ApiPlaybookStep[];
  /** Le front n'affiche « Résumé IA » que si `llm`. */
  textSource: "template" | "llm";
}

/** `POST /incidents/{id}/acknowledge|resolve|escalate` */
export interface ApiIncidentStatusChange {
  id: ApiIncidentId;
  status: ApiIncidentStatus;
}

/** `GET` et `PUT /incidents/{id}/playbook-progress` : étapes cochées (D-17, partagées). */
export interface ApiPlaybookProgress {
  done: string[];
}

export type ApiActivityAction =
  | "created"
  | "viewed"
  | "acknowledged"
  | "escalated"
  | "resolved"
  | "reopened"
  | "playbook_step_checked"
  | "playbook_step_unchecked"
  | "text_generated"
  | "action_prepared";

export interface ApiActivityActor {
  type: "user" | "agent" | "system";
  /** Nom de l'utilisateur, ou identifiant de l'agent (`analyst`…). Absent si inconnu. */
  name?: string;
}

/** Une ligne du journal (`GET /incidents/{id}/activity`). */
export interface ApiActivity {
  /** @pattern ^[0-9]{1,19}$ */
  id: string;
  at: ApiDateTime;
  actor: ApiActivityActor;
  action: ApiActivityAction;
  /** Détails lisibles, choisis par l'API (jamais les métadonnées internes). */
  details?: {
    from?: ApiIncidentStatus;
    to?: ApiIncidentStatus;
    stepId?: string;
    actionId?: ApiResponseActionId;
  };
}

export type ApiIncidentPage = ApiPage<ApiIncident>;
export type ApiActivityPage = ApiPage<ApiActivity>;

// --- Actions de réponse (préparées, jamais exécutées en Phase 1) ---------------------------

export type ApiResponseActionId =
  | "ACTION_DISABLE_ACCESS_KEY"
  | "ACTION_BLOCK_IP"
  | "ACTION_CLOSE_PUBLIC_ACCESS";

/** `POST /incidents/{id}/actions` */
export interface ApiPreparedAction {
  status: "prepared";
  actionId: ApiResponseActionId;
  incidentId: ApiIncidentId;
  /** Ce qui serait fait, en clair. Rien n'est exécuté avant les connecteurs (Phase 3). */
  preview: string;
}

// --- Sources -------------------------------------------------------------------------------

export interface ApiSource {
  id: ApiUuid;
  service: ApiService;
  name: string;
  account: string;
  status: ApiSourceStatus;
  /** `null` tant qu'aucune synchronisation n'a eu lieu. */
  lastSyncAt: ApiDateTime | null;
  error?: string;
  /**
   * Source en ligne dont une fonctionnalité est indisponible (offre GitHub, permission
   * absente) : message actionnable, à afficher sans état d'erreur.
   */
  notice?: string;
  /**
   * Source de démonstration (simulateur) : ses données sont fictives. Présent, et vrai,
   * seulement pour elles ; fixé à la création, jamais modifiable.
   */
  demo?: true;
}

/** Secret de signature d'un webhook : renvoyé une seule fois (création, rotation). */
export interface ApiWebhookSecret {
  /** Chemin à appeler, à préfixer par l'URL publique de l'API. */
  ingestPath: string;
  /** @pattern ^whsec_[A-Za-z0-9_-]{43}$ */
  secret: string;
}

/** `POST /sources` (201) */
export interface ApiCreatedSource {
  source: ApiSource;
  /** Présent pour une source webhook. */
  webhook?: ApiWebhookSecret;
}

/** `PUT /sources/{id}/credentials` : le jeton n'est jamais renvoyé. */
export interface ApiSourceCredentialsReplaced {
  source: ApiSource;
}

/** `POST /sources/{id}/reconnect` */
export interface ApiSourceReconnect {
  source: ApiSource;
}

export interface ApiConnectorPermission {
  name: string;
  reason: string;
}

/** `GET /connectors` */
export interface ApiConnector {
  service: ApiService;
  displayName: string;
  mode: "poll" | "push";
  available: boolean;
  backfillDays: number | null;
  permissions: ApiConnectorPermission[];
}

// --- Carte des attaques --------------------------------------------------------------------

export interface ApiAttack {
  id: ApiUuid;
  ip: string;
  country: {
    name: string;
    /** @pattern ^[A-Z]{2}$ */
    code: string;
  };
  origin: ApiLonLat;
  /** `coords` est `null` pour une source sans région (GitHub, webhook réel) : point sans ligne. */
  target: { name: string; coords: ApiLonLat | null };
  type: ApiAttackType;
  label: string;
  severity: "critical" | "warning";
  at: ApiDateTime;
}

/** `GET /attacks` : les plus récentes d'abord (500 au plus), et l'heure du serveur. */
export interface ApiAttacks {
  items: ApiAttack[];
  now: ApiDateTime;
}

// --- Recherche, équipe ---------------------------------------------------------------------

/** `GET /search?q=` (les « actions » de la palette restent statiques côté front, D-9). */
export interface ApiSearchResults {
  incidents: ApiIncident[];
  sources: ApiSource[];
}

export interface ApiMember {
  id: ApiUuid;
  name: string;
  email: string;
  avatar: string | null;
  role: ApiMemberRole;
}

// --- Dashboard (D-6, D-7) ------------------------------------------------------------------

export interface ApiNight {
  /** Fenêtre de la dernière nuit écoulée, 23h → 8h dans le fuseau de l'utilisateur. */
  start: ApiDateTime;
  end: ApiDateTime;
  /** Déjà formatée : « 23h → 8h ». */
  period: string;
  timezone: string;
  /** Incidents détectés pendant la fenêtre, quel que soit leur statut actuel. */
  critical: number;
  warning: number;
  /** Sources en ligne (ou en synchro) sans incident critique ni warning pendant la nuit. */
  safeSources: number;
  incidents: ApiIncident[];
}

export interface ApiMetrics {
  activeIncidents: { value: number; deltaVsYesterday: number };
  /** Délai moyen entre la création et la première décision (acquitter, escalader, résoudre). */
  avgResponseMinutes: { value: number | null; deltaPctVsWeek: number | null };
  sources: { connected: number; total: number };
  lastCritical: { at: ApiDateTime | null };
}

/** `GET /dashboard` */
export interface ApiDashboard {
  night: ApiNight;
  metrics: ApiMetrics;
}

// --- Listes courtes ------------------------------------------------------------------------

/** `GET /sources` */
export type ApiSourceList = ApiList<ApiSource>;
/** `GET /team` (lecture seule en Phase 1 : pas d'invitation). */
export type ApiMemberList = ApiList<ApiMember>;
/** `GET /connectors` */
export type ApiConnectorList = ApiList<ApiConnector>;

// --- Temps réel (`GET /stream`, Server-Sent Events) ----------------------------------------

export type ApiStreamEventType = "incident.created" | "incident.updated" | "source.updated";

/**
 * `data` d'un événement du flux (champ SSE `event` = `type`, `id` = position de reprise).
 * Message minimal : le front relit la ressource par l'API (`GET /incidents/{id}`, `/sources`).
 */
export interface ApiStreamEvent {
  type: ApiStreamEventType;
  /** Incident : identifiant public ; source : UUID. */
  id: ApiIncidentId | ApiUuid;
}

/**
 * Message de contrôle, sans `id` SSE. `reset` : reprise impossible (trop d'événements manqués
 * ou position inconnue), tout recharger. `session.ended` : le serveur ferme le flux (jeton
 * expiré ou révoqué) ; rafraîchir la session avant de se reconnecter.
 */
export interface ApiStreamControl {
  type: "reset" | "session.ended";
}
