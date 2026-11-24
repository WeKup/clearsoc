import { CSRF_HEADER } from "./csrf";

/**
 * Client de l'API pour le navigateur : même origine (`/api/v1`, réécrit par Next vers
 * FastAPI), cookies HttpOnly envoyés par le navigateur, jeton CSRF en en-tête sur toute
 * mutation. Un 401 déclenche un refresh sérialisé puis rejoue la requête une seule fois.
 */

export const API_PREFIX = "/api/v1";

/** Erreur de l'API : un statut et un code stable (`{"error": "<code>"}`), jamais un message. */
export class ApiRequestError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    readonly fields: readonly string[] = [],
    /** 429 : secondes à attendre (`Retry-After`). */
    readonly retryAfter: number | null = null,
  ) {
    super(`api_error_${status}_${code}`);
    this.name = "ApiRequestError";
  }
}

export interface ApiClientOptions {
  fetch: (input: string, init: RequestInit) => Promise<Response>;
  refresh: () => Promise<boolean>;
  csrf: () => string | null;
  /** Session perdue (refresh refusé) : retour à la connexion. */
  onSessionLost: () => void;
}

type Method = "GET" | "POST" | "PUT";

export interface ApiClient {
  get<T>(path: string): Promise<T>;
  post<T = void>(path: string, body?: unknown): Promise<T>;
  put<T = void>(path: string, body?: unknown): Promise<T>;
}

/**
 * Chemin relatif à `/api/v1`, validé : pas d'URL absolue, pas de `..`, pas de route du
 * webhook (serveur à serveur, jamais appelée par le front).
 */
export function apiUrl(path: string): string {
  if (!/^\/[A-Za-z0-9\-._~/%?=&]*$/.test(path) || path.startsWith("//") || path.includes("..")) {
    throw new Error("invalid_api_path");
  }
  const resolved = new URL(`${API_PREFIX}${path}`, "http://front.invalid");
  if (
    resolved.origin !== "http://front.invalid" ||
    !resolved.pathname.startsWith(`${API_PREFIX}/`) ||
    /^\/api\/v1\/ingest(\/|$)/i.test(resolved.pathname)
  ) {
    throw new Error("invalid_api_path");
  }
  return `${resolved.pathname}${resolved.search}`;
}

async function toError(response: Response): Promise<ApiRequestError> {
  let code = "unexpected";
  let fields: string[] = [];
  try {
    const body: unknown = await response.json();
    if (typeof body === "object" && body !== null) {
      const b = body as Record<string, unknown>;
      if (typeof b.error === "string") code = b.error;
      if (Array.isArray(b.fields)) fields = b.fields.filter((f): f is string => typeof f === "string");
    }
  } catch {
    // Corps absent ou non JSON : le statut suffit.
  }
  const retry = Number.parseInt(response.headers.get("Retry-After") ?? "", 10);
  return new ApiRequestError(response.status, code, fields, Number.isFinite(retry) ? retry : null);
}

export function createApiClient(options: ApiClientOptions): ApiClient {
  const { fetch, refresh, csrf, onSessionLost } = options;

  async function send(method: Method, url: string, body: unknown): Promise<Response> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (method !== "GET") {
      const token = csrf();
      if (token) headers[CSRF_HEADER] = token;
      headers["Content-Type"] = "application/json";
    }
    return fetch(url, {
      method,
      credentials: "same-origin",
      cache: "no-store",
      headers,
      body: method === "GET" ? undefined : JSON.stringify(body ?? {}),
    });
  }

  async function request<T>(method: Method, path: string, body?: unknown): Promise<T> {
    const url = apiUrl(path);
    let response = await send(method, url, body);

    // Les routes d'authentification répondent 401 pour de mauvais identifiants : pas de refresh.
    if (response.status === 401 && !path.startsWith("/auth/")) {
      if (await refresh()) response = await send(method, url, body);
      if (response.status === 401) {
        onSessionLost();
        throw await toError(response);
      }
    }
    if (!response.ok) throw await toError(response);
    if (response.status === 204 || response.headers.get("Content-Length") === "0") {
      return undefined as T;
    }
    const text = await response.text();
    return (text ? JSON.parse(text) : undefined) as T;
  }

  return {
    get: (path) => request("GET", path),
    post: (path, body) => request("POST", path, body),
    put: (path, body) => request("PUT", path, body),
  };
}
