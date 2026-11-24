import { cookies, headers } from "next/headers";
import { notFound, redirect } from "next/navigation";
import { ApiRequestError, apiUrl } from "./client";

/**
 * Lecture de l'API depuis un composant serveur (rendu de la page).
 *
 * Appel direct à FastAPI (`API_INTERNAL_URL`), avec le seul cookie d'accès de la requête
 * (jamais le refresh, que le navigateur n'envoie d'ailleurs pas aux pages). Lecture seule :
 * toute mutation part du navigateur, avec son jeton CSRF.
 *
 * - 401 : jeton expiré ou révoqué → `/resume` (refresh par le navigateur, puis retour) ;
 * - 404 : ressource absente ou d'une autre organisation → page 404 ;
 * - autre erreur : levée, affichée par la page d'erreur.
 */

const ACCESS_COOKIE = "__Host-clearsoc_access";

export function apiUpstream(raw = process.env.API_INTERNAL_URL || "http://127.0.0.1:8000"): string {
  const url = new URL(raw);
  if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.pathname !== "/") {
    throw new Error("API_INTERNAL_URL : http(s)://hôte:port, sans chemin ni identifiants");
  }
  return url.origin;
}

export async function serverGet<T>(path: string): Promise<T> {
  const url = `${apiUpstream()}${apiUrl(path)}`;
  const jar = await cookies();
  const access = jar.get(ACCESS_COOKIE)?.value;
  const response = await fetch(url, {
    method: "GET",
    cache: "no-store",
    redirect: "error",
    headers: {
      Accept: "application/json",
      ...(access ? { Cookie: `${ACCESS_COOKIE}=${access}` } : {}),
    },
  });
  if (response.status === 401) {
    const current = (await headers()).get("x-clearsoc-path") ?? "/";
    redirect(`/resume?next=${encodeURIComponent(current)}`);
  }
  if (response.status === 404) notFound();
  if (!response.ok) throw new ApiRequestError(response.status, "upstream");
  return (await response.json()) as T;
}
