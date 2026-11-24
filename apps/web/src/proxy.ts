import { NextResponse, type NextRequest } from "next/server";

/**
 * Proxy Next (ex-middleware) : s'exécute avant le rendu et avant les réécritures.
 *
 * 1. La route du webhook (`/api/v1/ingest/…`) ne passe JAMAIS par le front : 404, quelle que
 *    soit l'écriture du chemin (encodage, casse, `//`, `..`).
 * 2. CSP stricte avec un nonce neuf par requête : Next l'applique à ses propres scripts.
 * 3. Accès aux pages : sans jeton d'accès, retour à la connexion ; si la session est encore
 *    ouverte (cookie CSRF présent, jeton d'accès expiré), reprise silencieuse par `/resume`.
 *    Le cookie de refresh est limité au chemin `/api/v1/auth/refresh` : le proxy ne le voit
 *    jamais et ne peut pas rafraîchir lui-même, c'est la page `/resume` qui le fait.
 *
 * Le proxy ne vérifie pas le jeton : c'est l'API qui décide (un jeton invalide y donne 401).
 */

const ACCESS_COOKIE = "__Host-clearsoc_access";
const CSRF_COOKIE = "__Host-clearsoc_csrf";
const PUBLIC_PAGES = new Set(["/login", "/register", "/resume"]);

/** Chemin normalisé comme le lirait le serveur d'en face (décodé, sans `//` ni `..`). */
function normalizedPath(pathname: string): string {
  let path = pathname;
  for (let i = 0; i < 3; i += 1) {
    try {
      const decoded = decodeURIComponent(path);
      if (decoded === path) break;
      path = decoded;
    } catch {
      break;
    }
  }
  path = path.replace(/\\/g, "/").replace(/\/{2,}/g, "/").toLowerCase();
  return new URL(path, "http://front.invalid").pathname;
}

export function isWebhookPath(pathname: string): boolean {
  return /^\/api\/v1\/ingest(\/|$)/.test(normalizedPath(pathname));
}

function nonce(): string {
  const bytes = new Uint8Array(16);
  crypto.getRandomValues(bytes);
  return btoa(String.fromCharCode(...bytes));
}

export function contentSecurityPolicy(value: string, dev: boolean): string {
  return [
    "default-src 'self'",
    // 'strict-dynamic' : seuls les scripts signés (et ceux qu'ils chargent) s'exécutent.
    `script-src 'self' 'nonce-${value}' 'strict-dynamic'${dev ? " 'unsafe-eval'" : ""}`,
    // Attributs style posés par React et Framer Motion : voir decisions.md (3.5, CSP).
    "style-src 'self' 'unsafe-inline'",
    "img-src 'self' data: blob:",
    "font-src 'self'",
    `connect-src 'self'${dev ? " ws:" : ""}`,
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
    "frame-src 'none'",
    "worker-src 'self'",
    "manifest-src 'self'",
  ].join("; ");
}

export function proxy(request: NextRequest): NextResponse {
  const { pathname, search } = request.nextUrl;

  if (isWebhookPath(pathname)) {
    return NextResponse.json({ error: "not_found" }, { status: 404 });
  }
  if (normalizedPath(pathname).startsWith("/api/")) return NextResponse.next();

  const value = nonce();
  const csp = contentSecurityPolicy(value, process.env.NODE_ENV === "development");

  if (!PUBLIC_PAGES.has(pathname) && !request.cookies.has(ACCESS_COOKIE)) {
    const target = new URL(request.cookies.has(CSRF_COOKIE) ? "/resume" : "/login", request.url);
    target.searchParams.set("next", `${pathname}${search}`);
    const response = NextResponse.redirect(target);
    response.headers.set("Content-Security-Policy", csp);
    return response;
  }

  const headers = new Headers(request.headers);
  headers.set("x-nonce", value);
  headers.set("Content-Security-Policy", csp);
  // Page demandée, pour revenir au même endroit après une reprise de session (lib/api/server.ts).
  headers.set("x-clearsoc-path", `${pathname}${search}`);
  const response = NextResponse.next({ request: { headers } });
  response.headers.set("Content-Security-Policy", csp);
  return response;
}

export const config = {
  matcher: [
    // Tout sauf les fichiers statiques de Next (l'API comprise, pour bloquer le webhook).
    "/((?!_next/static|_next/image|favicon.ico).*)",
  ],
};
