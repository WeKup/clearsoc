/**
 * Le seul cookie que le front lit : le jeton CSRF (double soumission, lié à la session).
 * Il ne donne aucun accès seul ; les jetons d'accès et de refresh sont HttpOnly et le
 * JavaScript ne les voit jamais.
 */
export const CSRF_COOKIE = "__Host-clearsoc_csrf";
export const CSRF_HEADER = "X-CSRF-Token";

export function readCsrfToken(
  cookies: string = typeof document === "undefined" ? "" : document.cookie,
): string | null {
  for (const part of cookies.split(";")) {
    const eq = part.indexOf("=");
    if (eq === -1) continue;
    if (part.slice(0, eq).trim() !== CSRF_COOKIE) continue;
    try {
      return decodeURIComponent(part.slice(eq + 1).trim()) || null;
    } catch {
      return null;
    }
  }
  return null;
}
