/** Pages d'authentification : jamais une destination de retour (boucle). */
const AUTH_PAGES = /^\/(login|register|resume)(\/|\?|$)/;

/**
 * Destination après connexion (`?next=`) : un chemin interne seulement, sinon le dashboard.
 * Refuse les URL absolues, les chemins « protocol-relative » (`//`, `/\`), les caractères de
 * contrôle, les pages d'authentification et l'API.
 */
export function safeNextPath(raw: string | null | undefined): string {
  if (!raw || raw.length > 512) return "/";
  if (!raw.startsWith("/") || raw.startsWith("//") || raw.includes("\\")) return "/";
  if (/[\u0000-\u001f\u007f]/.test(raw)) return "/";
  let decoded: string;
  try {
    decoded = decodeURIComponent(raw);
  } catch {
    return "/";
  }
  if (decoded.startsWith("//") || decoded.includes("\\") || /[\u0000-\u001f\u007f]/.test(decoded)) {
    return "/";
  }
  const url = new URL(raw, "http://front.invalid");
  if (url.origin !== "http://front.invalid") return "/";
  const path = `${url.pathname}${url.search}`;
  if (AUTH_PAGES.test(url.pathname) || url.pathname.startsWith("/api/")) return "/";
  return path;
}
