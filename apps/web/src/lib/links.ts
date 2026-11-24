/**
 * Lien externe venu des données : `https:` uniquement (ni `javascript:`, ni `data:`, ni
 * `http:`), sans identifiants dans l'URL. Toute autre valeur donne `undefined` : le texte
 * s'affiche alors sans lien.
 */
export function safeExternalHref(raw: unknown): string | undefined {
  if (typeof raw !== "string" || raw.length === 0 || raw.length > 2048) return undefined;
  // Pas d'espace ni de caractère de contrôle : `java\tscript:` est lu « javascript: ».
  if (/[\s\u0000-\u001f\u007f]/.test(raw)) return undefined;
  if (!raw.toLowerCase().startsWith("https://")) return undefined;
  let url: URL;
  try {
    url = new URL(raw);
  } catch {
    return undefined;
  }
  if (url.protocol !== "https:" || url.username || url.password || !url.hostname) return undefined;
  return url.href;
}
