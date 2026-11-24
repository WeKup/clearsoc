/**
 * Origine publique de l'API, là où les expéditeurs appellent le webhook. Le front ne la
 * connaît pas par lui-même (le webhook ne passe jamais par lui) : réglage du déploiement,
 * `WEBHOOK_BASE_URL`, lu côté serveur. Origine seule : http(s), sans chemin ni identifiants.
 */
export function webhookBaseUrl(raw = process.env.WEBHOOK_BASE_URL || "http://localhost:8000"): string {
  const url = new URL(raw);
  if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.pathname !== "/" || url.search || url.hash) {
    throw new Error("WEBHOOK_BASE_URL : http(s)://hôte:port, sans chemin ni identifiants");
  }
  return url.origin;
}
