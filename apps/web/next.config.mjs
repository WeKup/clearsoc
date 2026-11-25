/**
 * Le front et l'API sont servis depuis la même origine : `/api/v1/…` est réécrit vers
 * FastAPI (`API_INTERNAL_URL`), ce qui permet les cookies `__Host-` / `__Secure-` sans CORS.
 *
 * Liste blanche des préfixes de l'API : la route du webhook (`/api/v1/ingest/…`, serveur à
 * serveur) n'est jamais réécrite, et le proxy (`src/proxy.ts`) la refuse en 404.
 */

const API_PREFIXES = [
  "auth",
  "me",
  "dashboard",
  "stream",
  "incidents",
  "sources",
  "connectors",
  "attacks",
  "search",
  "team",
];

/** URL interne de l'API : http(s), sans chemin ni identifiants. */
function apiUpstream() {
  const raw = process.env.API_INTERNAL_URL || "http://127.0.0.1:8000";
  const url = new URL(raw);
  if (!/^https?:$/.test(url.protocol) || url.username || url.password || url.pathname !== "/") {
    throw new Error("API_INTERNAL_URL : http(s)://hôte:port, sans chemin ni identifiants");
  }
  return url.origin;
}

/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Pas de fichier AGENTS.md généré par `next dev` (option ajoutée en 16.3).
  agentRules: false,
  poweredByHeader: false,
  // Image Docker seulement (apps/web/Dockerfile) : serveur autonome, sans node_modules complet.
  // `next start` (développement, e2e) reste inchangé.
  output: process.env.NEXT_OUTPUT === "standalone" ? "standalone" : undefined,

  async rewrites() {
    const upstream = apiUpstream();
    return API_PREFIXES.flatMap((prefix) => [
      { source: `/api/v1/${prefix}`, destination: `${upstream}/api/v1/${prefix}` },
      { source: `/api/v1/${prefix}/:path*`, destination: `${upstream}/api/v1/${prefix}/:path*` },
    ]);
  },

  // La CSP (avec nonce) est posée par le proxy ; le reste vaut pour toutes les réponses.
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Cross-Origin-Opener-Policy", value: "same-origin" },
          {
            key: "Permissions-Policy",
            value: "camera=(), microphone=(), geolocation=(), payment=(), usb=()",
          },
        ],
      },
    ];
  },
};

export default nextConfig;
