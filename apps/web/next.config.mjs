/** @type {import('next').NextConfig} */
const nextConfig = {
  reactStrictMode: true,
  // Pas de fichier AGENTS.md généré par `next dev` (option ajoutée en 16.3).
  agentRules: false,
};

export default nextConfig;
