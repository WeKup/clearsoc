import type { IncidentBody } from "./types";

/** libwebp vulnérable (CVE-2023-4863) dans le service de rendu d'images. */
export const INC_4811: IncidentBody = {
  summary: {
    happened:
      "Le scan de dépendances de la nuit a détecté sharp 0.32.5 dans services/image-renderer, qui embarque libwebp 1.3.1, vulnérable à CVE-2023-4863. Le service reçoit des images WebP envoyées par les utilisateurs via POST /api/render.",
    impact:
      "Un fichier WebP piégé envoyé à l'API pourrait exécuter du code dans le conteneur du service. Aucune exploitation n'a été observée.",
    exposed: {
      heading: "Composants concernés",
      lines: ["sharp 0.32.5 → libwebp 1.3.1", "services/image-renderer · POST /api/render"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-10-31T22:28:14Z",
      title: "Le scan de dépendances nocturne démarre sur acme-corp/web-app",
      source: { service: "github", name: "acme-corp/web-app" },
    },
    {
      id: "ev-2",
      at: "2026-10-31T22:30:41Z",
      title: "Alerte : sharp 0.32.5 embarque libwebp 1.3.1 (CVE-2023-4863, gravité haute)",
      source: { service: "github", name: "acme-corp/web-app" },
      trigger: true,
    },
    {
      id: "ev-3",
      at: "2026-10-31T22:31:20Z",
      title: "ClearSOC confirme l'exposition : l'endpoint /api/render accepte des WebP depuis Internet",
      source: { service: "github", name: "acme-corp/web-app" },
    },
    {
      id: "ev-4",
      at: "2026-10-31T22:34:02Z",
      title: "Aucun WebP malformé parmi les 30 derniers jours d'uploads",
      source: { service: "github", name: "acme-corp/web-app" },
    },
  ],

  reasoning: [
    "La faille est connue et exploitée : CVE-2023-4863 figure au catalogue CISA des vulnérabilités exploitées, avec des exploits publics.",
    "Le composant est atteignable : le service traite des fichiers fournis par des utilisateurs non authentifiés, ce qui est le vecteur d'attaque exact de la faille.",
    "La version corrigée existe : sharp 0.32.6 et supérieur embarquent un libwebp patché, la correction est une simple montée de version.",
    "Aucun fichier suspect n'a été reçu : le risque est potentiel, d'où le niveau Attention.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Mettre à jour sharp",
      description:
        "Passez services/image-renderer à sharp 0.32.6 ou plus récent et régénérez le package-lock.json.",
    },
    {
      id: "step-2",
      title: "Redéployer le service",
      description:
        "Reconstruisez l'image du conteneur et déployez-la en production, puis vérifiez la version de libwebp.",
    },
    {
      id: "step-3",
      title: "Rechercher des fichiers piégés",
      description:
        "Analysez les WebP reçus ces 90 derniers jours à la recherche de fichiers malformés ou aux dimensions aberrantes.",
    },
    {
      id: "step-4",
      title: "Automatiser les correctifs",
      description:
        "Activez les mises à jour de sécurité Dependabot avec fusion automatique pour les versions de correctif.",
    },
    {
      id: "step-5",
      title: "Isoler le service",
      description:
        "Exécutez le rendu dans un conteneur sans privilèges, avec un profil seccomp et une limite de taille de fichier.",
    },
  ],
};
