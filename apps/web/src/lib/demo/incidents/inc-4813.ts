import type { IncidentBody } from "./types";

/** Règle de pare-feu GCP exposant PostgreSQL à Internet. */
export const INC_4813: IncidentBody = {
  summary: {
    happened:
      "Une règle de pare-feu allow-postgres-debug expose le port 5432 de analytics-db-01 à tout Internet depuis 22:58 UTC. Six minutes plus tard, 193.32.162.159 a commencé à tester des mots de passe sur l'utilisateur postgres : 85 échecs, aucune connexion réussie.",
    impact:
      "La base d'analytics, qui contient des données clients, est joignable depuis Internet avec un simple mot de passe pour seule protection.",
    exposed: {
      heading: "Ressources concernées",
      lines: ["analytics-db-01 · PostgreSQL 15 · tcp:5432", "source 0.0.0.0/0 · 85 échecs d'authentification"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-10-31T22:58:36Z",
      title: "Création de la règle allow-postgres-debug : tcp:5432 depuis 0.0.0.0/0",
      source: { service: "gcp", name: "acme-analytics-prod" },
      trigger: true,
    },
    {
      id: "ev-2",
      at: "2026-10-31T23:04:50Z",
      title: "Premier paquet entrant sur le port 5432 depuis 193.32.162.159",
      source: { service: "gcp", name: "acme-analytics-prod" },
    },
    {
      id: "ev-3",
      at: "2026-10-31T23:15:09Z",
      title: "85 échecs d'authentification PostgreSQL pour l'utilisateur postgres",
      source: { service: "gcp", name: "acme-analytics-prod" },
    },
    {
      id: "ev-4",
      at: "2026-10-31T23:21:12Z",
      title: "Security Command Center remonte OPEN_POSTGRES_PORT ; l'incident est ouvert",
      source: { service: "gcp", name: "acme-analytics-prod" },
    },
  ],

  reasoning: [
    "L'ouverture est totale : 0.0.0.0/0 sur un port de base de données, ce qui n'est jamais voulu en production.",
    "Le nom de la règle (« debug ») indique une ouverture temporaire oubliée, pas une configuration pérenne.",
    "L'exposition a été exploitée en moins de 10 minutes : 193.32.162.159 est un scanner de bases de données connu, qui teste les mots de passe courants.",
    "Aucune connexion réussie n'apparaît dans les logs PostgreSQL, ce qui explique le niveau Attention plutôt que Critique.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Supprimer la règle de pare-feu",
      description:
        "Exécutez « gcloud compute firewall-rules delete allow-postgres-debug » ou restreignez-la aux IP du VPC.",
    },
    {
      id: "step-2",
      title: "Changer les mots de passe",
      description:
        "Renouvelez le mot de passe de postgres et ceux des comptes applicatifs, puis mettez à jour les secrets.",
    },
    {
      id: "step-3",
      title: "Vérifier les connexions réussies",
      description:
        "Parcourez les logs PostgreSQL (log_connections) depuis 22:58 UTC à la recherche d'une session venant d'une IP externe.",
    },
    {
      id: "step-4",
      title: "Passer par un accès privé",
      description:
        "Utilisez IAP TCP forwarding ou Cloud SQL Auth Proxy au lieu d'ouvrir le port.",
    },
    {
      id: "step-5",
      title: "Empêcher la récidive",
      description:
        "Ajoutez une Organization Policy qui interdit les règles de pare-feu ouvertes à 0.0.0.0/0 sur les ports de bases de données.",
    },
  ],
};
