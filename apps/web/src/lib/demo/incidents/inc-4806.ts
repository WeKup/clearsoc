import type { IncidentBody } from "./types";

/** Nouveau compte de service GCP, conforme à un ticket (information). */
export const INC_4806: IncidentBody = {
  summary: {
    happened:
      "Un compte de service dbt-runner a été créé dans acme-analytics-prod par un membre du groupe data-eng, avec deux rôles BigQuery. L'action correspond au ticket DATA-212 (migration dbt), et aucune clé n'a été exportée.",
    impact:
      "Faible : les droits sont limités à BigQuery et le compte n'a accès à aucun autre projet.",
    exposed: {
      heading: "Ressources concernées",
      lines: ["dbt-runner@acme-analytics-prod", "bigquery.dataEditor · bigquery.jobUser"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-10-31T19:12:09Z",
      title: "CreateServiceAccount : dbt-runner, créé par un membre de data-eng",
      source: { service: "gcp", name: "acme-analytics-prod" },
      trigger: true,
    },
    {
      id: "ev-2",
      at: "2026-10-31T19:12:40Z",
      title: "Rôles attribués : roles/bigquery.dataEditor et roles/bigquery.jobUser",
      source: { service: "gcp", name: "acme-analytics-prod" },
    },
    {
      id: "ev-3",
      at: "2026-10-31T19:14:02Z",
      title: "Workload Identity Federation configurée depuis GitHub Actions ; aucune clé exportée",
      source: { service: "gcp", name: "acme-analytics-prod" },
    },
    {
      id: "ev-4",
      at: "2026-10-31T19:20:30Z",
      title: "Corrélation avec le ticket DATA-212 « Migration dbt » : création attendue",
      source: { service: "gcp", name: "acme-analytics-prod" },
    },
  ],

  reasoning: [
    "L'auteur est légitime : le compte a été créé par un membre du groupe data-eng, qui a l'habitude de gérer les comptes de service du projet.",
    "Les droits sont minimaux : deux rôles BigQuery, sans accès à IAM, au stockage ni aux autres projets.",
    "Aucun secret n'existe : l'authentification passe par Workload Identity Federation, donc rien à voler ni à faire fuiter.",
    "L'incident est classé Info : rien d'anormal, mais toute création de compte de service est tracée pour garder l'inventaire à jour.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Confirmer avec l'équipe data",
      description:
        "Vérifiez que dbt-runner correspond bien à la migration dbt du ticket DATA-212.",
    },
    {
      id: "step-2",
      title: "Restreindre les rôles au dataset",
      description:
        "Remplacez le rôle dataEditor au niveau du projet par un accès limité au dataset analytics.",
    },
    {
      id: "step-3",
      title: "Mettre à jour l'inventaire",
      description:
        "Ajoutez le compte à l'inventaire des identités non humaines, avec son propriétaire et son usage.",
    },
    {
      id: "step-4",
      title: "Planifier une revue d'accès",
      description:
        "Programmez un contrôle des droits de dbt-runner dans 90 jours.",
    },
    {
      id: "step-5",
      title: "Clore l'incident",
      description:
        "Une fois les points précédents validés, marquez l'incident comme résolu.",
    },
  ],
};
