import type { IncidentBody } from "./types";

/** Bucket S3 rendu public par un déploiement Terraform. */
export const INC_4818: IncidentBody = {
  summary: {
    happened:
      "Un déploiement Terraform de la CI a désactivé le Block Public Access et ajouté une policy autorisant s3:GetObject à tout le monde sur acme-prod-exports à 00:41 UTC. Le bucket était lisible publiquement 6 minutes plus tard, quand l'alerte a été créée.",
    impact:
      "Les exports clients au format CSV sont téléchargeables sans authentification par quiconque connaît ou devine l'URL.",
    exposed: {
      heading: "Données exposées",
      lines: ["s3://acme-prod-exports", "1 342 objets · 4,8 Go", "1 requête anonyme observée"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-11-01T00:41:09Z",
      title: "PutBucketPolicy par le rôle deploy-bot : Principal « * » sur s3:GetObject",
      source: { service: "aws", name: "prod-eu-west-3" },
      trigger: true,
    },
    {
      id: "ev-2",
      at: "2026-11-01T00:41:12Z",
      title: "Le Block Public Access du bucket est désactivé (DeletePublicAccessBlock)",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-3",
      at: "2026-11-01T00:47:30Z",
      title: "IAM Access Analyzer signale un accès public ; ClearSOC ouvre l'incident",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-4",
      at: "2026-11-01T00:52:44Z",
      title: "Première requête anonyme : ListObjectsV2 depuis 162.142.125.14, un scanner Censys",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
  ],

  reasoning: [
    "L'exposition est explicite : une policy avec Principal « * » et le Block Public Access désactivé, ce n'est pas un oubli de configuration par défaut.",
    "Le bucket est sensible : son nom et son contenu (exports CSV) indiquent des données clients.",
    "Le changement vient de la CI et non d'un humain, ce qui pointe vers une erreur dans le module Terraform plutôt que vers une attaque.",
    "Une seule requête a été vue, et elle vient d'un scanner connu : pas de téléchargement massif à ce stade, d'où le niveau Attention.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Réactiver le Block Public Access",
      description:
        "Activez les quatre options sur acme-prod-exports : l'accès public est coupé immédiatement.",
    },
    {
      id: "step-2",
      title: "Supprimer la policy publique",
      description: "Retirez la statement avec Principal « * » de la bucket policy.",
    },
    {
      id: "step-3",
      title: "Auditer les accès depuis 00:41 UTC",
      description:
        "Analysez les S3 server access logs et les événements de données CloudTrail pour repérer tout téléchargement externe.",
    },
    {
      id: "step-4",
      title: "Corriger le module Terraform",
      description:
        "Retrouvez le changement fautif, corrigez-le et ajoutez une règle Checkov qui bloque les buckets publics en CI.",
    },
    {
      id: "step-5",
      title: "Évaluer l'impact sur les données",
      description:
        "Vérifiez si les exports contiennent des données personnelles et informez le DPO si elles ont été téléchargées.",
    },
  ],
};
