import type { IncidentBody } from "./types";

/** Credential stuffing contre la console IAM. */
export const INC_4815: IncidentBody = {
  summary: {
    happened:
      "Depuis 23:49 UTC, 103.152.220.44 a tenté 412 connexions à la console AWS sur 37 noms d'utilisateur IAM différents, un schéma de credential stuffing. Aucune connexion n'a réussi.",
    impact:
      "Un compte sans MFA dont le mot de passe a déjà fuité ailleurs serait compromis dès la première tentative.",
    exposed: {
      heading: "Comptes ciblés",
      lines: ["37 utilisateurs IAM visés · 412 échecs", "3 comptes sans MFA · 0 connexion réussie"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-10-31T23:49:20Z",
      title: "Premier ConsoleLogin en échec depuis 103.152.220.44",
      source: { service: "aws", name: "prod-eu-west-3" },
      trigger: true,
    },
    {
      id: "ev-2",
      at: "2026-10-31T23:53:02Z",
      title: "Le rythme atteint 45 échecs par minute sur 37 noms d'utilisateur distincts",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-3",
      at: "2026-10-31T23:58:04Z",
      title: "Seuil de 300 échecs en 10 minutes dépassé ; l'incident est ouvert",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-4",
      at: "2026-11-01T00:06:41Z",
      title: "Les tentatives cessent : 412 échecs au total, aucun succès",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-5",
      at: "2026-11-01T00:10:15Z",
      title: "Parmi les comptes visés, 3 n'ont pas de MFA : dev-intern, ci-legacy, p.moreau",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
  ],

  reasoning: [
    "Le volume dépasse l'erreur humaine : 412 échecs en 9 minutes, soit environ 11 essais par compte visé.",
    "Les noms d'utilisateur suivent le format de l'organisation (prénom.nom), ce qui suggère une liste issue d'une fuite ou d'un annuaire.",
    "L'IP source est déjà classée malveillante par plusieurs flux de threat intelligence.",
    "Le risque réel tient à 3 comptes sans MFA : c'est là qu'une réutilisation de mot de passe permettrait d'entrer. Aucun succès n'a été observé, d'où le niveau Attention.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Imposer le MFA sur les 3 comptes",
      description:
        "Activez le MFA pour dev-intern, ci-legacy et p.moreau, ou désactivez ceux qui ne servent plus.",
    },
    {
      id: "step-2",
      title: "Réinitialiser les mots de passe",
      description:
        "Forcez un nouveau mot de passe sur les comptes sans MFA qui ont été visés.",
    },
    {
      id: "step-3",
      title: "Vérifier l'absence de connexion réussie",
      description:
        "Cherchez tout ConsoleLogin réussi depuis 103.152.220.44 dans CloudTrail sur les 30 derniers jours.",
    },
    {
      id: "step-4",
      title: "Passer à IAM Identity Center",
      description:
        "Remplacez les utilisateurs IAM par du SSO avec MFA obligatoire, pour supprimer les mots de passe locaux.",
    },
    {
      id: "step-5",
      title: "Alerter sur les pics de connexions échouées",
      description:
        "Créez une alarme CloudWatch sur les échecs de ConsoleLogin pour réagir avant que le pic ne se termine.",
    },
  ],
};
