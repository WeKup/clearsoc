import type { IncidentBody } from "./types";

/** regreSSHion (CVE-2024-6387) sur le bastion SSH de production. */
export const INC_4819: IncidentBody = {
  summary: {
    happened:
      "Le bastion bastion-prod-01 exécute OpenSSH 9.2p1, vulnérable à regreSSHion (CVE-2024-6387). À 01:04 UTC, 45.155.205.233 a ouvert 1 800 connexions en 6 minutes sans jamais s'authentifier, le schéma typique de la course critique nécessaire pour exploiter la faille.",
    impact:
      "Si l'exploit aboutit, l'attaquant obtient un shell root sur le point d'entrée de la production. Aucune compromission n'est confirmée à ce stade.",
    exposed: {
      heading: "Ressources concernées",
      lines: ["bastion-prod-01 · OpenSSH 9.2p1 · tcp:22", "1 800 connexions en 6 min, 0 authentification"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-11-01T00:58:31Z",
      title: "Le scan de vulnérabilités signale OpenSSH 9.2p1 sur bastion-prod-01 (CVE-2024-6387)",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-2",
      at: "2026-11-01T01:04:12Z",
      title: "Début d'une rafale de connexions TCP vers le port 22 depuis 45.155.205.233",
      source: { service: "aws", name: "prod-eu-west-3" },
      trigger: true,
    },
    {
      id: "ev-3",
      at: "2026-11-01T01:11:47Z",
      title: "sshd journalise 1 800 « Timeout before authentication » en 7 minutes",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-4",
      at: "2026-11-01T01:15:52Z",
      title: "ClearSOC relie la rafale à la version vulnérable et ouvre l'incident",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
    {
      id: "ev-5",
      at: "2026-11-01T01:30:20Z",
      title: "Aucune session root ni processus inattendu détecté sur le bastion",
      source: { service: "aws", name: "prod-eu-west-3" },
    },
  ],

  reasoning: [
    "La version est vulnérable : OpenSSH entre 8.5p1 et 9.7p1 sans correctif est exposé à regreSSHion, et le port 22 du bastion est ouvert à Internet.",
    "Le schéma est celui d'une exploitation : des milliers de connexions maintenues ouvertes jusqu'à LoginGraceTime (120 s), sans tentative de mot de passe.",
    "L'IP est connue : 45.155.205.233 a réalisé un scan de ports sur acme-corp la veille à 22:10 UTC.",
    "Pas de compromission visible : l'exploit est probabiliste et demande des milliers d'essais. L'incident est critique pour le risque, pas pour un dégât avéré.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Appliquer la mitigation immédiate",
      description:
        "Ajoutez « LoginGraceTime 0 » dans /etc/ssh/sshd_config et rechargez sshd : la faille n'est plus exploitable.",
    },
    {
      id: "step-2",
      title: "Mettre à jour OpenSSH",
      description:
        "Installez la version corrigée (9.2p1-2+deb12u3 ou plus récente) sur bastion-prod-01, puis redémarrez le service.",
    },
    {
      id: "step-3",
      title: "Bloquer l'IP source",
      description:
        "Refusez 45.155.205.233 dans le security group du bastion, en attendant la restriction du port 22.",
    },
    {
      id: "step-4",
      title: "Chercher une compromission",
      description:
        "Contrôlez authorized_keys, les processus lancés en root depuis 01:04 UTC et les fichiers récents dans /tmp.",
    },
    {
      id: "step-5",
      title: "Réduire l'exposition du bastion",
      description:
        "Limitez le port 22 au VPN, ou remplacez le bastion par AWS Systems Manager Session Manager.",
    },
  ],
};
