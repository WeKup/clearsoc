import type { IncidentBody } from "./types";

/** Jeton npm écrit en clair dans un workflow GitHub Actions. */
export const INC_4809: IncidentBody = {
  summary: {
    happened:
      "Un jeton npm a été écrit en clair dans .github/workflows/release.yml (commit 7be41d0, 21:02 UTC), puis affiché dans les logs d'un run du workflow. Le secret scanning de GitHub l'a détecté, et npm confirme que le jeton est toujours actif.",
    impact:
      "Quiconque a accès au dépôt ou aux logs peut publier des paquets au nom de l'organisation sur npm.",
    exposed: {
      heading: "Secret concerné",
      lines: ["NPM_TOKEN · npm_••••••••9k2f", "dépôt privé · 14 collaborateurs"],
    },
  },

  timeline: [
    {
      id: "ev-1",
      at: "2026-10-31T21:02:18Z",
      title: "Commit 7be41d0 : release.yml contient le jeton npm en clair",
      source: { service: "github", name: "acme-corp/infra" },
      trigger: true,
    },
    {
      id: "ev-2",
      at: "2026-10-31T21:03:40Z",
      title: "Le workflow « release » s'exécute et affiche le jeton dans ses logs",
      source: { service: "github", name: "acme-corp/infra" },
    },
    {
      id: "ev-3",
      at: "2026-10-31T21:08:55Z",
      title: "Le secret scanning détecte un jeton npm ; l'incident est ouvert",
      source: { service: "github", name: "acme-corp/infra" },
    },
    {
      id: "ev-4",
      at: "2026-10-31T21:12:30Z",
      title: "Validation auprès de npm : le jeton est actif, avec droit de publication",
      source: { service: "github", name: "acme-corp/infra" },
    },
    {
      id: "ev-5",
      at: "2026-10-31T21:20:00Z",
      title: "Aucun fork externe ni accès aux logs depuis l'extérieur de l'organisation",
      source: { service: "github", name: "acme-corp/infra" },
    },
  ],

  reasoning: [
    "Le jeton est valide et puissant : il permet de publier des paquets, pas seulement de les lire.",
    "Il est écrit à deux endroits : dans l'historique Git et dans les logs d'un run, qui restent consultables.",
    "Le dépôt est privé, et aucun fork ni accès externe n'a été observé : le risque est limité aux 14 collaborateurs, d'où le niveau Attention.",
    "Un jeton en clair dans un workflow est presque toujours une erreur de copier-coller, pas un acte malveillant.",
  ],

  playbook: [
    {
      id: "step-1",
      title: "Révoquer le jeton npm",
      description:
        "Supprimez le jeton sur npmjs.com et créez-en un nouveau limité à la publication de @acme-corp.",
    },
    {
      id: "step-2",
      title: "Le stocker dans GitHub Secrets",
      description:
        "Placez le nouveau jeton dans un secret d'environnement et référencez-le avec ${{ secrets.NPM_TOKEN }}.",
    },
    {
      id: "step-3",
      title: "Supprimer les logs concernés",
      description:
        "Effacez les logs du run « release » du 31 octobre, qui contiennent le jeton.",
    },
    {
      id: "step-4",
      title: "Purger l'historique Git",
      description:
        "Retirez le secret de l'historique avec git filter-repo, puis demandez à l'équipe de réinitialiser ses clones.",
    },
    {
      id: "step-5",
      title: "Vérifier les publications npm",
      description:
        "Contrôlez l'historique des versions publiées sous @acme-corp depuis 21:02 UTC et activez la push protection.",
    },
  ],
};
