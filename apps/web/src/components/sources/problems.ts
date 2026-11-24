import { ApiRequestError } from "@/lib/api/client";

/** Ce que l'API a refusé, prêt à afficher : une phrase par champ, ou une phrase pour le formulaire. */
export interface FormProblems {
  fields: Record<string, string>;
  form?: string;
}

const KNOWN_FIELDS = new Set([
  "name",
  "organization",
  "token",
  "accessKeyId",
  "secretAccessKey",
  "region",
  "time",
  "severity",
  "ip",
  "message",
]);

/**
 * 422 : l'API nomme les champs en cause (`body.github.token`), jamais leur valeur. On les
 * affiche dans le Field concerné. Rien d'autre de l'erreur n'est montré (pas de message
 * technique, pas de valeur saisie).
 */
export function problemsFrom(error: unknown, action: string): FormProblems {
  if (error instanceof ApiRequestError) {
    if (error.status === 422 && error.code === "connector_unavailable") {
      return { fields: {}, form: "Ce service n'est pas encore disponible." };
    }
    if (error.status === 422) {
      const fields: Record<string, string> = {};
      for (const path of error.fields) {
        const name = path.split(".").pop() ?? "";
        if (KNOWN_FIELDS.has(name)) fields[name] = "Valeur refusée : vérifiez ce champ.";
      }
      if (Object.keys(fields).length > 0) return { fields };
      return { fields: {}, form: "Certaines valeurs sont refusées : vérifiez le formulaire." };
    }
    if (error.status === 429) return { fields: {}, form: "Trop de demandes. Réessayez dans un instant." };
  }
  return { fields: {}, form: `${action} Réessayez.` };
}
