import { ApiRequestError } from "./api/client";

/**
 * Messages d'erreur de connexion et d'inscription. Uniformes : ils ne disent jamais si un
 * compte existe (l'API répond déjà de la même façon, le front ne doit pas le trahir).
 */

export type AuthStep = "login" | "register" | "register-login";

const INVALID = "E-mail ou mot de passe incorrect.";
const UNAVAILABLE = "Connexion impossible pour le moment. Réessayez dans un instant.";

function wait(seconds: number | null): string {
  if (!seconds || seconds <= 60) return "une minute";
  return `${Math.ceil(seconds / 60)} minutes`;
}

export function authErrorMessage(step: AuthStep, error: unknown): string {
  if (!(error instanceof ApiRequestError)) return UNAVAILABLE;

  if (error.status === 429) {
    return `Trop de tentatives. Réessayez dans ${wait(error.retryAfter)}.`;
  }
  if (step === "register-login") {
    // 202 reçu, mais la connexion qui suit échoue : on ne dit pas pourquoi.
    return "Impossible de vous connecter automatiquement. Connectez-vous depuis la page de connexion.";
  }
  if (step === "login" && (error.status === 401 || error.status === 422)) return INVALID;
  if (step === "register" && error.status === 422) {
    return "Vérifiez les champs : e-mail valide, nom renseigné, mot de passe de 12 à 128 caractères.";
  }
  if (error.status === 403) return "Session de navigation invalide. Rechargez la page.";
  return UNAVAILABLE;
}
