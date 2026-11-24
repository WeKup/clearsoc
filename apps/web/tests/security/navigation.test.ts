import { describe, expect, it } from "vitest";
import { authErrorMessage } from "@/lib/auth-messages";
import { ApiRequestError } from "@/lib/api/client";
import { safeExternalHref } from "@/lib/links";
import { safeNextPath } from "@/lib/navigation";

describe("retour après connexion (?next=) : pas de redirection ouverte", () => {
  it.each([
    ["/incidents/inc-1000", "/incidents/inc-1000"],
    ["/sources?tab=aws", "/sources?tab=aws"],
    ["/", "/"],
  ])("accepte %s", (raw, expected) => {
    expect(safeNextPath(raw)).toBe(expected);
  });

  it.each([
    null,
    undefined,
    "",
    "//evil.example",
    "/\\evil.example",
    "\\\\evil.example",
    "https://evil.example/",
    "javascript:alert(1)",
    "incidents",
    "/%2F%2Fevil.example",
    "/login",
    "/register?next=/x",
    "/resume",
    "/api/v1/me",
    "/\tevil",
    "/a\nb",
  ])("refuse %s (retour au dashboard)", (raw) => {
    expect(safeNextPath(raw)).toBe("/");
  });
});

describe("liens externes : https uniquement", () => {
  it.each(["https://db-ip.com", "https://github.com/acme/api/security/dependabot/3"])(
    "accepte %s",
    (raw) => {
      expect(safeExternalHref(raw)).toBe(new URL(raw).href);
    },
  );

  it.each([
    "javascript:alert(1)",
    "JaVaScRiPt:alert(1)",
    " javascript:alert(1)",
    "java\tscript:alert(1)",
    "data:text/html,<script>alert(1)</script>",
    "vbscript:msgbox(1)",
    "http://example.com",
    "//example.com",
    "/incidents",
    "https://user:pass@example.com/",
    "",
    42,
    null,
  ])("refuse %s", (raw) => {
    expect(safeExternalHref(raw)).toBeUndefined();
  });
});

describe("messages d'erreur d'authentification : uniformes", () => {
  const err = (status: number, code: string) => new ApiRequestError(status, code);

  it("e-mail inconnu et mauvais mot de passe : même message, sans dire lequel", () => {
    const message = authErrorMessage("login", err(401, "invalid_credentials"));
    expect(message).toBe(authErrorMessage("login", err(422, "invalid_request")));
    expect(message).not.toMatch(/existe|inconnu|introuvable|aucun compte|déjà/i);
  });

  it("verrouillage : message d'attente, identique pour tout e-mail", () => {
    const message = authErrorMessage("login", err(429, "too_many_attempts"));
    expect(message).toMatch(/tentatives/i);
    expect(message).not.toMatch(/existe|inconnu|compte/i);
  });

  it("inscription suivie d'une connexion refusée : ne révèle pas un compte existant", () => {
    const message = authErrorMessage("register-login", err(401, "invalid_credentials"));
    expect(message).not.toMatch(/existe|déjà inscrit|déjà utilisé|déjà pris/i);
  });

  it("panne réseau : message générique", () => {
    expect(authErrorMessage("login", new TypeError("Failed to fetch"))).toMatch(/réessayez/i);
  });
});
