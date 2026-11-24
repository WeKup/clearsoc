import { readFileSync } from "node:fs";
import { join } from "node:path";
import { describe, expect, it } from "vitest";
import { webhookBaseUrl } from "@/lib/api/webhook-url";
import { AWS_REGIONS, SERVICE_ORDER, SERVICES } from "@/lib/services";

describe("régions AWS : la liste du front est celle de l'API", () => {
  const python = readFileSync(
    join(__dirname, "..", "..", "..", "packages", "shared", "clearsoc_shared", "regions.py"),
    "utf8",
  );
  const block = /AWS_REGIONS = frozenset\(\s*\{([\s\S]*?)\}\s*\)/.exec(python)?.[1] ?? "";
  const api = [...block.matchAll(/"([a-z0-9-]+)"/g)].map((m) => m[1]!);

  it("la liste de l'API est bien lue", () => {
    expect(api.length).toBeGreaterThan(20);
  });
  it("mêmes régions, sans doublon", () => {
    expect([...AWS_REGIONS].sort()).toEqual([...api].sort());
    expect(new Set(AWS_REGIONS).size).toBe(AWS_REGIONS.length);
  });
});

describe("table des services", () => {
  it("GCP reste visible mais désactivé (« Bientôt »)", () => {
    expect(SERVICES.gcp.available).toBe(false);
    expect(SERVICES.aws.available && SERVICES.github.available && SERVICES.webhook.available).toBe(true);
  });
  it("tous les services de l'API sont dans la table et dans l'ordre d'affichage", () => {
    expect([...SERVICE_ORDER].sort()).toEqual(["aws", "gcp", "github", "webhook"]);
    expect(Object.keys(SERVICES).sort()).toEqual(["aws", "gcp", "github", "webhook"]);
  });
});

describe("URL publique du webhook", () => {
  it("accepte une origine http(s)", () => {
    expect(webhookBaseUrl("https://api.example.com")).toBe("https://api.example.com");
    expect(webhookBaseUrl("http://localhost:8000/")).toBe("http://localhost:8000");
  });
  it.each([
    "javascript:alert(1)",
    "ftp://example.com",
    "https://user:pass@example.com",
    "https://example.com/api",
    "https://example.com/?x=1",
    "https://example.com/#x",
  ])("refuse %s", (raw) => {
    expect(() => webhookBaseUrl(raw)).toThrow();
  });
});
