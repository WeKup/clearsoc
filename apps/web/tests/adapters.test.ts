import { describe, expect, it } from "vitest";
import { buildMetrics, toDetail, toSource } from "@/lib/adapters";
import type { ApiIncidentDetail, ApiMetrics, ApiSource } from "@/lib/types";

const NOW = "2026-11-01T08:00:00Z";

const metrics = (over: Partial<ApiMetrics> = {}): ApiMetrics => ({
  activeIncidents: { value: 7, deltaVsYesterday: 3 },
  avgResponseMinutes: { value: 14, deltaPctVsWeek: -22 },
  sources: { connected: 2, total: 3 },
  lastCritical: { at: "2026-11-01T03:42:17Z" },
  ...over,
});

describe("métriques : même mise en forme que la maquette", () => {
  it("reproduit les quatre cartes de référence", () => {
    const [active, response, sources, critical] = buildMetrics(metrics(), NOW);
    expect(active).toMatchObject({
      label: "Incidents actifs",
      value: 7,
      trend: { direction: "up", label: "3 de plus qu'hier", tone: "critical" },
    });
    expect(response).toMatchObject({
      label: "Temps de réponse moyen",
      value: 14,
      unit: "min",
      trend: { direction: "down", label: "22 % vs semaine", tone: "safe" },
    });
    expect(sources).toMatchObject({ label: "Sources connectées", value: 2, unit: "/ 3" });
    expect(sources!.trend).toBeUndefined();
    expect(critical).toMatchObject({
      label: "Dernier incident critique",
      value: 4,
      unit: "h",
      trend: { direction: "flat", label: "il y a 4h 18min" },
    });
  });

  it("baisse des incidents = bonne nouvelle, stable = neutre", () => {
    const down = buildMetrics(metrics({ activeIncidents: { value: 2, deltaVsYesterday: -2 } }), NOW)[0]!;
    expect(down.trend).toEqual({ direction: "down", label: "2 de moins qu'hier", tone: "safe" });
    const flat = buildMetrics(metrics({ activeIncidents: { value: 2, deltaVsYesterday: 0 } }), NOW)[0]!;
    expect(flat.trend).toEqual({ direction: "flat", label: "Autant qu'hier" });
  });

  it("aucune donnée : un tiret, jamais NaN ni null affiché", () => {
    const [, response, , critical] = buildMetrics(
      metrics({
        avgResponseMinutes: { value: null, deltaPctVsWeek: null },
        lastCritical: { at: null },
      }),
      NOW,
    );
    expect(response).toMatchObject({ value: "—" });
    expect(response!.unit).toBeUndefined();
    expect(response!.trend).toBeUndefined();
    expect(critical).toMatchObject({ value: "—" });
    expect(critical!.unit).toBeUndefined();
  });

  it("dernier critique : minutes, heures, jours", () => {
    const at = (iso: string) => buildMetrics(metrics({ lastCritical: { at: iso } }), NOW)[3]!;
    expect(at("2026-11-01T07:41:00Z")).toMatchObject({ value: 19, unit: "min" });
    expect(at("2026-10-31T08:00:00Z")).toMatchObject({ value: 24, unit: "h" });
    expect(at("2026-10-27T08:00:00Z")).toMatchObject({ value: 5, unit: "j" });
    // Horloge en avance : jamais de durée négative.
    expect(at("2026-11-01T08:05:00Z")).toMatchObject({ value: 0, unit: "min" });
  });
});

const source = (over: Partial<ApiSource> = {}): ApiSource => ({
  id: "0b5f6a3e-6c43-4a8f-9a0e-2f3f0f1c9b11",
  service: "github",
  name: "Organisation acme-corp",
  account: "acme-corp",
  status: "online",
  lastSyncAt: null,
  ...over,
});

describe("sources", () => {
  it("lastSyncAt null reste null (jamais une date inventée)", () => {
    expect(toSource(source()).lastSyncAt).toBeNull();
  });
  it("conserve notice, demo et le service webhook", () => {
    const view = toSource(source({ service: "webhook", notice: "GuardDuty désactivé", demo: true }));
    expect(view).toMatchObject({ service: "webhook", notice: "GuardDuty désactivé", demo: true });
  });
  it("sans notice ni demo, ces clés sont absentes", () => {
    const view = toSource(source());
    expect("notice" in view).toBe(false);
    expect("demo" in view).toBe(false);
  });
});

describe("détail d'un incident", () => {
  const detail: ApiIncidentDetail = {
    id: "inc-1000",
    severity: "critical",
    title: "Clé d'accès AWS exposée",
    detectedAt: "2026-11-01T03:42:17Z",
    source: { service: "github", name: "acme/api" },
    cve: "CVE-2024-6387",
    status: "acknowledged",
    summary: { happened: "a", impact: "b", exposed: { heading: "h", lines: ["l"] } },
    timeline: [
      {
        id: "0b5f6a3e-6c43-4a8f-9a0e-2f3f0f1c9b11",
        at: "2026-11-01T03:42:17Z",
        title: "t",
        source: { service: "github", name: "acme/api" },
        trigger: true,
      },
    ],
    reasoning: ["r1", "r2"],
    playbook: [{ id: "s1", title: "t", description: "d" }],
    textSource: "template",
  };

  it("aplatit vers la forme des composants", () => {
    const view = toDetail(detail);
    expect(view.incident).toEqual({
      id: "inc-1000",
      severity: "critical",
      title: "Clé d'accès AWS exposée",
      detectedAt: "2026-11-01T03:42:17Z",
      source: { service: "github", name: "acme/api" },
      cve: "CVE-2024-6387",
    });
    expect(view.status).toBe("acknowledged");
    expect(view.textSource).toBe("template");
    expect(view.timeline[0]!.trigger).toBe(true);
    expect(view.playbook).toEqual(detail.playbook);
  });
});
