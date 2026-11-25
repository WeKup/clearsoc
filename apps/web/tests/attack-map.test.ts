import { geoNaturalEarth1 } from "d3-geo";
import { describe, expect, it } from "vitest";
import { toAttack } from "@/lib/adapters";
import { activeAttackIds, buildArcs } from "@/lib/attack-map";
import type { ApiAttack } from "@/lib/types";

/**
 * Une source sans région (GitHub, webhook réel) n'a pas de position de cible : l'API renvoie
 * `target.coords: null`. L'attaquant doit quand même apparaître sur la carte (point sans ligne).
 */

const api = (over: Partial<ApiAttack> = {}): ApiAttack => ({
  id: "a1",
  ip: "185.220.101.34",
  country: { name: "Allemagne", code: "DE" },
  origin: [8.68, 50.11],
  target: { name: "acme-corp", coords: null },
  type: "brute-force",
  label: "Brute force",
  severity: "critical",
  at: "2026-11-01T03:00:00Z",
  ...over,
});

const projection = geoNaturalEarth1().scale(150).translate([400, 250]);

describe("attaque sans position de cible", () => {
  it("l'adaptateur garde l'absence de position, sans inventer de coordonnées", () => {
    const attack = toAttack(api());
    expect(attack.target).toEqual({ name: "acme-corp", coords: null });
    expect(toAttack(api({ target: { name: "prod", coords: [2.35, 48.86] } })).target.coords).toEqual([
      2.35, 48.86,
    ]);
  });

  it("la carte garde l'attaquant (point d'origine), sans ligne ni cible", () => {
    const arcs = buildArcs([toAttack(api()), toAttack(api({ id: "a2", target: { name: "p", coords: [2.35, 48.86] } }))], projection);
    expect(arcs.map((a) => [a.attack.id, a.hasTarget])).toEqual([
      ["a1", false],
      ["a2", true],
    ]);
    const lineless = arcs[0]!;
    expect(lineless.to).toEqual(lineless.from);
  });

  it("n'est jamais « en train de s'animer » : rien à tracer", () => {
    const arcs = buildArcs([toAttack(api())], projection);
    expect(activeAttackIds(0, arcs)).toEqual([]);
  });
});
