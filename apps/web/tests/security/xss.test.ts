import { createElement, type ComponentType } from "react";
import { renderToStaticMarkup } from "react-dom/server";
import { describe, expect, it } from "vitest";
import { AttackPanel } from "@/components/map/AttackPanel";
import { IncidentHeader } from "@/components/incident/IncidentHeader";
import { AiSummary } from "@/components/molecules/AiSummary";
import { IncidentCard } from "@/components/molecules/IncidentCard";
import { IncidentFeed } from "@/components/molecules/IncidentFeed";
import { Playbook } from "@/components/molecules/Playbook";
import { ReasoningCard } from "@/components/molecules/ReasoningCard";
import { SourceCard } from "@/components/molecules/SourceCard";
import { Timeline } from "@/components/molecules/Timeline";
import { ResponseActions } from "@/components/incident/ResponseActions";
import { SecretReveal } from "@/components/sources/SecretReveal";
import { assertInert, HOSTILE, hostile } from "./hostile";

/**
 * XSS : tout texte venu de l'API est rendu comme du TEXTE. Chaque composant qui affiche
 * des données reçoit des valeurs hostiles dans tous ses champs texte ; le HTML produit ne
 * doit contenir aucun élément ni attribut actif, et la valeur doit apparaître échappée.
 */

function render<P extends object>(component: ComponentType<P>, props: P): string {
  return renderToStaticMarkup(createElement(component as ComponentType<object>, props));
}

function check(html: string) {
  assertInert(html, expect);
  expect(html).toContain("&lt;script&gt;");
}

const incident = {
  id: "inc-1000",
  severity: "critical" as const,
  title: HOSTILE.script,
  detectedAt: "2026-11-01T03:42:17Z",
  source: { service: "github" as const, name: HOSTILE.img },
  cve: HOSTILE.svg,
  ip: HOSTILE.anchor,
};

describe("aucun texte de l'API n'est interprété", () => {
  it("carte d'incident", () => {
    check(render(IncidentCard, { incident, href: "/incidents/inc-1000" }));
  });

  it("feed d'incidents (lien construit depuis l'identifiant)", () => {
    const html = render(IncidentFeed, {
      incidents: [{ ...incident, id: `inc-1000"><script>x</script>` }],
    } as never);
    check(html);
  });

  it("en-tête d'incident", () => {
    check(
      render(IncidentHeader, {
        incident,
        status: "open",
        pending: null,
        feedback: { kind: "error", text: HOSTILE.script },
        onAction: () => undefined,
      }),
    );
  });

  it("résumé", () => {
    check(
      render(AiSummary, {
        severity: "critical",
        textSource: "template",
        summary: {
          happened: HOSTILE.script,
          impact: HOSTILE.img,
          exposed: { heading: HOSTILE.markdown, lines: [HOSTILE.anchor, HOSTILE.js] },
        },
      } as never),
    );
  });

  it("chronologie", () => {
    check(
      render(Timeline, {
        events: [0, 1, 2].map((i) => ({
          id: `e${i}`,
          at: "2026-11-01T03:42:17Z",
          title: i === 0 ? HOSTILE.script : hostile(i),
          source: { service: "aws" as const, name: hostile(i + 3) },
          trigger: i === 0 ? true : undefined,
        })),
      }),
    );
  });

  it("raisonnement", () => {
    // Replié au premier rendu : les raisons sont dans le DOM (panneau masqué) ou absentes.
    const html = render(ReasoningCard, { reasons: [HOSTILE.script, HOSTILE.img, HOSTILE.markdown] });
    assertInert(html, expect);
  });

  it("playbook", () => {
    check(
      render(Playbook, {
        incidentId: "inc-1000",
        initialDone: ["s1"],
        steps: [
          { id: "s1", title: HOSTILE.script, description: HOSTILE.img },
          { id: "s2", title: HOSTILE.markdown, description: HOSTILE.anchor },
        ],
      }),
    );
  });

  it("carte de source (nom, compte, erreur)", () => {
    check(
      render(SourceCard, {
        source: {
          id: "src",
          service: "github",
          name: HOSTILE.script,
          account: HOSTILE.img,
          status: "error",
          lastSyncAt: "2026-11-01T03:42:17Z",
          error: HOSTILE.anchor,
          notice: HOSTILE.svg,
          demo: true,
        },
      }),
    );
  });

  it("liste des attaques", () => {
    check(
      render(AttackPanel, {
        attacks: [
          {
            id: "a1",
            ip: HOSTILE.img,
            country: { name: HOSTILE.script, code: "FR" },
            origin: [2.35, 48.85],
            target: { name: HOSTILE.anchor, coords: [2.35, 48.85] },
            type: "scan",
            label: HOSTILE.script,
            severity: "warning",
            at: "2026-11-01T03:42:17Z",
          },
        ],
        highlightedId: null,
        activeIds: [],
        onHighlight: () => undefined,
      } as never),
    );
  });
});

describe("écrans branchés : valeurs hostiles venues de l'API", () => {
  it("actions de réponse (IP préremplie depuis l'incident)", () => {
    assertInert(render(ResponseActions, { incidentId: "inc-1000", ip: HOSTILE.img }), expect);
  });

  it("URL et secret du webhook : rendus comme du texte", () => {
    check(render(SecretReveal, { url: HOSTILE.script, secret: HOSTILE.img, onDone: () => undefined }));
  });
});

describe("témoin : le contrôle détecte bien un rendu dangereux", () => {
  it("assertInert échoue sur du HTML actif", () => {
    expect(() => assertInert(`<p>${HOSTILE.img}</p>`, expect)).toThrow();
    expect(() => assertInert(`<a href="javascript:alert(1)">x</a>`, expect)).toThrow();
    expect(() => assertInert(`<script>1</script>`, expect)).toThrow();
  });
});
