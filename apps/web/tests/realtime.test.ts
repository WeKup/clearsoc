import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { createStream, type EventSourceLike, type StreamMessage } from "@/lib/realtime/stream";

/** Faux EventSource : on y injecte les messages du serveur à la main. */
class FakeSource implements EventSourceLike {
  static all: FakeSource[] = [];
  closed = false;
  private handlers = new Map<string, Array<(e: { data?: string }) => void>>();
  constructor(readonly url: string) {
    FakeSource.all.push(this);
  }
  addEventListener(type: string, fn: (e: { data?: string }) => void) {
    this.handlers.set(type, [...(this.handlers.get(type) ?? []), fn]);
  }
  close() {
    this.closed = true;
  }
  emit(type: string, data?: string) {
    if (this.closed) return;
    for (const fn of this.handlers.get(type) ?? []) fn({ data });
  }
  static get last(): FakeSource {
    return FakeSource.all[FakeSource.all.length - 1]!;
  }
}

const UUID = "0b5f6a3e-6c43-4a8f-9a0e-2f3f0f1c9b11";

function setup(refresh: () => Promise<boolean> = async () => true) {
  const check = vi.fn(async () => undefined);
  const messages: StreamMessage[] = [];
  const onLogin = vi.fn();
  let clock = 1_000_000;
  const stream = createStream({
    url: "/api/v1/stream",
    createSource: (url) => new FakeSource(url),
    refresh: vi.fn(refresh),
    onMessage: (m) => messages.push(m),
    check,
    onLogin,
    now: () => clock,
    random: () => 0,
  });
  return { stream, messages, onLogin, check, advance: (ms: number) => (clock += ms) };
}

beforeEach(() => {
  FakeSource.all = [];
  vi.useFakeTimers();
});
afterEach(() => vi.useRealTimers());

describe("messages du serveur", () => {
  it("transmet {type, id} d'un incident et d'une source", () => {
    const { stream, messages } = setup();
    stream.start();
    const source = FakeSource.last;
    source.emit("open");
    source.emit("incident.created", JSON.stringify({ type: "incident.created", id: "inc-1000" }));
    source.emit("incident.updated", JSON.stringify({ type: "incident.updated", id: "inc-1001" }));
    source.emit("source.updated", JSON.stringify({ type: "source.updated", id: UUID }));
    expect(messages).toEqual([
      { kind: "event", type: "incident.created", id: "inc-1000" },
      { kind: "event", type: "incident.updated", id: "inc-1001" },
      { kind: "event", type: "source.updated", id: UUID },
    ]);
  });

  it.each([
    ["JSON invalide", "incident.updated", "{pas du json"],
    ["identifiant d'incident forgé", "incident.updated", JSON.stringify({ type: "incident.updated", id: "../../x" })],
    ["UUID pour un incident", "incident.updated", JSON.stringify({ type: "incident.updated", id: UUID })],
    ["type incohérent avec l'événement", "incident.updated", JSON.stringify({ type: "source.updated", id: UUID })],
    ["champ en trop", "incident.updated", JSON.stringify({ type: "incident.updated", id: "inc-1000", html: "<b>" })],
    ["type inconnu", "alert.created", JSON.stringify({ type: "alert.created", id: "inc-1000" })],
  ])("ignore : %s", (_label, event, data) => {
    const { stream, messages } = setup();
    stream.start();
    FakeSource.last.emit("open");
    FakeSource.last.emit(event, data);
    expect(messages).toEqual([]);
  });

  it("reset : tout recharger", () => {
    const { stream, messages } = setup();
    stream.start();
    FakeSource.last.emit("open");
    FakeSource.last.emit("reset", "{}");
    expect(messages).toEqual([{ kind: "reset" }]);
  });

  it("n'envoie ni cookie ni jeton dans l'URL", () => {
    const { stream } = setup();
    stream.start();
    expect(FakeSource.last.url).toBe("/api/v1/stream");
  });
});

describe("session.ended : une seule tentative de refresh", () => {
  it("refresh réussi : on se reconnecte (et on recharge), sans repasser par la connexion", async () => {
    const { stream, messages, onLogin } = setup();
    stream.start();
    FakeSource.last.emit("open");
    FakeSource.last.emit("session.ended", "{}");
    await vi.advanceTimersByTimeAsync(0);
    expect(onLogin).not.toHaveBeenCalled();
    expect(FakeSource.all).toHaveLength(2);
    FakeSource.last.emit("open");
    expect(messages).toEqual([{ kind: "reset" }]);
  });

  it("refresh refusé : retour à la connexion, aucune reconnexion", async () => {
    const { stream, onLogin } = setup(async () => false);
    stream.start();
    FakeSource.last.emit("open");
    FakeSource.last.emit("session.ended", "{}");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(onLogin).toHaveBeenCalledTimes(1);
    expect(FakeSource.all).toHaveLength(1);
  });

  it("le flux se termine juste après un refresh réussi : retour direct à /login, pas de boucle", async () => {
    const refresh = vi.fn(async () => true);
    const { stream, onLogin, advance } = setup(refresh);
    stream.start();
    FakeSource.last.emit("open");
    FakeSource.last.emit("session.ended", "{}");
    await vi.advanceTimersByTimeAsync(0);
    expect(refresh).toHaveBeenCalledTimes(1);

    advance(5_000);
    FakeSource.last.emit("open");
    FakeSource.last.emit("session.ended", "{}");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(refresh).toHaveBeenCalledTimes(1); // pas de seconde tentative
    expect(onLogin).toHaveBeenCalledTimes(1);
    expect(FakeSource.all).toHaveLength(2);
  });

  it("une expiration bien plus tard (15 min) est une nouvelle fin de session normale", async () => {
    const refresh = vi.fn(async () => true);
    const { stream, onLogin, advance } = setup(refresh);
    stream.start();
    FakeSource.last.emit("open");
    FakeSource.last.emit("session.ended", "{}");
    await vi.advanceTimersByTimeAsync(0);
    advance(15 * 60_000);
    FakeSource.last.emit("open");
    FakeSource.last.emit("session.ended", "{}");
    await vi.advanceTimersByTimeAsync(0);
    expect(refresh).toHaveBeenCalledTimes(2);
    expect(onLogin).not.toHaveBeenCalled();
  });
});

describe("reconnexion avec attente croissante", () => {
  it("1 s, 2 s, 4 s… plafonnée à 30 s, remise à zéro après une connexion réussie", async () => {
    const { stream } = setup();
    stream.start();
    const delays: number[] = [];
    for (let i = 0; i < 7; i += 1) {
      const count = FakeSource.all.length;
      FakeSource.last.emit("error");
      // Cherche le plus petit délai qui provoque la reconnexion.
      let waited = 0;
      while (FakeSource.all.length === count && waited < 60_000) {
        await vi.advanceTimersByTimeAsync(250);
        waited += 250;
      }
      delays.push(waited);
    }
    expect(delays).toEqual([1000, 2000, 4000, 8000, 16000, 30000, 30000]);

    FakeSource.last.emit("open");
    const count = FakeSource.all.length;
    FakeSource.last.emit("error");
    await vi.advanceTimersByTimeAsync(1000);
    expect(FakeSource.all).toHaveLength(count + 1);
  });

  it("après une coupure, la reconnexion recharge tout (rien n'est rejoué)", async () => {
    const { stream, messages } = setup();
    stream.start();
    FakeSource.last.emit("open");
    expect(messages).toEqual([]);
    FakeSource.last.emit("error");
    await vi.advanceTimersByTimeAsync(1000);
    FakeSource.last.emit("open");
    expect(messages).toEqual([{ kind: "reset" }]);
  });

  it("la sonde de session ne part qu'à partir de la deuxième erreur d'affilée", async () => {
    const { stream, check } = setup();
    stream.start();
    FakeSource.last.emit("error"); // première coupure : probablement le réseau
    expect(check).not.toHaveBeenCalled();
    await vi.advanceTimersByTimeAsync(1000);
    FakeSource.last.emit("error"); // deuxième : peut être un 401 que EventSource ne dit pas
    expect(check).toHaveBeenCalledTimes(1);
    await vi.advanceTimersByTimeAsync(2000);
    FakeSource.last.emit("error");
    expect(check).toHaveBeenCalledTimes(2);
  });

  it("une connexion réussie remet la sonde à zéro", async () => {
    const { stream, check } = setup();
    stream.start();
    FakeSource.last.emit("error");
    await vi.advanceTimersByTimeAsync(1000);
    FakeSource.last.emit("open");
    FakeSource.last.emit("error");
    expect(check).not.toHaveBeenCalled();
  });

  it("stop() : plus de message, plus de reconnexion", async () => {
    const { stream, messages } = setup();
    stream.start();
    const source = FakeSource.last;
    source.emit("open");
    stream.stop();
    expect(source.closed).toBe(true);
    source.emit("incident.updated", JSON.stringify({ type: "incident.updated", id: "inc-1000" }));
    FakeSource.last.emit("error");
    await vi.advanceTimersByTimeAsync(60_000);
    expect(FakeSource.all).toHaveLength(1);
    expect(messages).toEqual([]);
  });
});
