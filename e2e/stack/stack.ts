import { spawnSync } from "node:child_process";
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import path from "node:path";

/**
 * La stack Docker des tests de bout en bout : le vrai compose.yml (celui que les utilisateurs
 * lancent), dans un projet à part (`clearsoc-e2e`, port 3391, secrets neufs) pour ne jamais
 * toucher à la stack locale de l'utilisateur ni à celle du test de fumée (`clearsoc-smoke`, 3390).
 */

export const ROOT = path.resolve(__dirname, "..", "..");
export const STATE_DIR = path.join(ROOT, "e2e", ".stack");
export const ENV_FILE = path.join(STATE_DIR, "stack.env");
export const STATE_FILE = path.join(STATE_DIR, "state.json");
export const PROJECT = "clearsoc-e2e";
export const PORT = 3391;
export const BASE_URL = `http://localhost:${PORT}`;

export const DEMO_EMAIL = "demo@clearsoc.example";
export const HOSTILE_EMAIL = "hostile@clearsoc.example";

export interface StackState {
  baseURL: string;
  password: string;
  demoEmail: string;
  hostileEmail: string;
}

export function readState(): StackState {
  return JSON.parse(readFileSync(STATE_FILE, "utf-8")) as StackState;
}

export function writeState(state: StackState): void {
  mkdirSync(STATE_DIR, { recursive: true });
  writeFileSync(STATE_FILE, JSON.stringify(state, null, 2));
}

function run(command: string, args: string[], opts: { timeoutMs: number; inherit?: boolean }) {
  const result = spawnSync(command, args, {
    cwd: ROOT,
    encoding: "utf-8",
    timeout: opts.timeoutMs,
    stdio: opts.inherit ? ["ignore", "inherit", "inherit"] : ["ignore", "pipe", "pipe"],
    env: { ...process.env, PYTHONIOENCODING: "utf-8" },
  });
  if (result.status !== 0) {
    const out = `${result.stdout ?? ""}${result.stderr ?? ""}`.slice(-3000);
    throw new Error(`${command} ${args.join(" ")} : code ${result.status}\n${out}`);
  }
  return result.stdout ?? "";
}

/** `docker compose` sur le projet e2e. Jamais d'affichage des secrets (rien n'est lu ici). */
export function compose(args: string[], timeoutMs = 600_000, inherit = false): string {
  return run("docker", ["compose", "-p", PROJECT, "--env-file", ENV_FILE, ...args], {
    timeoutMs,
    inherit,
  });
}

/** Crée `.env` de la stack e2e une seule fois (secrets neufs, jamais commités : `e2e/.gitignore`). */
export function ensureEnvFile(): void {
  if (existsSync(ENV_FILE)) return;
  mkdirSync(STATE_DIR, { recursive: true });
  run("uv", ["run", "python", "scripts/init_env.py", "--target", ENV_FILE], { timeoutMs: 120_000 });
  writeFileSync(ENV_FILE, `CLEARSOC_PORT=${PORT}\nAPP_ORIGIN=${BASE_URL}\n`, { flag: "a" });
}

export function demoPassword(): string {
  const line = readFileSync(ENV_FILE, "utf-8")
    .split(/\r?\n/)
    .find((l) => l.startsWith("CLEARSOC_DEMO_PASSWORD="));
  if (!line) throw new Error("CLEARSOC_DEMO_PASSWORD absent de e2e/.stack/stack.env");
  return line.slice("CLEARSOC_DEMO_PASSWORD=".length);
}
