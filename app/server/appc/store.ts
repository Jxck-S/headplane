// MARK: App Connectors — persistent state
//
// Kept in `<data_path>/appc.json` rather than the Headplane database so
// the fork does not carry schema migrations that could clash with
// upstream's on upgrade.

import { randomBytes } from "node:crypto";
import { readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";

import type { AppDefinition } from "./policy";

export interface AppcState {
  version: 1;
  /** Bearer token for the connector (pgw) endpoints. */
  token: string;
  /** Policy principal that may auto-approve app routes, e.g. "jack@". */
  approver: string;
  expireDays: number;
  apps: Record<string, AppDefinition>;
  enabled: Record<string, string[]>;
  learned: Record<string, Record<string, number>>;
  /** Unix seconds of the last report from the connector. */
  lastReport: number | null;
}

export const APP_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
export const DOMAIN = /^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/;

function emptyState(): AppcState {
  return {
    version: 1,
    token: randomBytes(24).toString("hex"),
    approver: "",
    expireDays: 3,
    apps: {},
    enabled: {},
    learned: {},
    lastReport: null,
  };
}

export class AppcStore {
  private state: AppcState | null = null;
  private queue: Promise<unknown> = Promise.resolve();

  constructor(private readonly path: string) {}

  static forDataPath(dataPath: string): AppcStore {
    const key = join(dataPath, "appc.json");
    const existing = stores.get(key);
    if (existing) return existing;
    const store = new AppcStore(key);
    stores.set(key, store);
    return store;
  }

  async get(): Promise<AppcState> {
    if (this.state) return this.state;
    try {
      this.state = { ...emptyState(), ...JSON.parse(await readFile(this.path, "utf-8")) };
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
      this.state = emptyState();
      await this.write(this.state);
    }
    return this.state!;
  }

  /** Serialized read-modify-write. */
  update(fn: (s: AppcState) => void): Promise<AppcState> {
    const next = this.queue.then(async () => {
      const s = structuredClone(await this.get());
      fn(s);
      await this.write(s);
      this.state = s;
      return s;
    });
    this.queue = next.catch(() => undefined);
    return next;
  }

  private async write(s: AppcState) {
    const tmp = `${this.path}.tmp`;
    await writeFile(tmp, `${JSON.stringify(s, null, 2)}\n`, { mode: 0o600 });
    await rename(tmp, this.path);
  }
}

const stores = new Map<string, AppcStore>();

/** Drops learned IPs older than expireDays and IPs of apps that no longer exist. */
export function pruneLearned(s: AppcState, now = Math.floor(Date.now() / 1000)) {
  const cutoff = now - s.expireDays * 86400;
  for (const app of Object.keys(s.learned)) {
    if (!s.apps[app]) {
      delete s.learned[app];
      continue;
    }
    for (const [ip, ts] of Object.entries(s.learned[app])) {
      if (ts < cutoff) delete s.learned[app][ip];
    }
  }
  for (const app of Object.keys(s.enabled)) {
    if (!s.apps[app]) delete s.enabled[app];
  }
}
