// MARK: App Connectors — persistent state
//
// Kept in `<data_path>/appc.json` rather than the Headplane database so
// the fork does not carry schema migrations that could clash with
// upstream's on upgrade.

import { readFile, rename, writeFile } from "node:fs/promises";
import { join } from "node:path";

import { type AppDefinition, DEFAULT_GROUP, groupOf } from "./policy";

export interface AppcState {
  version: 2;
  /** Policy principal that may auto-approve app routes, e.g. "jack@". */
  approver: string;
  /** `connectors` value for every app: "*" (any advertising connector) or a tag. */
  connectors: string;
  /** Node ids picked as connectors (always targeted; their routes are read). */
  connectorNodes: string[];
  apps: Record<string, AppDefinition>;
  /** Group names; "default" always exists. */
  groups: string[];
  /** group -> node ids that have the group switched on. */
  enabled: Record<string, string[]>;
}

export const APP_NAME = /^[a-z0-9][a-z0-9-]{0,31}$/;
export const GROUP_NAME = APP_NAME;
export const DOMAIN = /^(\*\.)?([a-z0-9-]+\.)+[a-z]{2,}$/;
export const CONNECTORS = /^(\*|tag:[A-Za-z0-9-]+)$/;

function emptyState(): AppcState {
  return {
    version: 2,
    approver: "",
    connectors: "*",
    connectorNodes: [],
    apps: {},
    groups: [DEFAULT_GROUP],
    enabled: {},
  };
}

/** Builds a v2 state from whatever is on disk; fields of the v1 (pfSense) design are dropped. */
export function migrateState(raw: unknown): AppcState {
  const s = emptyState();
  if (!raw || typeof raw !== "object") return s;
  const r = raw as Partial<Record<keyof AppcState, unknown>>;
  if (typeof r.approver === "string") s.approver = r.approver;
  if (typeof r.connectors === "string" && CONNECTORS.test(r.connectors)) {
    s.connectors = r.connectors;
  }
  if (Array.isArray(r.connectorNodes)) s.connectorNodes = r.connectorNodes.map(String);
  if (r.apps && typeof r.apps === "object") s.apps = r.apps as AppcState["apps"];
  if (Array.isArray(r.groups)) s.groups = r.groups.map(String);
  if (r.enabled && typeof r.enabled === "object") s.enabled = r.enabled as AppcState["enabled"];
  normalizeState(s);
  return s;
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
      this.state = migrateState(JSON.parse(await readFile(this.path, "utf-8")));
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
      normalizeState(s);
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

/** Ensures "default" exists, every app points at an existing group and no stale groups are switched on. */
export function normalizeState(s: AppcState) {
  if (!Array.isArray(s.groups)) s.groups = [];
  if (!s.groups.includes(DEFAULT_GROUP)) s.groups.unshift(DEFAULT_GROUP);
  for (const def of Object.values(s.apps)) {
    // Apps of earlier versions carried IP ranges; routes now follow the domains.
    delete (def as { approve?: unknown }).approve;
    if (!s.groups.includes(groupOf(def))) def.group = DEFAULT_GROUP;
  }
  for (const group of Object.keys(s.enabled)) {
    if (!s.groups.includes(group)) delete s.enabled[group];
  }
}
