// MARK: App Connectors — sync to Headscale policy

import type { HeadscaleClient } from "~/server/headscale/api";
import type { Machine } from "~/types";
import log from "~/utils/log";

import { analyzePolicy, hasMarkers, insertMarkers, type RenderInput, renderPolicy } from "./policy";
import type { AppcState, AppcStore } from "./store";

export type SyncResult =
  | { status: "unchanged" | "updated" }
  | { status: "no-markers" | "no-policy" | "error"; message: string };

type NodeLike = Pick<Machine, "id" | "ipAddresses" | "tags" | "availableRoutes">;

/** Policy mode must be "database" for Headscale to accept writes through the API. */
export async function readPolicy(
  api: HeadscaleClient,
): Promise<{ text: string; writable: boolean }> {
  try {
    const { policy, updatedAt } = await api.policy.get();
    return { text: policy, writable: updatedAt !== null };
  } catch {
    return { text: "", writable: false };
  }
}

/**
 * Connector node ids: the ones picked in the UI plus, when the connectors
 * mode is a tag, every node carrying that tag.
 */
export function connectorNodeIds(state: AppcState, nodes: NodeLike[]): string[] {
  const ids = new Set(state.connectorNodes.filter((id) => nodes.some((n) => n.id === id)));
  if (state.connectors.startsWith("tag:")) {
    for (const n of nodes) if (n.tags?.includes(state.connectors)) ids.add(n.id);
  }
  return [...ids].sort((a, b) => a.localeCompare(b, undefined, { numeric: true }));
}

export function renderInput(state: AppcState, nodes: NodeLike[]): RenderInput {
  const connectorNodes = connectorNodeIds(state, nodes);
  return {
    apps: state.apps,
    enabled: state.enabled,
    nodeIps: Object.fromEntries(nodes.map((n) => [n.id, n.ipAddresses])),
    connectorNodes,
    connectors: [state.connectors],
    routes: nodes
      .filter((n) => connectorNodes.includes(n.id))
      .flatMap((n) => n.availableRoutes ?? []),
    approver: state.approver,
  };
}

let syncQueue: Promise<unknown> = Promise.resolve();

/** Re-renders the managed policy sections and writes them if they changed. Serialized. */
export function syncPolicy(api: HeadscaleClient, state: AppcState): Promise<SyncResult> {
  const run = syncQueue.then(() => doSync(api, state));
  syncQueue = run.catch(() => undefined);
  return run;
}

async function doSync(api: HeadscaleClient, state: AppcState): Promise<SyncResult> {
  const { text, writable } = await readPolicy(api);
  if (!text.trim()) {
    return { status: "no-policy", message: "Headscale has no policy to manage." };
  }
  if (!writable) {
    return {
      status: "no-policy",
      message: "The policy is not writable (set policy.mode: database).",
    };
  }
  if (!hasMarkers(text)) {
    return { status: "no-markers", message: "The policy has no App Connector markers yet." };
  }

  const nodes = await api.nodes.list();
  const next = renderPolicy(text, renderInput(state, nodes));
  if (next === null) {
    return { status: "no-markers", message: "App Connector markers are incomplete." };
  }
  if (next === text) {
    return { status: "unchanged" };
  }
  try {
    await api.policy.set(next);
    log.info("api", "App Connectors: policy updated");
    return { status: "updated" };
  } catch (error) {
    const message = String((error as { data?: { rawData?: string } }).data?.rawData ?? error);
    log.error("api", "App Connectors: policy update failed: %s", message);
    return { status: "error", message };
  }
}

/** Adds empty marker sections to the live policy. */
export async function initializeMarkers(api: HeadscaleClient): Promise<SyncResult> {
  const { text, writable } = await readPolicy(api);
  if (!writable) {
    return {
      status: "no-policy",
      message: "The policy is not writable (set policy.mode: database).",
    };
  }
  const next = insertMarkers(text);
  if (next === null) {
    return {
      status: "error",
      message:
        'Could not place the markers: need a multi-line "acls": [ block, and multi-line (or absent) autoApprovers.routes and nodeAttrs.',
    };
  }
  if (next === text) return { status: "unchanged" };
  await api.policy.set(next);
  return { status: "updated" };
}

/**
 * Re-syncs the policy periodically so the ACL region follows the routes
 * the connector announces (nothing reports to Headplane any more).
 * Writes only when the rendered text changes; never throws.
 */
export function startPeriodicSync(
  api: HeadscaleClient,
  store: AppcStore,
  intervalMs = 60_000,
): () => void {
  let last = "";
  let running = false;
  const tick = async () => {
    if (running) return;
    running = true;
    try {
      const state = await store.get();
      if (Object.keys(state.apps).length === 0) return;
      const r = await syncPolicy(api, state);
      const msg = "message" in r ? `${r.status}: ${r.message}` : "";
      if (r.status === "error" || (msg && msg !== last)) {
        log.warn("api", "App Connectors: periodic sync: %s", msg);
      }
      last = msg;
    } catch (error) {
      log.warn("api", "App Connectors: periodic sync failed: %s", String(error));
    } finally {
      running = false;
    }
  };
  const timer = setInterval(() => void tick(), intervalMs);
  timer.unref?.();
  return () => clearInterval(timer);
}

export { analyzePolicy };
