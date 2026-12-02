// MARK: App Connectors — sync to Headscale policy

import type { HeadscaleClient } from "~/server/headscale/api";
import log from "~/utils/log";

import { analyzePolicy, hasMarkers, insertMarkers, renderPolicy } from "./policy";
import { type AppcState, pruneLearned } from "./store";

export type SyncResult =
  | { status: "unchanged" | "updated" }
  | { status: "no-markers" | "no-policy" | "error"; message: string };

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

export function nodeIpMap(
  nodes: { id: string; ipAddresses: string[] }[],
): Record<string, string[]> {
  return Object.fromEntries(nodes.map((n) => [n.id, n.ipAddresses]));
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
  const pruned = structuredClone(state);
  pruneLearned(pruned);
  const next = renderPolicy(text, {
    apps: pruned.apps,
    enabled: pruned.enabled,
    learned: pruned.learned,
    nodeIps: nodeIpMap(nodes),
    approver: pruned.approver,
  });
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
      message: 'Could not find a multi-line "acls": [ block to place the markers in.',
    };
  }
  if (next === text) return { status: "unchanged" };
  await api.policy.set(next);
  return { status: "updated" };
}

export { analyzePolicy };
