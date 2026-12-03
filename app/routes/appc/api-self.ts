// GET/POST /api/appc/self — lets a tailnet device see and switch its own apps.
// The caller is identified by the TCP source address, which must be one of
// a node's tailnet IPs; a device can only change its own entries.
// Switching a group on adds the device to that group's app-connector
// nodeAttrs target and to its ACL rule for the connector's routes.
// POST body: { "on": true|false }                 (every group)
//        or: { "groups": { "<group>": true|false } }
import { data } from "react-router";

import { syncPolicy } from "~/server/appc/service";
import { authContext } from "~/server/context";

import type { Route } from "./+types/api-self";
import { appcStore, json, normalizeIp, serverApi } from "./shared.server";

async function caller(request: Request, context: Route.LoaderArgs["context"]) {
  const ip = normalizeIp(context.get(authContext).getRequestClientAddress(request));
  const api = serverApi(context);
  const nodes = await api.nodes.list();
  const node = nodes.find((n) => ip && n.ipAddresses.includes(ip));
  if (!node) {
    throw data({ error: `not a tailnet device (${ip ?? "unknown address"})` }, 403);
  }
  return { api, node };
}

function view(
  node: { id: string; givenName: string; name: string },
  state: { groups: string[]; enabled: Record<string, string[]>; connectorNodes: string[] },
) {
  const groups = Object.fromEntries(
    state.groups.map((g) => [g, (state.enabled[g] ?? []).includes(node.id)]),
  );
  return {
    node: { id: node.id, name: node.givenName || node.name },
    connector: state.connectorNodes.includes(node.id),
    on: Object.values(groups).some(Boolean),
    groups,
  };
}

export async function loader({ request, context }: Route.LoaderArgs) {
  const { node } = await caller(request, context);
  return json(view(node, await appcStore(context).get()));
}

export async function action({ request, context }: Route.ActionArgs) {
  if (request.method !== "POST") throw data({ error: "method not allowed" }, 405);
  const { api, node } = await caller(request, context);
  let body: { on?: boolean; groups?: Record<string, boolean> };
  try {
    body = await request.json();
  } catch {
    throw data({ error: "invalid JSON" }, 400);
  }
  const state = await appcStore(context).update((s) => {
    const changes =
      typeof body.on === "boolean"
        ? Object.fromEntries(s.groups.map((g) => [g, body.on as boolean]))
        : (body.groups ?? {});
    for (const [group, on] of Object.entries(changes)) {
      if (!s.groups.includes(group)) continue;
      const set = new Set(s.enabled[group] ?? []);
      if (on) set.add(node.id);
      else set.delete(node.id);
      s.enabled[group] = [...set].sort();
    }
  });
  const result = await syncPolicy(api, state);
  return json({ ...view(node, state), policy: result.status });
}
