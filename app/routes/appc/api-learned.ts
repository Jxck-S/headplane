// POST /api/appc/learned — full snapshot of IPs the connector has learned.
// Body: { "learned": { "<app>": { "<ip>": <last seen unix s> } } }
import { isIP } from "node:net";

import { data } from "react-router";

import { syncPolicy } from "~/server/appc/service";
import { pruneLearned } from "~/server/appc/store";

import type { Route } from "./+types/api-learned";
import { appcStore, json, requireToken, serverApi } from "./shared.server";

export async function action({ request, context }: Route.ActionArgs) {
  if (request.method !== "POST") throw data({ error: "method not allowed" }, 405);
  const store = appcStore(context);
  requireToken(request, (await store.get()).token);

  let body: { learned?: Record<string, Record<string, number>> };
  try {
    body = await request.json();
  } catch {
    throw data({ error: "invalid JSON" }, 400);
  }
  const incoming = body.learned ?? {};

  const state = await store.update((s) => {
    const learned: Record<string, Record<string, number>> = {};
    for (const [app, ips] of Object.entries(incoming)) {
      if (!s.apps[app] || typeof ips !== "object" || ips === null) continue;
      learned[app] = {};
      for (const [ip, ts] of Object.entries(ips)) {
        if (isIP(ip) && Number.isFinite(ts)) learned[app][ip] = Math.floor(ts);
      }
    }
    s.learned = learned;
    s.lastReport = Math.floor(Date.now() / 1000);
    pruneLearned(s);
  });

  const result = await syncPolicy(serverApi(context), state);
  return json({ ok: true, policy: result.status });
}
