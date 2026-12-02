// Shared helpers for the App Connectors routes.
import { timingSafeEqual } from "node:crypto";

import { data, type RouterContextProvider } from "react-router";

import { AppcStore } from "~/server/appc/store";
import { appConfigContext, headscaleApiKeyContext, headscaleContext } from "~/server/context";

export function appcStore(context: Readonly<RouterContextProvider>) {
  return AppcStore.forDataPath(context.get(appConfigContext).server.data_path);
}

/** Headscale client bound to Headplane's own API key (for token/tailnet-authenticated calls). */
export function serverApi(context: Readonly<RouterContextProvider>) {
  const key = context.get(headscaleApiKeyContext);
  if (!key) {
    throw data({ error: "headscale.api_key is not configured" }, 503);
  }
  return context.get(headscaleContext).client(key);
}

export function requireToken(request: Request, token: string) {
  const header = request.headers.get("Authorization") ?? "";
  const given = Buffer.from(header.startsWith("Bearer ") ? header.slice(7).trim() : "");
  const want = Buffer.from(token);
  if (given.length !== want.length || !timingSafeEqual(given, want)) {
    throw data({ error: "unauthorized" }, 401);
  }
}

export function normalizeIp(ip: string | undefined): string | undefined {
  if (!ip) return undefined;
  const v = ip.split("%")[0];
  return v.startsWith("::ffff:") && v.includes(".") ? v.slice(7) : v;
}

export function json(body: unknown, status = 200) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store" },
  });
}
