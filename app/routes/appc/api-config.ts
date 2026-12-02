// GET /api/appc/config — app domains for the connector (pgw).
// Same shape as the connector's appc.json: { apps: { name: [domains] }, expire_days }.
import type { Route } from "./+types/api-config";
import { appcStore, json, requireToken } from "./shared.server";

export async function loader({ request, context }: Route.LoaderArgs) {
  const state = await appcStore(context).get();
  requireToken(request, state.token);
  const apps = Object.fromEntries(
    Object.entries(state.apps).map(([name, def]) => [name, def.domains]),
  );
  return json({ apps, expire_days: state.expireDays });
}
