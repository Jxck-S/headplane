import { useFetcher } from "react-router";
import { data } from "react-router";

import Button from "~/components/button";
import Code from "~/components/code";
import Input from "~/components/input";
import Notice from "~/components/notice";
import Switch from "~/components/switch";
import TableList from "~/components/table-list";
import Text from "~/components/text";
import Title from "~/components/title";
import { analyzePolicy, initializeMarkers, readPolicy, syncPolicy } from "~/server/appc/service";
import { APP_NAME, DOMAIN, pruneLearned } from "~/server/appc/store";
import { authContext, requestApiContext } from "~/server/context";
import { Capabilities } from "~/server/web/roles";
import cn from "~/utils/cn";

import type { Route } from "./+types/overview";
import { appcStore } from "./shared.server";

export async function loader({ request, context }: Route.LoaderArgs) {
  const auth = context.get(authContext);
  const principal = await auth.require(request);
  if (!auth.can(principal, Capabilities.read_policy)) {
    throw data("You do not have permission to view App Connectors.", { status: 403 });
  }
  const canWrite = auth.can(principal, Capabilities.write_policy);
  const { api } = await context.get(requestApiContext)(request);
  const [state, nodes, policy] = await Promise.all([
    appcStore(context).get(),
    api.nodes.list(),
    readPolicy(api),
  ]);
  const view = structuredClone(state);
  pruneLearned(view);

  return {
    canWrite,
    token: canWrite ? state.token : null,
    approver: state.approver,
    expireDays: state.expireDays,
    lastReport: state.lastReport,
    apps: Object.entries(view.apps)
      .sort(([a], [b]) => a.localeCompare(b))
      .map(([name, def]) => ({
        name,
        domains: def.domains,
        approve: def.approve,
        learned: Object.keys(view.learned[name] ?? {}).length,
        enabled: view.enabled[name] ?? [],
      })),
    nodes: nodes
      .map((n) => ({
        id: n.id,
        name: n.givenName || n.name,
        user: n.user?.name ?? "",
        online: n.online,
      }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    policy: { writable: policy.writable, ...analyzePolicy(policy.text) },
  };
}

function lines(v: FormDataEntryValue | null): string[] {
  return String(v ?? "")
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

export async function action({ request, context }: Route.ActionArgs) {
  const auth = context.get(authContext);
  const principal = await auth.require(request);
  if (!auth.can(principal, Capabilities.write_policy)) {
    throw data("You do not have permission to change App Connectors.", { status: 403 });
  }
  const { api } = await context.get(requestApiContext)(request);
  const store = appcStore(context);
  const form = await request.formData();
  const intent = String(form.get("intent"));

  if (intent === "init") {
    const r = await initializeMarkers(api);
    if (r.status === "error" || r.status === "no-policy") return { ok: false, message: r.message };
    const s = await syncPolicy(api, await store.get());
    return { ok: !("message" in s), message: "message" in s ? s.message : "Markers added." };
  }

  let error: string | null = null;
  const state = await store.update((s) => {
    switch (intent) {
      case "toggle": {
        const app = String(form.get("app"));
        const node = String(form.get("node"));
        if (!s.apps[app]) return;
        const set = new Set(s.enabled[app] ?? []);
        if (form.get("on") === "true") set.add(node);
        else set.delete(node);
        s.enabled[app] = [...set].sort();
        return;
      }
      case "save-app": {
        const name = String(form.get("name") ?? "")
          .trim()
          .toLowerCase();
        const domains = lines(form.get("domains"));
        const approve = lines(form.get("approve"));
        if (!APP_NAME.test(name)) error = "App name: lowercase letters, digits and dashes.";
        else if (domains.length === 0) error = "Add at least one domain.";
        else if (domains.some((d) => !DOMAIN.test(d)))
          error = `Invalid domain: ${domains.find((d) => !DOMAIN.test(d))}`;
        else if (approve.some((r) => !/^[0-9a-f.:]+\/\d{1,3}$/.test(r)))
          error = `Invalid range: ${approve.find((r) => !/^[0-9a-f.:]+\/\d{1,3}$/.test(r))}`;
        else s.apps[name] = { domains, approve };
        return;
      }
      case "delete-app": {
        const name = String(form.get("name"));
        delete s.apps[name];
        delete s.enabled[name];
        delete s.learned[name];
        return;
      }
      case "settings": {
        const approver = String(form.get("approver") ?? "").trim();
        const days = Number(form.get("expireDays"));
        if (approver) s.approver = approver;
        if (Number.isInteger(days) && days > 0 && days <= 30) s.expireDays = days;
        return;
      }
      default:
        error = `Unknown action ${intent}`;
    }
  });
  if (error) return { ok: false, message: error };
  const r = await syncPolicy(api, state);
  return { ok: !("message" in r), message: "message" in r ? r.message : null };
}

const textarea = cn(
  "w-full rounded-lg border px-3 py-2 font-mono text-sm",
  "border-mist-200 bg-white dark:border-mist-800 dark:bg-mist-900",
);

function AppForm(props: {
  app?: { name: string; domains: string[]; approve: string[] };
  disabled: boolean;
}) {
  const fetcher = useFetcher<typeof action>();
  return (
    <fetcher.Form method="POST" className="flex flex-col gap-2">
      <input type="hidden" name="intent" value="save-app" />
      {props.app ? (
        <input type="hidden" name="name" value={props.app.name} />
      ) : (
        <Input label="Name" name="name" placeholder="claude" required />
      )}
      <label className="text-sm font-medium">
        Domains (exact name, or *.example.com for the domain and all subdomains)
        <textarea
          className={textarea}
          defaultValue={props.app?.domains.join("\n")}
          name="domains"
          rows={3}
        />
      </label>
      <label className="text-sm font-medium">
        Auto-approve ranges (CIDRs the learned IPs fall in)
        <textarea
          className={textarea}
          defaultValue={props.app?.approve.join("\n")}
          name="approve"
          rows={2}
        />
      </label>
      {fetcher.data && !fetcher.data.ok && (
        <Text className="text-red-600">{fetcher.data.message}</Text>
      )}
      <div>
        <Button disabled={props.disabled || fetcher.state !== "idle"} type="submit" variant="heavy">
          {props.app ? "Save" : "Add app"}
        </Button>
      </div>
    </fetcher.Form>
  );
}

function Toggle(props: { app: string; node: string; on: boolean; disabled: boolean }) {
  const fetcher = useFetcher();
  const pending = fetcher.formData ? fetcher.formData.get("on") === "true" : props.on;
  return (
    <Switch
      checked={pending}
      disabled={props.disabled}
      label={`${props.app} for node ${props.node}`}
      onCheckedChange={(on) =>
        fetcher.submit(
          { intent: "toggle", app: props.app, node: props.node, on: String(on) },
          { method: "POST" },
        )
      }
    />
  );
}

export default function Page({ loaderData: d }: Route.ComponentProps) {
  const fetcher = useFetcher<typeof action>();
  const ro = !d.canWrite;

  return (
    <div className="flex max-w-(--breakpoint-lg) flex-col gap-8">
      <div className="flex flex-col sm:w-2/3">
        <Title>App Connectors</Title>
        <Text>
          Send chosen apps through a connector node by domain. The connector learns each app's IPs
          from tailnet DNS and advertises them as routes; only the devices switched on below receive
          those routes, everything else is unaffected.
        </Text>
      </div>

      {!d.policy.writable && (
        <Notice title="Policy is not writable" variant="warning">
          Set <Code>policy.mode: database</Code> in the Headscale config so Headplane can update the
          policy.
        </Notice>
      )}
      {d.policy.writable && !d.policy.markers && (
        <Notice title="Policy not prepared" variant="warning">
          App Connectors manages two marked sections of the policy (one in <Code>acls</Code>, one in{" "}
          <Code>autoApprovers.routes</Code>).
          <div className="mt-2">
            <Button
              disabled={ro || fetcher.state !== "idle"}
              onClick={() => fetcher.submit({ intent: "init" }, { method: "POST" })}
            >
              Add markers
            </Button>
          </div>
        </Notice>
      )}
      {d.policy.wildcardSourceRules.length > 0 && (
        <Notice title="Every device gets every app route" variant="warning">
          ACL rule {d.policy.wildcardSourceRules.join(", ")} uses <Code>"src": ["*"]</Code>. In
          Headscale a wildcard source includes all approved subnet routes, so it hands app routes to
          every device. Use explicit sources (e.g. <Code>autogroup:member</Code>,{" "}
          <Code>autogroup:tagged</Code>, LAN subnets).
        </Notice>
      )}
      {!d.approver && (
        <Notice title="No approver set" variant="warning">
          Set the auto-approver below (the user or tag owning the connector) or app routes will need
          manual approval.
        </Notice>
      )}
      {fetcher.data?.message && (
        <Notice variant={fetcher.data.ok ? "default" : "error"}>{fetcher.data.message}</Notice>
      )}

      <section className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Devices</h2>
        {d.apps.length === 0 ? (
          <Text>No apps yet. Add one below.</Text>
        ) : (
          <div className="overflow-x-auto">
            <table className="w-full text-sm">
              <thead>
                <tr className="text-left">
                  <th className="p-2">Device</th>
                  {d.apps.map((a) => (
                    <th className="p-2 font-mono" key={a.name}>
                      {a.name}
                    </th>
                  ))}
                </tr>
              </thead>
              <tbody>
                {d.nodes.map((n) => (
                  <tr className="border-t border-mist-200 dark:border-mist-800" key={n.id}>
                    <td className="p-2">
                      {n.name} <span className="text-mist-500">{n.user}</span>
                    </td>
                    {d.apps.map((a) => (
                      <td className="p-2" key={a.name}>
                        <Toggle
                          app={a.name}
                          disabled={ro}
                          node={n.id}
                          on={a.enabled.includes(n.id)}
                        />
                      </td>
                    ))}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Apps</h2>
        <TableList>
          {d.apps.map((a) => (
            <TableList.Item className="flex-col items-stretch gap-2 p-4" key={a.name}>
              <div className="flex items-center justify-between">
                <span className="font-mono font-semibold">{a.name}</span>
                <span className="text-sm text-mist-500">
                  {a.learned} learned IP{a.learned === 1 ? "" : "s"} · {a.enabled.length} device
                  {a.enabled.length === 1 ? "" : "s"}
                </span>
              </div>
              <AppForm app={a} disabled={ro} />
              <div>
                <Button
                  disabled={ro}
                  onClick={() =>
                    fetcher.submit({ intent: "delete-app", name: a.name }, { method: "POST" })
                  }
                  variant="danger"
                >
                  Delete {a.name}
                </Button>
              </div>
            </TableList.Item>
          ))}
          <TableList.Item className="flex-col items-stretch gap-2 p-4">
            <span className="font-semibold">New app</span>
            <AppForm disabled={ro} />
          </TableList.Item>
        </TableList>
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Connector</h2>
        <fetcher.Form className="flex flex-col gap-2 sm:w-2/3" method="POST">
          <input type="hidden" name="intent" value="settings" />
          <Input
            defaultValue={d.approver}
            label="Auto-approver (e.g. jack@ or tag:connector)"
            name="approver"
          />
          <Input
            defaultValue={String(d.expireDays)}
            label="Forget learned IPs after (days)"
            name="expireDays"
          />
          <div>
            <Button disabled={ro} type="submit">
              Save
            </Button>
          </div>
        </fetcher.Form>
        <Text>
          Last report from the connector:{" "}
          {d.lastReport ? new Date(d.lastReport * 1000).toLocaleString() : "never"}
        </Text>
        {d.token && (
          <Text>
            Connector token: <Code>{d.token}</Code>. The connector calls{" "}
            <Code>GET api/appc/config</Code> and <Code>POST api/appc/learned</Code> with{" "}
            <Code>Authorization: Bearer &lt;token&gt;</Code>. Devices can read and switch their own
            apps at <Code>api/appc/self</Code> from their tailnet IP.
          </Text>
        )}
      </section>
    </div>
  );
}
