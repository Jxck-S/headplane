import { useState } from "react";
import { data, useFetcher } from "react-router";

import Button from "~/components/button";
import Code from "~/components/code";
import Input from "~/components/input";
import Notice from "~/components/notice";
import Switch from "~/components/switch";
import TableList from "~/components/table-list";
import Text from "~/components/text";
import Title from "~/components/title";
import { DEFAULT_GROUP, groupOf, hostRoutesIn } from "~/server/appc/policy";
import {
  analyzePolicy,
  connectorNodeIds,
  initializeMarkers,
  readPolicy,
  syncPolicy,
} from "~/server/appc/service";
import { APP_NAME, CONNECTORS, DOMAIN, GROUP_NAME } from "~/server/appc/store";
import { agentsContext, authContext, requestApiContext } from "~/server/context";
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
  const state = await appcStore(context).get();
  // Connector routes change without anything reporting to Headplane:
  // re-sync on every page load (writes only when the policy text changes).
  const sync = canWrite ? await syncPolicy(api, state).catch(() => null) : null;
  const [nodes, policy] = await Promise.all([api.nodes.list(), readPolicy(api)]);

  // Hostinfo (incl. AppConnector) is only available through the Headplane agent.
  const agentsFeature = context.get(agentsContext);
  const hostInfo =
    agentsFeature.state === "enabled"
      ? await agentsFeature.value.lookup(nodes.map((n) => n.nodeKey)).catch(() => ({}))
      : {};
  const advertising = new Set(
    nodes
      .filter(
        (n) => (hostInfo as Record<string, { AppConnector?: boolean }>)[n.nodeKey]?.AppConnector,
      )
      .map((n) => n.id),
  );

  const connectorIds = connectorNodeIds(state, nodes);
  const connectorNodes = nodes.filter((n) => connectorIds.includes(n.id));
  const announced = connectorNodes.flatMap((n) => n.availableRoutes ?? []);
  const approved = new Set(connectorNodes.flatMap((n) => n.approvedRoutes ?? []));

  const apps = Object.entries(state.apps)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, def]) => {
      const routes = hostRoutesIn(announced, def.approve);
      return {
        name,
        group: groupOf(def),
        domains: def.domains,
        approve: def.approve,
        announced: routes.length,
        approved: routes.filter((r) => approved.has(r)).length,
      };
    });

  const nodeName = (n: (typeof nodes)[number]) => n.givenName || n.name;
  return {
    canWrite,
    syncMessage: sync && "message" in sync && sync.status === "error" ? sync.message : null,
    approver: state.approver,
    connectors: state.connectors,
    agent: agentsFeature.state === "enabled",
    groups: state.groups.map((g) => ({
      name: g,
      apps: apps.filter((a) => a.group === g).map((a) => a.name),
      enabled: state.enabled[g] ?? [],
    })),
    apps,
    connectorNodes: connectorNodes.map((n) => ({
      id: n.id,
      name: nodeName(n),
      online: n.online,
      picked: state.connectorNodes.includes(n.id),
      advertising: advertising.has(n.id),
      routes: hostRoutesIn(
        n.availableRoutes ?? [],
        Object.values(state.apps).flatMap((a) => a.approve),
      ).length,
    })),
    nodes: nodes
      .map((n) => ({
        id: n.id,
        name: nodeName(n),
        user: n.user?.name ?? "",
        connector: connectorIds.includes(n.id),
        advertising: advertising.has(n.id),
      }))
      .sort((a, b) => a.name.localeCompare(b.name)),
    policy: { writable: policy.writable, ...analyzePolicy(policy.text) },
  };
}

function list(v: FormDataEntryValue | null): string[] {
  return String(v ?? "")
    .split(/[\s,]+/)
    .map((s) => s.trim().toLowerCase())
    .filter(Boolean);
}

const CIDR = /^[0-9a-f.:]+\/\d{1,3}$/;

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
        const group = String(form.get("group"));
        const node = String(form.get("node"));
        if (!s.groups.includes(group)) return;
        const set = new Set(s.enabled[group] ?? []);
        if (form.get("on") === "true") set.add(node);
        else set.delete(node);
        s.enabled[group] = [...set].sort();
        return;
      }
      case "save-app": {
        const name = String(form.get("name") ?? "")
          .trim()
          .toLowerCase();
        const group = String(form.get("group") ?? DEFAULT_GROUP);
        const domains = list(form.get("domains"));
        const approve = list(form.get("approve"));
        if (!APP_NAME.test(name)) error = "App name: lowercase letters, digits and dashes.";
        else if (domains.length === 0) error = "Add at least one domain.";
        else if (domains.some((d) => !DOMAIN.test(d)))
          error = `Invalid domain: ${domains.find((d) => !DOMAIN.test(d))}`;
        else if (approve.some((r) => !CIDR.test(r)))
          error = `Invalid range: ${approve.find((r) => !CIDR.test(r))}`;
        else
          s.apps[name] = {
            domains,
            approve,
            group: s.groups.includes(group) ? group : DEFAULT_GROUP,
          };
        return;
      }
      case "delete-app": {
        const name = String(form.get("name"));
        delete s.apps[name];
        return;
      }
      case "add-group": {
        const name = String(form.get("name") ?? "")
          .trim()
          .toLowerCase();
        if (!GROUP_NAME.test(name)) error = "Group name: lowercase letters, digits and dashes.";
        else if (!s.groups.includes(name)) s.groups.push(name);
        return;
      }
      case "delete-group": {
        const name = String(form.get("name"));
        if (name === DEFAULT_GROUP) return;
        s.groups = s.groups.filter((g) => g !== name);
        delete s.enabled[name]; // its apps move to default on normalize
        return;
      }
      case "settings": {
        const approver = String(form.get("approver") ?? "").trim();
        const connectors = String(form.get("connectors") ?? "").trim() || "*";
        if (!CONNECTORS.test(connectors)) {
          error = 'Connectors: "*" or a single tag like tag:connector.';
          return;
        }
        if (approver) s.approver = approver;
        s.connectors = connectors;
        return;
      }
      case "connector-node": {
        const node = String(form.get("node") ?? "");
        const set = new Set(s.connectorNodes);
        if (form.get("on") === "true" && node) set.add(node);
        else set.delete(node);
        s.connectorNodes = [...set].sort();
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

const field = cn(
  "w-full rounded-lg border px-3 py-2 font-mono text-sm",
  "border-mist-200 bg-white dark:border-mist-800 dark:bg-mist-900",
);

function GroupSwitch(props: { group: string; node: string; on: boolean; disabled: boolean }) {
  const fetcher = useFetcher();
  const on = fetcher.formData ? fetcher.formData.get("on") === "true" : props.on;
  return (
    <Switch
      checked={on}
      className="data-[checked]:bg-indigo-600 dark:data-[checked]:bg-indigo-500"
      disabled={props.disabled}
      label={`${props.group} for node ${props.node}`}
      onCheckedChange={(v) =>
        fetcher.submit(
          { intent: "toggle", group: props.group, node: props.node, on: String(v) },
          { method: "POST" },
        )
      }
    />
  );
}

function ConfirmButton(props: { label: string; disabled: boolean; onConfirm: () => void }) {
  const [armed, setArmed] = useState(false);
  return armed ? (
    <span className="flex gap-2">
      <Button onClick={props.onConfirm} variant="danger">
        Confirm
      </Button>
      <Button onClick={() => setArmed(false)}>Cancel</Button>
    </span>
  ) : (
    <Button disabled={props.disabled} onClick={() => setArmed(true)} variant="ghost">
      {props.label}
    </Button>
  );
}

type AppView = {
  name: string;
  group: string;
  domains: string[];
  approve: string[];
  announced: number;
  approved: number;
};

function AppForm(props: { app?: AppView; groups: string[]; disabled: boolean }) {
  const fetcher = useFetcher<typeof action>();
  return (
    <fetcher.Form className="flex flex-col gap-3" method="POST">
      <input name="intent" type="hidden" value="save-app" />
      {props.app ? (
        <input name="name" type="hidden" value={props.app.name} />
      ) : (
        <Input label="Name" name="name" placeholder="claude" required />
      )}
      <label className="flex flex-col gap-1 text-sm font-medium">
        Group
        <select className={field} defaultValue={props.app?.group ?? DEFAULT_GROUP} name="group">
          {props.groups.map((g) => (
            <option key={g} value={g}>
              {g}
            </option>
          ))}
        </select>
      </label>
      <label className="flex flex-col gap-1 text-sm font-medium">
        Domains — one per line; <Code>*.example.com</Code> covers the domain and all subdomains
        <textarea
          className={field}
          defaultValue={props.app?.domains.join("\n")}
          name="domains"
          rows={Math.max(3, (props.app?.domains.length ?? 0) + 1)}
        />
      </label>
      <label className="flex flex-col gap-1 text-sm font-medium">
        Auto-approve ranges — CIDRs the app's IPs fall in (routes the connector learns inside them
        are approved and handed to the group's devices)
        <textarea
          className={field}
          defaultValue={props.app?.approve.join("\n")}
          name="approve"
          rows={Math.max(2, (props.app?.approve.length ?? 0) + 1)}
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

export default function Page({ loaderData: d }: Route.ComponentProps) {
  const fetcher = useFetcher<typeof action>();
  const ro = !d.canWrite;
  const groupNames = d.groups.map((g) => g.name);
  const single = d.groups.length === 1;

  return (
    <div className="flex max-w-(--breakpoint-lg) flex-col gap-8">
      <div className="flex flex-col sm:w-2/3">
        <Title>App Connectors</Title>
        <Text>
          Send chosen apps out through a connector node, by domain. Switch a device on to route its
          app traffic through the connector; LAN and everything else work the same either way.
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
          App Connectors manages three marked sections of the policy: one in <Code>acls</Code>, one
          in <Code>nodeAttrs</Code> and one in <Code>autoApprovers.routes</Code>.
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
      {d.syncMessage && <Notice variant="error">{d.syncMessage}</Notice>}
      {d.connectors !== "*" && d.policy.parsed && !d.policy.tags.includes(d.connectors) && (
        <Notice title="Connector tag not declared" variant="warning">
          <Code>{d.connectors}</Code> is not in <Code>tagOwners</Code>; Headscale rejects
          app-connector entries that name an undeclared tag.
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
        <TableList>
          <TableList.Item className="px-4 text-sm font-medium text-mist-500">
            <span>Device</span>
            <span className="flex gap-8">
              {d.groups.map((g) => (
                <span className="w-24 text-right" key={g.name} title={g.apps.join(", ")}>
                  {single ? "Connector" : g.name}
                </span>
              ))}
            </span>
          </TableList.Item>
          {d.nodes.map((n) => (
            <TableList.Item className="px-4" key={n.id}>
              <span>
                {n.name} <span className="text-sm text-mist-500">{n.user}</span>
                {n.connector && <span className="ml-2 text-sm text-indigo-600">connector</span>}
              </span>
              <span className="flex gap-8">
                {d.groups.map((g) => (
                  <span className="flex w-24 justify-end" key={g.name}>
                    <GroupSwitch
                      disabled={ro}
                      group={g.name}
                      node={n.id}
                      on={g.enabled.includes(n.id)}
                    />
                  </span>
                ))}
              </span>
            </TableList.Item>
          ))}
        </TableList>
        <Text className="text-sm text-mist-500">
          {single
            ? `Routes ${d.apps.map((a) => a.name).join(", ") || "no apps yet"}.`
            : d.groups.map((g) => `${g.name}: ${g.apps.join(", ") || "empty"}`).join(" · ")}
        </Text>
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Apps</h2>
        <TableList>
          {d.apps.map((a) => (
            <TableList.Item className="block p-0" key={a.name}>
              <details className="group">
                <summary className="flex cursor-pointer items-center justify-between p-4">
                  <span>
                    <span className="font-mono font-semibold">{a.name}</span>
                    <span className="ml-3 text-sm text-mist-500">
                      {a.domains.slice(0, 3).join(", ")}
                      {a.domains.length > 3 ? ` +${a.domains.length - 3}` : ""}
                    </span>
                  </span>
                  <span className="text-sm text-mist-500">
                    {!single && `${a.group} · `}
                    {a.announced} route{a.announced === 1 ? "" : "s"} announced · {a.approved}{" "}
                    approved
                  </span>
                </summary>
                <div className="flex flex-col gap-3 px-4 pb-4">
                  <AppForm app={a} disabled={ro} groups={groupNames} />
                  <div>
                    <ConfirmButton
                      disabled={ro}
                      label={`Delete ${a.name}`}
                      onConfirm={() =>
                        fetcher.submit({ intent: "delete-app", name: a.name }, { method: "POST" })
                      }
                    />
                  </div>
                </div>
              </details>
            </TableList.Item>
          ))}
          <TableList.Item className="block p-0">
            <details>
              <summary className="cursor-pointer p-4 font-semibold">Add an app</summary>
              <div className="px-4 pb-4">
                <AppForm disabled={ro} groups={groupNames} />
              </div>
            </details>
          </TableList.Item>
        </TableList>
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Groups</h2>
        <Text className="text-sm text-mist-500">
          Devices are switched per group. Everything starts in <Code>default</Code>; add groups only
          if you want to switch some apps separately.
        </Text>
        <TableList>
          {d.groups.map((g) => (
            <TableList.Item className="px-4" key={g.name}>
              <span>
                <span className="font-mono">{g.name}</span>
                <span className="ml-3 text-sm text-mist-500">
                  {g.apps.join(", ") || "no apps"} · {g.enabled.length} device
                  {g.enabled.length === 1 ? "" : "s"} on
                </span>
              </span>
              {g.name !== DEFAULT_GROUP && (
                <ConfirmButton
                  disabled={ro}
                  label="Delete"
                  onConfirm={() =>
                    fetcher.submit({ intent: "delete-group", name: g.name }, { method: "POST" })
                  }
                />
              )}
            </TableList.Item>
          ))}
        </TableList>
        <fetcher.Form className="flex items-end gap-2 sm:w-2/3" method="POST">
          <input name="intent" type="hidden" value="add-group" />
          <Input label="New group" name="name" placeholder="streaming" />
          <Button disabled={ro} type="submit">
            Add
          </Button>
        </fetcher.Form>
      </section>

      <section className="flex flex-col gap-2">
        <h2 className="text-lg font-semibold">Connector</h2>
        <Text className="text-sm text-mist-500">
          Run <Code>tailscale set --advertise-connector</Code> on the connector. It receives the app
          config through <Code>nodeAttrs</Code>, learns the apps' IPs from DNS and announces them as
          routes; Headplane hands those routes to the switched-on devices.
        </Text>
        <TableList>
          {d.connectorNodes.length === 0 && (
            <TableList.Item className="px-4 text-sm text-mist-500">
              No connector node picked
              {d.connectors !== "*" && ` and no node tagged ${d.connectors}`}.
            </TableList.Item>
          )}
          {d.connectorNodes.map((n) => (
            <TableList.Item className="px-4" key={n.id}>
              <span>
                {n.name}
                <span className="ml-3 text-sm text-mist-500">
                  {n.online ? "online" : "offline"} · {n.routes} app route
                  {n.routes === 1 ? "" : "s"}
                  {n.advertising && " · advertises connector"}
                  {!n.picked && ` · via ${d.connectors}`}
                </span>
              </span>
              {n.picked && (
                <Button
                  disabled={ro}
                  onClick={() =>
                    fetcher.submit(
                      { intent: "connector-node", node: n.id, on: "false" },
                      { method: "POST" },
                    )
                  }
                  variant="ghost"
                >
                  Remove
                </Button>
              )}
            </TableList.Item>
          ))}
        </TableList>
        <fetcher.Form className="flex items-end gap-2 sm:w-2/3" method="POST">
          <input name="intent" type="hidden" value="connector-node" />
          <input name="on" type="hidden" value="true" />
          <label className="flex flex-1 flex-col gap-1 text-sm font-medium">
            Add connector node
            <select className={field} name="node">
              {d.nodes
                .filter((n) => !n.connector)
                .sort((a, b) => Number(b.advertising) - Number(a.advertising))
                .map((n) => (
                  <option key={n.id} value={n.id}>
                    {n.name}
                    {n.advertising ? " (advertises connector)" : ""}
                  </option>
                ))}
            </select>
          </label>
          <Button disabled={ro} type="submit">
            Add
          </Button>
        </fetcher.Form>
        {!d.agent && (
          <Text className="text-sm text-mist-500">
            Connector detection needs the Headplane agent (it reads node hostinfo); pick the node
            manually.
          </Text>
        )}
        <fetcher.Form className="flex flex-col gap-2 sm:w-2/3" method="POST">
          <input name="intent" type="hidden" value="settings" />
          <Input
            defaultValue={d.connectors}
            label='Connectors: "*" (any advertising connector) or a tag (e.g. tag:connector)'
            name="connectors"
          />
          <Input
            defaultValue={d.approver}
            label="Auto-approver (e.g. jack@ or tag:connector)"
            name="approver"
          />
          <div>
            <Button disabled={ro} type="submit">
              Save
            </Button>
          </div>
        </fetcher.Form>
        <Text className="text-sm text-mist-500">
          Devices switch themselves with <Code>POST api/appc/self</Code>{" "}
          <Code>{'{"on": true}'}</Code> from their tailnet IP.
        </Text>
      </section>
    </div>
  );
}
