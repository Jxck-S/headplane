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
import { DEFAULT_GROUP, groupOf } from "~/server/appc/policy";
import { analyzePolicy, initializeMarkers, readPolicy, syncPolicy } from "~/server/appc/service";
import { APP_NAME, DOMAIN, GROUP_NAME, normalizeGroups, pruneLearned } from "~/server/appc/store";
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

  const apps = Object.entries(view.apps)
    .sort(([a], [b]) => a.localeCompare(b))
    .map(([name, def]) => ({
      name,
      group: groupOf(def),
      domains: def.domains,
      approve: def.approve,
      learned: Object.keys(view.learned[name] ?? {}).length,
    }));

  return {
    canWrite,
    token: canWrite ? state.token : null,
    approver: state.approver,
    expireDays: state.expireDays,
    lastReport: state.lastReport,
    groups: view.groups.map((g) => ({
      name: g,
      apps: apps.filter((a) => a.group === g).map((a) => a.name),
      enabled: view.enabled[g] ?? [],
    })),
    apps,
    nodes: nodes
      .map((n) => ({ id: n.id, name: n.givenName || n.name, user: n.user?.name ?? "" }))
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
    normalizeGroups(s);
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
        delete s.learned[name];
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
        delete s.enabled[name];
        normalizeGroups(s); // its apps move to default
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
  learned: number;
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
        Auto-approve ranges — CIDRs the learned IPs fall in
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
                    {a.learned} IP{a.learned === 1 ? "" : "s"}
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
        <fetcher.Form className="flex flex-col gap-2 sm:w-2/3" method="POST">
          <input name="intent" type="hidden" value="settings" />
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
            <Code>Authorization: Bearer &lt;token&gt;</Code>. Devices switch themselves with{" "}
            <Code>POST api/appc/self</Code> <Code>{'{"on": true}'}</Code> from their tailnet IP.
          </Text>
        )}
      </section>
    </div>
  );
}
