// MARK: App Connectors — policy rendering
//
// The Headscale fork delivers Tailscale's native app-connector config
// through `nodeAttrs[].app["tailscale.com/app-connectors"]`. Targeted
// devices send the configured domains' DNS to the connector, whose
// tailscaled learns the IPs and advertises them as /32 and /128 subnet
// routes. This module renders three managed regions of the HuJSON policy:
//
//   - nodeAttrs: one entry per group that has apps and switched-on
//     devices. target = those devices' tailnet IPs plus the connector
//     node(s); app = one app-connector entry per app in the group.
//   - acls: one rule per group: src = the switched-on devices, dst = the
//     host routes the connector announces that fall inside the group's
//     apps' approve ranges. Headscale only puts a subnet route in a node's
//     netmap if an ACL lets the node reach it, so devices without the rule
//     never get the routes.
//   - autoApprovers.routes: each app's approve ranges -> the approver, so
//     the connector's host routes are approved as they appear.
//
// Each region lives between marker comments and is replaced wholesale on
// every sync; everything outside the markers is user-owned.
//
// Caveat (headscale 0.29.8 hscontrol/policy/v2/types.go): a wildcard "*"
// source includes every approved subnet route, so a user rule with
// `src: ["*"]` hands every app route to every device. `analyzePolicy`
// reports such rules.

export const ACL_BEGIN = "// appc:begin";
export const ACL_END = "// appc:end";
export const APPROVERS_BEGIN = "// appc:approvers:begin";
export const APPROVERS_END = "// appc:approvers:end";
export const NODEATTRS_BEGIN = "// appc:nodeattrs:begin";
export const NODEATTRS_END = "// appc:nodeattrs:end";

export const DEFAULT_GROUP = "default";
export const APP_CONNECTORS_ATTR = "tailscale.com/app-connectors";

export interface AppDefinition {
  domains: string[];
  approve: string[];
  /** Group the app belongs to; devices are switched per group. */
  group?: string;
}

export function groupOf(def: AppDefinition): string {
  return def.group || DEFAULT_GROUP;
}

export interface RenderInput {
  apps: Record<string, AppDefinition>;
  enabled: Record<string, string[]>; // group -> node ids
  nodeIps: Record<string, string[]>; // node id -> tailnet IPs
  /** Node ids of the connector(s); they are added to every nodeAttrs target. */
  connectorNodes: string[];
  /** The `connectors` value of each app entry: ["*"] or tags. */
  connectors: string[];
  /** Routes the connector node(s) announce (any prefixes; filtered here). */
  routes: string[];
  approver: string;
}

/** Strips comments and trailing commas from HuJSON so JSON.parse accepts it. */
export function hujsonToJson(text: string): string {
  let out = "";
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      while (j < text.length && text[j] !== '"') {
        j += text[j] === "\\" ? 2 : 1;
      }
      out += text.slice(i, j + 1);
      i = j + 1;
    } else if (c === "/" && text[i + 1] === "/") {
      while (i < text.length && text[i] !== "\n") i++;
    } else if (c === "/" && text[i + 1] === "*") {
      const end = text.indexOf("*/", i + 2);
      i = end === -1 ? text.length : end + 2;
    } else {
      out += c;
      i++;
    }
  }
  return out.replace(/,(\s*[}\]])/g, "$1");
}

// MARK: Addresses

function hostPrefix(ip: string): string {
  return ip.includes(":") ? `${ip}/128` : `${ip}/32`;
}

/** Parses an IPv4/IPv6 address to [bits, value]; null if invalid. */
export function parseIp(ip: string): [32 | 128, bigint] | null {
  if (!ip.includes(":")) {
    const parts = ip.split(".");
    if (parts.length !== 4) return null;
    let v = 0n;
    for (const p of parts) {
      if (!/^\d{1,3}$/.test(p) || Number(p) > 255) return null;
      v = (v << 8n) | BigInt(p);
    }
    return [32, v];
  }
  let text = ip.toLowerCase();
  // Embedded IPv4 tail (::ffff:1.2.3.4)
  const v4 = text.match(/^(.*:)(\d+\.\d+\.\d+\.\d+)$/);
  if (v4) {
    const p = parseIp(v4[2]);
    if (!p) return null;
    const n = p[1];
    text = `${v4[1]}${(n >> 16n).toString(16)}:${(n & 0xffffn).toString(16)}`;
  }
  const halves = text.split("::");
  if (halves.length > 2) return null;
  const head = halves[0] ? halves[0].split(":") : [];
  const tail = halves.length === 2 && halves[1] ? halves[1].split(":") : [];
  const missing = 8 - head.length - tail.length;
  if (halves.length === 1 ? missing !== 0 : missing < 1) return null;
  const groups = [...head, ...Array<string>(halves.length === 2 ? missing : 0).fill("0"), ...tail];
  let v = 0n;
  for (const g of groups) {
    if (!/^[0-9a-f]{1,4}$/.test(g)) return null;
    v = (v << 16n) | BigInt(`0x${g}`);
  }
  return [128, v];
}

export interface Prefix {
  bits: 32 | 128;
  addr: bigint;
  len: number;
}

export function parsePrefix(cidr: string): Prefix | null {
  const [ip, len, extra] = cidr.trim().split("/");
  if (extra !== undefined || len === undefined || !/^\d{1,3}$/.test(len)) return null;
  const p = parseIp(ip);
  if (!p || Number(len) > p[0]) return null;
  return { bits: p[0], addr: p[1], len: Number(len) };
}

/** Whether prefix `inner` lies entirely inside prefix `outer`. */
export function prefixContains(outer: Prefix, inner: Prefix): boolean {
  if (outer.bits !== inner.bits || inner.len < outer.len) return false;
  const shift = BigInt(outer.bits - outer.len);
  return outer.addr >> shift === inner.addr >> shift;
}

/** Host routes (/32, /128) among `routes` that fall inside any of `ranges`, sorted. */
export function hostRoutesIn(routes: string[], ranges: string[]): string[] {
  const parsed = ranges.map(parsePrefix).filter((p): p is Prefix => p !== null);
  const out = new Map<string, Prefix>();
  for (const r of routes) {
    const p = parsePrefix(r);
    if (!p || p.len !== p.bits) continue;
    if (parsed.some((range) => prefixContains(range, p))) out.set(r.trim(), p);
  }
  return [...out.entries()]
    .sort(([, a], [, b]) => a.bits - b.bits || (a.addr < b.addr ? -1 : a.addr > b.addr ? 1 : 0))
    .map(([r]) => r);
}

// MARK: Rendering

interface GroupView {
  name: string;
  apps: [string, AppDefinition][];
  src: string[];
}

/** Groups that have apps, with their switched-on devices' host prefixes. */
function groupViews(input: RenderInput): GroupView[] {
  const groups = new Map<string, [string, AppDefinition][]>();
  for (const [app, def] of Object.entries(input.apps).sort(([a], [b]) => a.localeCompare(b))) {
    const list = groups.get(groupOf(def)) ?? [];
    list.push([app, def]);
    groups.set(groupOf(def), list);
  }
  return [...groups.keys()].sort().map((name) => ({
    name,
    apps: groups.get(name)!,
    src: [
      ...new Set(
        (input.enabled[name] ?? []).flatMap((id) => input.nodeIps[id] ?? []).map(hostPrefix),
      ),
    ].sort(),
  }));
}

/** One ACL rule per group that has switched-on devices and announced routes in its ranges. */
export function renderAclRules(input: RenderInput): string[] {
  const rules: string[] = [];
  for (const g of groupViews(input)) {
    const dst = hostRoutesIn(
      input.routes,
      g.apps.flatMap(([, def]) => def.approve),
    ).map((r) => `${r}:*`);
    if (g.src.length === 0 || dst.length === 0) continue;
    rules.push(
      `{ "action": "accept", "src": ${JSON.stringify(g.src)}, "dst": ${JSON.stringify(dst)} }, // group ${g.name}`,
    );
  }
  return rules;
}

/** One nodeAttrs entry per group that has apps and switched-on devices. */
export function renderNodeAttrs(input: RenderInput): string[] {
  const connectorIps = input.connectorNodes
    .flatMap((id) => input.nodeIps[id] ?? [])
    .map(hostPrefix);
  const lines: string[] = [];
  for (const g of groupViews(input)) {
    if (g.src.length === 0) continue;
    const target = [...new Set([...g.src, ...connectorIps])].sort();
    lines.push(
      `{ // group ${g.name}`,
      `  "target": ${JSON.stringify(target)},`,
      `  "app": {`,
      `    ${JSON.stringify(APP_CONNECTORS_ATTR)}: [`,
      ...g.apps.map(
        ([name, def]) =>
          `      { "name": ${JSON.stringify(name)}, "connectors": ${JSON.stringify(input.connectors)}, "domains": ${JSON.stringify(def.domains)} },`,
      ),
      "    ],",
      "  },",
      "},",
    );
  }
  return lines;
}

export function renderApprovers(input: RenderInput): string[] {
  const ranges = new Set<string>();
  for (const def of Object.values(input.apps)) {
    for (const r of def.approve) ranges.add(r.trim());
  }
  return [...ranges]
    .filter(Boolean)
    .sort()
    .map((r) => `${JSON.stringify(r)}: ${JSON.stringify([input.approver])},`);
}

// MARK: Markers

/** Replaces the lines between two marker comments. Returns null if a marker is missing. */
export function spliceSection(
  text: string,
  begin: string,
  end: string,
  body: string[],
): string | null {
  const lines = text.split("\n");
  const b = lines.findIndex((l) => l.trim().startsWith(begin));
  const e = lines.findIndex((l, idx) => idx > b && l.trim().startsWith(end));
  if (b === -1 || e === -1) {
    return null;
  }
  const indent = lines[b].match(/^\s*/)?.[0] ?? "";
  return [...lines.slice(0, b + 1), ...body.map((l) => indent + l), ...lines.slice(e)].join("\n");
}

export function hasMarkers(text: string): boolean {
  return [ACL_BEGIN, ACL_END, APPROVERS_BEGIN, APPROVERS_END, NODEATTRS_BEGIN, NODEATTRS_END].every(
    (m) => text.includes(m),
  );
}

/** Inserts a top-level `"key": <open> begin end <close>,` right after the policy's first `{`. */
function insertTopLevel(
  text: string,
  key: string,
  open: string,
  inner: string[],
  close: string,
): string | null {
  const at = text.indexOf("{") + 1;
  if (at === 0) return null;
  const body = inner.map((l) => `\n    ${l}`).join("");
  return `${text.slice(0, at)}\n  "${key}": ${open}${body}\n  ${close},${text.slice(at)}`;
}

/**
 * Inserts empty marker sections into a policy that lacks them:
 * right after `"acls": [`, inside `"autoApprovers": { "routes": {`
 * (creating autoApprovers if absent) and right after `"nodeAttrs": [`
 * (creating nodeAttrs if absent). Returns null if a section cannot be placed.
 */
export function insertMarkers(text: string): string | null {
  let out = text;
  if (!out.includes(ACL_BEGIN)) {
    const m = out.match(/^([ \t]*)"acls"\s*:\s*\[[ \t]*$/m);
    if (!m || m.index === undefined) return null;
    const at = m.index + m[0].length;
    const ind = `${m[1]}  `;
    out = `${out.slice(0, at)}\n${ind}${ACL_BEGIN} (managed by Headplane App Connectors)\n${ind}${ACL_END}${out.slice(at)}`;
  }
  if (!out.includes(APPROVERS_BEGIN)) {
    const routes = out.match(/"autoApprovers"\s*:\s*\{[\s\S]*?"routes"\s*:\s*\{[ \t]*$/m);
    if (routes && routes.index !== undefined) {
      const at = routes.index + routes[0].length;
      const lineStart = out.lastIndexOf("\n", at - 1) + 1;
      const ind = `${out.slice(lineStart).match(/^\s*/)?.[0] ?? ""}  `;
      out = `${out.slice(0, at)}\n${ind}${APPROVERS_BEGIN}\n${ind}${APPROVERS_END}${out.slice(at)}`;
    } else if (!/"autoApprovers"/.test(out)) {
      const next = insertTopLevel(
        out,
        "autoApprovers",
        "{",
        ['"routes": {', `  ${APPROVERS_BEGIN}`, `  ${APPROVERS_END}`, "},"],
        "}",
      );
      if (next === null) return null;
      out = next;
    } else {
      return null; // autoApprovers without a multi-line routes block: let the user add markers
    }
  }
  if (!out.includes(NODEATTRS_BEGIN)) {
    const m = out.match(/^([ \t]*)"nodeAttrs"\s*:\s*\[[ \t]*$/m);
    const empty = out.match(/^([ \t]*)"nodeAttrs"\s*:\s*\[\s*\]/m);
    if (m && m.index !== undefined) {
      const at = m.index + m[0].length;
      const ind = `${m[1]}  `;
      out = `${out.slice(0, at)}\n${ind}${NODEATTRS_BEGIN}\n${ind}${NODEATTRS_END}${out.slice(at)}`;
    } else if (empty && empty.index !== undefined) {
      const ind = empty[1];
      out = `${out.slice(0, empty.index)}${ind}"nodeAttrs": [\n${ind}  ${NODEATTRS_BEGIN}\n${ind}  ${NODEATTRS_END}\n${ind}]${out.slice(empty.index + empty[0].length)}`;
    } else if (!/"nodeAttrs"/.test(out)) {
      const next = insertTopLevel(out, "nodeAttrs", "[", [NODEATTRS_BEGIN, NODEATTRS_END], "]");
      if (next === null) return null;
      out = next;
    } else {
      return null; // nodeAttrs on one line with content: let the user add markers
    }
  }
  return out;
}

export function renderPolicy(text: string, input: RenderInput): string | null {
  const withAcls = spliceSection(text, ACL_BEGIN, ACL_END, renderAclRules(input));
  if (withAcls === null) return null;
  const withAttrs = spliceSection(withAcls, NODEATTRS_BEGIN, NODEATTRS_END, renderNodeAttrs(input));
  if (withAttrs === null) return null;
  return spliceSection(withAttrs, APPROVERS_BEGIN, APPROVERS_END, renderApprovers(input));
}

// MARK: Analysis

export interface PolicyAnalysis {
  parsed: boolean;
  markers: boolean;
  /** Indexes (1-based) of user ACL rules whose source is "*". */
  wildcardSourceRules: number[];
  /** Tags declared in tagOwners. */
  tags: string[];
}

export function analyzePolicy(text: string): PolicyAnalysis {
  const result: PolicyAnalysis = {
    parsed: false,
    markers: hasMarkers(text),
    wildcardSourceRules: [],
    tags: [],
  };
  if (!text.trim()) return result;
  try {
    const policy = JSON.parse(hujsonToJson(text)) as {
      acls?: { src?: string[] }[];
      tagOwners?: Record<string, unknown>;
    };
    result.parsed = true;
    (policy.acls ?? []).forEach((rule, idx) => {
      if (rule.src?.includes("*")) result.wildcardSourceRules.push(idx + 1);
    });
    result.tags = Object.keys(policy.tagOwners ?? {});
  } catch {
    // leave parsed=false
  }
  return result;
}
