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
//     host routes (/32, /128) the connector announces. Those are exactly
//     the addresses its apps' domains resolved to, so no IP ranges are
//     configured anywhere. Headscale only puts a subnet route in a node's
//     netmap if an ACL lets the node reach it, so devices without the rule
//     never get the routes.
//   - autoApprovers.routes: 0.0.0.0/0 and ::/0 -> the approver, as in
//     Tailscale's app connector setup, so whatever the connector learns is
//     approved as it appears. Headscale never lets a /0 auto-approver
//     approve an exit route.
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

/** Every route; the connector decides which addresses it learns. */
export const ALL_ROUTES = ["0.0.0.0/0", "::/0"];

export interface AppDefinition {
  domains: string[];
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

/** One ACL rule per group that has switched-on devices, once the connector announces routes. */
export function renderAclRules(input: RenderInput): string[] {
  const rules: string[] = [];
  for (const g of groupViews(input)) {
    const dst = hostRoutesIn(input.routes, ALL_ROUTES).map((r) => `${r}:*`);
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
  if (!input.approver || Object.keys(input.apps).length === 0) return [];
  return ALL_ROUTES.map((r) => `${JSON.stringify(r)}: ${JSON.stringify([input.approver])},`);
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

/**
 * Finds the opening bracket of the value at `path` (object keys from the
 * root, e.g. ["autoApprovers", "routes"]; [] is the root object) by scanning
 * the HuJSON text, skipping strings and comments. Returns its index or -1.
 */
export function findValueOpen(text: string, path: string[]): number {
  const keys: (string | undefined)[] = [];
  const types: string[] = [];
  let candidate: string | undefined;
  let pending: string | undefined;
  let i = 0;
  while (i < text.length) {
    const c = text[i];
    if (c === '"') {
      let j = i + 1;
      let str = "";
      while (j < text.length && text[j] !== '"') {
        if (text[j] === "\\") {
          str += text[j + 1] ?? "";
          j += 2;
        } else {
          str += text[j];
          j++;
        }
      }
      candidate = types.at(-1) === "{" ? str : undefined;
      i = j + 1;
      continue;
    }
    if (c === "/" && text[i + 1] === "/") {
      const nl = text.indexOf("\n", i);
      i = nl === -1 ? text.length : nl;
      continue;
    }
    if (c === "/" && text[i + 1] === "*") {
      const close = text.indexOf("*/", i + 2);
      i = close === -1 ? text.length : close + 2;
      continue;
    }
    if (c === ":") {
      pending = candidate;
      candidate = undefined;
    } else if (c === "{" || c === "[") {
      keys.push(types.length === 0 ? undefined : pending);
      types.push(c);
      pending = undefined;
      candidate = undefined;
      const at = keys.slice(1);
      const isRoot = types.length === 1;
      if (
        isRoot
          ? path.length === 0 && c === "{"
          : at.length === path.length && at.every((k, idx) => k === path[idx])
      ) {
        return i;
      }
    } else if (c === "}" || c === "]") {
      keys.pop();
      types.pop();
      pending = undefined;
      candidate = undefined;
    } else if (c === ",") {
      pending = undefined;
      candidate = undefined;
    }
    i++;
  }
  return -1;
}

function lineIndent(text: string, at: number): string {
  const lineStart = text.lastIndexOf("\n", at - 1) + 1;
  return text.slice(lineStart).match(/^[ \t]*/)?.[0] ?? "";
}

/**
 * Inserts `lines` (one per line) right after the bracket at `at`, indented
 * one level below the line holding it. Content that followed the bracket on
 * the same line moves to its own line, so the section's lines stay whole.
 */
function insertAfterOpen(text: string, at: number, lines: string[]): string {
  const base = lineIndent(text, at);
  const ind = `${base}  `;
  const after = at + 1;
  const eol = text.indexOf("\n", after);
  const rest = text.slice(after, eol === -1 ? text.length : eol);
  const trimmed = rest.trim();
  let tail = "";
  if (trimmed !== "" && !trimmed.startsWith("//")) {
    tail = /^[}\]]/.test(trimmed) ? `\n${base}` : `\n${ind}`;
  }
  const body = lines.map((l) => `\n${ind}${l}`).join("");
  const restStart = tail ? after + (rest.length - rest.trimStart().length) : after;
  return `${text.slice(0, after)}${body}${tail}${text.slice(restStart)}`;
}

/**
 * Inserts empty marker sections into a policy that lacks them: at the start
 * of `acls`, `nodeAttrs` and `autoApprovers.routes`, creating any of them
 * that is absent. Works whatever the formatting (one-line blocks, entries on
 * the bracket's line). Returns null only if the text has no root object.
 */
export function insertMarkers(text: string): string | null {
  let out = text;
  if (findValueOpen(out, []) === -1) return null;

  const ensure = (
    path: string[],
    open: "[" | "{",
    begin: string,
    end: string,
    present = begin,
  ): boolean => {
    if (out.includes(present)) return true;
    const at = findValueOpen(out, path);
    if (at !== -1) {
      if (out[at] !== open) return false;
      out = insertAfterOpen(out, at, [begin, end]);
      return true;
    }
    const parentAt = findValueOpen(out, path.slice(0, -1));
    if (parentAt === -1 || out[parentAt] !== "{") return false;
    const close = open === "[" ? "]" : "}";
    out = insertAfterOpen(out, parentAt, [
      `"${path.at(-1)}": ${open}`,
      `  ${begin}`,
      `  ${end}`,
      `${close},`,
    ]);
    return true;
  };

  if (
    !ensure(["acls"], "[", `${ACL_BEGIN} (managed by Headplane App Connectors)`, ACL_END, ACL_BEGIN)
  ) {
    return null;
  }
  if (!out.includes(APPROVERS_BEGIN) && findValueOpen(out, ["autoApprovers"]) === -1) {
    const rootAt = findValueOpen(out, []);
    out = insertAfterOpen(out, rootAt, ['"autoApprovers": {', "},"]);
  }
  if (!ensure(["autoApprovers", "routes"], "{", APPROVERS_BEGIN, APPROVERS_END)) return null;
  if (!ensure(["nodeAttrs"], "[", NODEATTRS_BEGIN, NODEATTRS_END)) return null;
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
