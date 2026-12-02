// MARK: App Connectors — policy rendering
//
// Headscale (as of 0.29) cannot deliver Tailscale's app-connector config
// (`nodeAttrs` has no `app` field). Instead, a connector node (e.g. a
// pfSense box) learns the IPs of configured domains from tailnet DNS and
// advertises them as /32 and /128 subnet routes. This module renders the
// policy pieces that make that work per device:
//
//   - one ACL rule per group: src = the tailnet IPs of devices that have
//     the group switched on, dst = the learned IPs of every app in it. Headscale only puts a subnet route in a
//     node's netmap if an ACL lets that node reach it (ReduceRoutes /
//     CanAccessRoute), so devices without the rule never get the routes.
//   - autoApprovers.routes entries for each app's address ranges, so the
//     connector's /32s are approved as they appear.
//
// Both live between marker comments in the HuJSON policy and are replaced
// wholesale on every sync; everything outside the markers is user-owned.
//
// Caveat (headscale 0.29.8 hscontrol/policy/v2/types.go): a wildcard "*"
// source includes every approved subnet route, so a user rule with
// `src: ["*"]` hands every app route to every device. `analyzePolicy`
// reports such rules.

export const ACL_BEGIN = "// appc:begin";
export const ACL_END = "// appc:end";
export const APPROVERS_BEGIN = "// appc:approvers:begin";
export const APPROVERS_END = "// appc:approvers:end";

export const DEFAULT_GROUP = "default";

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
  learned: Record<string, Record<string, number>>; // app -> ip -> last seen (unix s)
  nodeIps: Record<string, string[]>; // node id -> tailnet IPs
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

function hostPrefix(ip: string): string {
  return ip.includes(":") ? `${ip}/128` : `${ip}/32`;
}

function sortIps(ips: string[]): string[] {
  return [...ips].sort((a, b) => {
    const va = a.includes(":") ? 6 : 4;
    const vb = b.includes(":") ? 6 : 4;
    return va !== vb ? va - vb : a.localeCompare(b, undefined, { numeric: true });
  });
}

/** One ACL rule per group that has both enabled devices and learned IPs. */
export function renderAclRules(input: RenderInput): string[] {
  const groups = new Map<string, Set<string>>();
  for (const [app, def] of Object.entries(input.apps)) {
    const ips = groups.get(groupOf(def)) ?? new Set<string>();
    for (const ip of Object.keys(input.learned[app] ?? {})) ips.add(ip);
    groups.set(groupOf(def), ips);
  }
  const rules: string[] = [];
  for (const group of [...groups.keys()].sort()) {
    const src = (input.enabled[group] ?? [])
      .flatMap((id) => input.nodeIps[id] ?? [])
      .map(hostPrefix);
    const dst = sortIps([...groups.get(group)!]).map((ip) => `${hostPrefix(ip)}:*`);
    if (src.length === 0 || dst.length === 0) {
      continue;
    }
    rules.push(
      `{ "action": "accept", "src": ${JSON.stringify([...new Set(src)].sort())}, "dst": ${JSON.stringify(dst)} }, // group ${group}`,
    );
  }
  return rules;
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
  return [ACL_BEGIN, ACL_END, APPROVERS_BEGIN, APPROVERS_END].every((m) => text.includes(m));
}

/**
 * Inserts empty marker sections into a policy that has none:
 * right after `"acls": [` and inside `"autoApprovers": { "routes": {`
 * (creating autoApprovers if absent). Returns null if `acls` is missing.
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
      const at = out.indexOf("{") + 1;
      if (at === 0) return null;
      out = `${out.slice(0, at)}\n  "autoApprovers": {\n    "routes": {\n      ${APPROVERS_BEGIN}\n      ${APPROVERS_END}\n    },\n  },${out.slice(at)}`;
    } else {
      return null; // autoApprovers without a multi-line routes block: let the user add markers
    }
  }
  return out;
}

export function renderPolicy(text: string, input: RenderInput): string | null {
  const withAcls = spliceSection(text, ACL_BEGIN, ACL_END, renderAclRules(input));
  if (withAcls === null) return null;
  return spliceSection(withAcls, APPROVERS_BEGIN, APPROVERS_END, renderApprovers(input));
}

export interface PolicyAnalysis {
  parsed: boolean;
  markers: boolean;
  /** Indexes (1-based) of user ACL rules whose source is "*". */
  wildcardSourceRules: number[];
}

export function analyzePolicy(text: string): PolicyAnalysis {
  const result: PolicyAnalysis = {
    parsed: false,
    markers: hasMarkers(text),
    wildcardSourceRules: [],
  };
  if (!text.trim()) return result;
  try {
    const policy = JSON.parse(hujsonToJson(text)) as { acls?: { src?: string[] }[] };
    result.parsed = true;
    (policy.acls ?? []).forEach((rule, idx) => {
      if (rule.src?.includes("*")) result.wildcardSourceRules.push(idx + 1);
    });
  } catch {
    // leave parsed=false
  }
  return result;
}
