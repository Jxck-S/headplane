import { describe, expect, test } from "vitest";

import {
  analyzePolicy,
  hasMarkers,
  hostRoutesIn,
  hujsonToJson,
  insertMarkers,
  NODEATTRS_BEGIN,
  ACL_BEGIN,
  parsePrefix,
  prefixContains,
  renderApprovers,
  renderPolicy,
  type RenderInput,
} from "~/server/appc/policy";

const base = `{
  // comment with "quotes" and a * star
  "acls": [
    { "action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:member:*"] },
  ],
  "autoApprovers": {
    "routes": {
      "10.0.0.0/8": ["jack@"],
    },
  },
}
`;

const input: RenderInput = {
  apps: {
    claude: { domains: ["*.claude.ai"] },
    copilot: { domains: ["copilot.com"] },
    gemini: { domains: ["gemini.google.com"], group: "other" },
  },
  enabled: { default: ["1"], other: [] },
  nodeIps: {
    "1": ["100.64.0.1", "fd7a:115c:a1e0::1"],
    "2": ["100.64.0.2"],
    "9": ["100.64.0.9", "fd7a:115c:a1e0::9"],
  },
  connectorNodes: ["9"],
  connectors: ["*"],
  routes: [
    "192.168.1.0/24", // connector's base subnet route
    "0.0.0.0/0", // exit node
    "::/0",
    "160.79.104.10/32",
    "2607:6bc0::10/128",
    "150.171.110.180/32",
    "142.251.150.2/32",
    "8.8.8.8/32",
  ],
  approver: "jack@",
};

describe("hujsonToJson", () => {
  test("strips comments and trailing commas but keeps strings", () => {
    const parsed = JSON.parse(hujsonToJson(`{"a": "x // not a comment", /* c */ "b": [1,2,],}`));
    expect(parsed).toEqual({ a: "x // not a comment", b: [1, 2] });
  });
});

describe("markers", () => {
  test("insertMarkers adds both sections into an existing policy", () => {
    const out = insertMarkers(base)!;
    expect(hasMarkers(out)).toBe(true);
    expect(JSON.parse(hujsonToJson(out)).acls).toHaveLength(1);
    expect(insertMarkers(out)).toBe(out);
  });

  test("insertMarkers creates autoApprovers and nodeAttrs when absent", () => {
    const out = insertMarkers(
      `{\n  "acls": [\n    { "action": "accept", "src": ["a@"], "dst": ["a@:*"] },\n  ],\n}\n`,
    )!;
    expect(hasMarkers(out)).toBe(true);
    const p = JSON.parse(hujsonToJson(out));
    expect(p.autoApprovers).toEqual({ routes: {} });
    expect(p.nodeAttrs).toEqual([]);
    expect(insertMarkers(out)).toBe(out);
  });

  test("insertMarkers uses an existing nodeAttrs block and keeps its entries", () => {
    const withAttrs = base.replace(
      '"autoApprovers"',
      '"nodeAttrs": [\n    { "target": ["*"], "attr": ["funnel"] },\n  ],\n  "autoApprovers"',
    );
    const out = insertMarkers(withAttrs)!;
    expect(hasMarkers(out)).toBe(true);
    expect(out.match(/"nodeAttrs"/g)).toHaveLength(1);
    expect(JSON.parse(hujsonToJson(out)).nodeAttrs).toEqual([{ target: ["*"], attr: ["funnel"] }]);
  });

  test("insertMarkers expands an empty inline nodeAttrs", () => {
    const out = insertMarkers(
      base.replace('"autoApprovers"', '"nodeAttrs": [],\n  "autoApprovers"'),
    )!;
    expect(out).toContain(NODEATTRS_BEGIN);
    expect(JSON.parse(hujsonToJson(out)).nodeAttrs).toEqual([]);
  });

  test("insertMarkers adds nodeattrs markers to a policy with only the old markers", () => {
    const legacy = base
      .replace('"acls": [', '"acls": [\n    // appc:begin\n    // appc:end')
      .replace(
        '"routes": {',
        '"routes": {\n      // appc:approvers:begin\n      // appc:approvers:end',
      );
    const out = insertMarkers(legacy)!;
    expect(hasMarkers(out)).toBe(true);
    expect(out.match(/appc:begin/g)).toHaveLength(1);
  });

  // Each policy must take markers, keep its own rules and render to valid
  // JSON with the managed sections filled in.
  const prepares = (policy: string) => {
    const out = insertMarkers(policy);
    expect(out).not.toBeNull();
    expect(hasMarkers(out!)).toBe(true);
    expect(insertMarkers(out!)).toBe(out);
    const p = JSON.parse(hujsonToJson(renderPolicy(out!, input)!));
    expect(p.nodeAttrs.some((a: { app?: unknown }) => a.app)).toBe(true);
    expect(p.autoApprovers.routes["0.0.0.0/0"]).toEqual(["jack@"]);
    return p;
  };

  test("insertMarkers handles a one-line empty routes block", () => {
    const p = prepares(`{
  "acls": [
    {"action": "accept", "src": ["autogroup:member"], "dst": ["autogroup:self:*"]}
  ],
  "autoApprovers": {"routes": {}}
}
`);
    expect(p.acls.at(-1)).toEqual({
      action: "accept",
      src: ["autogroup:member"],
      dst: ["autogroup:self:*"],
    });
  });

  test("insertMarkers handles one-line acls and routes with entries", () => {
    const p = prepares(
      `{"acls": [{"action": "accept", "src": ["a@"], "dst": ["a@:*"]}], "autoApprovers": {"routes": {"10.0.0.0/8": ["jack@"]}, "exitNode": ["jack@"]}, "nodeAttrs": [{"target": ["*"], "attr": ["funnel"]}]}`,
    );
    expect(p.autoApprovers.routes["10.0.0.0/8"]).toEqual(["jack@"]);
    expect(p.autoApprovers.exitNode).toEqual(["jack@"]);
    expect(p.nodeAttrs).toContainEqual({ target: ["*"], attr: ["funnel"] });
    expect(p.acls).toContainEqual({ action: "accept", src: ["a@"], dst: ["a@:*"] });
  });

  test("insertMarkers adds routes to autoApprovers that has none", () => {
    const p = prepares(`{
  "acls": [
  ],
  "autoApprovers": {
    "exitNode": ["jack@"],
  },
}
`);
    expect(p.autoApprovers.exitNode).toEqual(["jack@"]);
  });

  test("insertMarkers ignores look-alikes in comments and strings", () => {
    const out = insertMarkers(`{
  // "acls": [ is not here, nor "nodeAttrs": [
  "groups": {"group:x": ["x \\" acls\\": [ y"]},
  "acls": [
    {"action": "accept", "src": ["*"], "dst": ["*:*"]},
  ],
}
`)!;
    expect(out.indexOf(ACL_BEGIN)).toBeGreaterThan(out.indexOf('"acls": ['));
    expect(out).toContain('\n  // "acls": [ is not here, nor "nodeAttrs": [\n');
    prepares(out);
  });

  test("insertMarkers creates acls when absent and refuses non-objects", () => {
    prepares(`{}`);
    expect(insertMarkers("")).toBeNull();
    expect(insertMarkers("[]")).toBeNull();
  });
});

describe("prefixes", () => {
  test("parse and containment for IPv4 and IPv6", () => {
    expect(prefixContains(parsePrefix("10.0.0.0/8")!, parsePrefix("10.1.2.3/32")!)).toBe(true);
    expect(prefixContains(parsePrefix("10.0.0.0/8")!, parsePrefix("11.0.0.1/32")!)).toBe(false);
    expect(prefixContains(parsePrefix("2607:6bc0::/32")!, parsePrefix("2607:6bc0:1::5/128")!)).toBe(
      true,
    );
    expect(prefixContains(parsePrefix("2607:6bc0::/32")!, parsePrefix("10.0.0.1/32")!)).toBe(false);
    expect(parsePrefix("::ffff:1.2.3.4/128")).not.toBeNull();
    expect(parsePrefix("1.2.3.4")).toBeNull();
    expect(parsePrefix("1.2.3.256/32")).toBeNull();
    expect(parsePrefix("1::2::3/128")).toBeNull();
  });

  test("hostRoutesIn keeps only host routes inside the ranges", () => {
    expect(hostRoutesIn(input.routes, ["0.0.0.0/0", "::/0"])).toEqual([
      "8.8.8.8/32",
      "142.251.150.2/32",
      "150.171.110.180/32",
      "160.79.104.10/32",
      "2607:6bc0::10/128",
    ]);
  });
});

describe("renderPolicy", () => {
  const rendered = () => JSON.parse(hujsonToJson(renderPolicy(insertMarkers(base)!, input)!));

  test("renders one ACL rule per group with every host route the connector learned", () => {
    const p = rendered();
    expect(p.acls).toHaveLength(2);
    expect(p.acls[0]).toEqual({
      action: "accept",
      src: ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
      dst: [
        "8.8.8.8/32:*",
        "142.251.150.2/32:*",
        "150.171.110.180/32:*",
        "160.79.104.10/32:*",
        "2607:6bc0::10/128:*",
      ],
    });
    // group "other" (gemini) has no enabled devices -> no rule. Approval is
    // not per app: whatever the connector learns is approved, as in Tailscale.
    expect(p.autoApprovers.routes).toEqual({
      "10.0.0.0/8": ["jack@"],
      "0.0.0.0/0": ["jack@"],
      "::/0": ["jack@"],
    });
  });

  test("renders a nodeAttrs entry per group with devices and connectors", () => {
    const p = rendered();
    expect(p.nodeAttrs).toEqual([
      {
        target: [
          "100.64.0.1/32",
          "100.64.0.9/32",
          "fd7a:115c:a1e0::1/128",
          "fd7a:115c:a1e0::9/128",
        ],
        app: {
          "tailscale.com/app-connectors": [
            { name: "claude", connectors: ["*"], domains: ["*.claude.ai"] },
            { name: "copilot", connectors: ["*"], domains: ["copilot.com"] },
          ],
        },
      },
    ]);
  });

  test("every group with switched-on devices gets the learned routes", () => {
    const both: RenderInput = {
      ...input,
      enabled: { default: ["1"], other: ["2"] },
      connectors: ["tag:connector"],
    };
    const p = JSON.parse(hujsonToJson(renderPolicy(insertMarkers(base)!, both)!));
    expect(p.acls).toHaveLength(3);
    expect(p.acls[1]).toEqual({
      action: "accept",
      src: ["100.64.0.2/32"],
      dst: [
        "8.8.8.8/32:*",
        "142.251.150.2/32:*",
        "150.171.110.180/32:*",
        "160.79.104.10/32:*",
        "2607:6bc0::10/128:*",
      ],
    });
    expect(p.nodeAttrs).toHaveLength(2);
    expect(p.nodeAttrs[1].target).toEqual([
      "100.64.0.2/32",
      "100.64.0.9/32",
      "fd7a:115c:a1e0::9/128",
    ]);
    expect(p.nodeAttrs[1].app["tailscale.com/app-connectors"]).toEqual([
      {
        name: "gemini",
        connectors: ["tag:connector"],
        domains: ["gemini.google.com"],
      },
    ]);
  });

  test("skips the ACL rule when the connector has learned no host routes", () => {
    const p = JSON.parse(
      hujsonToJson(renderPolicy(insertMarkers(base)!, { ...input, routes: ["192.168.1.0/24"] })!),
    );
    expect(p.acls).toHaveLength(1);
    expect(p.nodeAttrs).toHaveLength(1);
  });

  test("is idempotent and fully replaces the managed sections", () => {
    const once = renderPolicy(insertMarkers(base)!, input)!;
    expect(renderPolicy(once, input)).toBe(once);
    const off = renderPolicy(once, { ...input, enabled: {} })!;
    const p = JSON.parse(hujsonToJson(off));
    expect(p.acls).toHaveLength(1);
    expect(p.nodeAttrs).toEqual([]);
    expect(renderPolicy(off, input)).toBe(once);
  });

  test("returns null without markers", () => {
    expect(renderPolicy(base, input)).toBeNull();
  });
});

describe("analyzePolicy", () => {
  test("flags wildcard sources", () => {
    const a = analyzePolicy(`{"acls": [{"action":"accept","src":["*"],"dst":["*:*"]}]}`);
    expect(a).toMatchObject({ parsed: true, markers: false, wildcardSourceRules: [1], tags: [] });
  });

  test("lists tagOwners", () => {
    const a = analyzePolicy(`{"tagOwners": {"tag:connector": ["jack@"]}, "acls": []}`);
    expect(a.tags).toEqual(["tag:connector"]);
  });
});

describe("renderApprovers", () => {
  test("approves every route for the approver, and nothing without one", () => {
    expect(renderApprovers(input)).toEqual(['"0.0.0.0/0": ["jack@"],', '"::/0": ["jack@"],']);
    expect(renderApprovers({ ...input, approver: "" })).toEqual([]);
    expect(renderApprovers({ ...input, apps: {} })).toEqual([]);
  });
});
