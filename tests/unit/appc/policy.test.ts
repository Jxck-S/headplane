import { describe, expect, test } from "vitest";

import {
  analyzePolicy,
  hasMarkers,
  hujsonToJson,
  insertMarkers,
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
    claude: { domains: ["*.claude.ai"], approve: ["160.79.104.0/21", "2607:6bc0::/32"] },
    copilot: { domains: ["copilot.com"], approve: ["150.171.0.0/16"] },
    gemini: { domains: ["gemini.google.com"], approve: ["142.250.0.0/15"], group: "other" },
  },
  enabled: { default: ["1"], other: [] },
  learned: {
    claude: { "160.79.104.10": 1, "2607:6bc0::10": 1 },
    copilot: { "150.171.110.180": 1 },
    gemini: { "142.251.150.2": 1 },
  },
  nodeIps: { "1": ["100.64.0.1", "fd7a:115c:a1e0::1"], "2": ["100.64.0.2"] },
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

  test("insertMarkers creates autoApprovers when absent", () => {
    const out = insertMarkers(
      `{\n  "acls": [\n    { "action": "accept", "src": ["a@"], "dst": ["a@:*"] },\n  ],\n}\n`,
    )!;
    expect(hasMarkers(out)).toBe(true);
    expect(JSON.parse(hujsonToJson(out)).autoApprovers).toEqual({ routes: {} });
  });
});

describe("renderPolicy", () => {
  test("renders one rule per group with enabled devices and the group's learned IPs", () => {
    const out = renderPolicy(insertMarkers(base)!, input)!;
    const p = JSON.parse(hujsonToJson(out));
    expect(p.acls).toHaveLength(2);
    expect(p.acls[0]).toEqual({
      action: "accept",
      src: ["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
      dst: ["150.171.110.180/32:*", "160.79.104.10/32:*", "2607:6bc0::10/128:*"],
    });
    // group "other" (gemini) has no enabled devices -> no rule; approvers still cover it
    expect(p.autoApprovers.routes).toEqual({
      "10.0.0.0/8": ["jack@"],
      "142.250.0.0/15": ["jack@"],
      "150.171.0.0/16": ["jack@"],
      "160.79.104.0/21": ["jack@"],
      "2607:6bc0::/32": ["jack@"],
    });
  });

  test("is idempotent and fully replaces the managed section", () => {
    const once = renderPolicy(insertMarkers(base)!, input)!;
    expect(renderPolicy(once, input)).toBe(once);
    const off = renderPolicy(once, { ...input, enabled: {} })!;
    expect(JSON.parse(hujsonToJson(off)).acls).toHaveLength(1);
  });

  test("returns null without markers", () => {
    expect(renderPolicy(base, input)).toBeNull();
  });
});

describe("analyzePolicy", () => {
  test("flags wildcard sources", () => {
    const a = analyzePolicy(`{"acls": [{"action":"accept","src":["*"],"dst":["*:*"]}]}`);
    expect(a).toMatchObject({ parsed: true, markers: false, wildcardSourceRules: [1] });
  });
});
