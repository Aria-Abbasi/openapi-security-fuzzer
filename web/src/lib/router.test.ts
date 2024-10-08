import { describe, expect, it } from "vitest";

import { campaignHref, findingHref, parseRoute } from "./router";

describe("hash router", () => {
  it("maps the empty hash to the dashboard", () => {
    expect(parseRoute("")).toEqual({ name: "dashboard" });
    expect(parseRoute("#/")).toEqual({ name: "dashboard" });
  });

  it("parses campaign and finding routes", () => {
    expect(parseRoute("#/campaigns/abc123")).toEqual({ name: "campaign", campaignId: "abc123" });
    expect(parseRoute("#/campaigns/abc123/findings/f1")).toEqual({
      name: "finding",
      campaignId: "abc123",
      findingId: "f1",
    });
  });

  it("decodes identifiers and rejects unknown routes", () => {
    expect(parseRoute("#/campaigns/a%20b")).toEqual({ name: "campaign", campaignId: "a b" });
    expect(parseRoute("#/somewhere/else")).toEqual({ name: "not-found", path: "/somewhere/else" });
    expect(parseRoute("#/campaigns/abc/endpoints/x")).toEqual({
      name: "not-found",
      path: "/campaigns/abc/endpoints/x",
    });
  });

  it("builds links that round-trip", () => {
    const campaign = campaignHref("campaign-1");
    expect(parseRoute(campaign)).toEqual({ name: "campaign", campaignId: "campaign-1" });
    const finding = findingHref("campaign-1", "finding-9");
    expect(parseRoute(finding)).toEqual({
      name: "finding",
      campaignId: "campaign-1",
      findingId: "finding-9",
    });
  });
});
