import { describe, expect, it } from "vitest";

import { authRequiredCount, coveragePercent, totalMutations, totalRequests } from "./coverage";
import type { Endpoint } from "../types";

function endpoint(overrides: Partial<Endpoint>): Endpoint {
  return {
    node_id: "GET /items",
    operation_id: "list_items",
    method: "GET",
    path: "/items",
    execution_index: 0,
    auth_required: true,
    mutation_count: 0,
    request_count: 0,
    probed: false,
    ...overrides,
  };
}

describe("coverage metrics", () => {
  it("returns zero for an empty graph", () => {
    expect(coveragePercent([])).toBe(0);
    expect(totalRequests([])).toBe(0);
    expect(totalMutations([])).toBe(0);
    expect(authRequiredCount([])).toBe(0);
  });

  it("computes probed coverage as a percentage", () => {
    const endpoints = [
      endpoint({ node_id: "A", probed: true }),
      endpoint({ node_id: "B", probed: false }),
      endpoint({ node_id: "C", probed: true }),
    ];
    expect(coveragePercent(endpoints)).toBeCloseTo(66.7, 1);
  });

  it("sums requests and mutations", () => {
    const endpoints = [
      endpoint({ node_id: "A", request_count: 3, mutation_count: 5 }),
      endpoint({ node_id: "B", request_count: 2, mutation_count: 4, auth_required: false }),
    ];
    expect(totalRequests(endpoints)).toBe(5);
    expect(totalMutations(endpoints)).toBe(9);
    expect(authRequiredCount(endpoints)).toBe(1);
  });
});
