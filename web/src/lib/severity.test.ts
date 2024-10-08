import { describe, expect, it } from "vitest";

import {
  countBySeverity,
  highestSeverity,
  isSeverity,
  severityRank,
  SEVERITY_ORDER,
  sortFindings,
} from "./severity";

describe("severity helpers", () => {
  it("orders severities from critical to info", () => {
    expect(SEVERITY_ORDER.critical).toBeLessThan(SEVERITY_ORDER.high);
    expect(severityRank("critical")).toBe(0);
    expect(severityRank("info")).toBe(4);
    expect(severityRank("unknown")).toBeGreaterThan(severityRank("info"));
  });

  it("validates severity names", () => {
    expect(isSeverity("high")).toBe(true);
    expect(isSeverity("urgent")).toBe(false);
  });

  it("counts findings into every bucket", () => {
    const counts = countBySeverity([
      { severity: "critical" },
      { severity: "high" },
      { severity: "high" },
      { severity: "nonsense" },
    ]);
    expect(counts.critical).toBe(1);
    expect(counts.high).toBe(2);
    expect(counts.medium).toBe(0);
    expect(counts.low).toBe(0);
    expect(counts.info).toBe(0);
  });

  it("sorts by severity then endpoint", () => {
    const sorted = sortFindings([
      { severity: "low", method: "GET", path: "/b" },
      { severity: "critical", method: "GET", path: "/z" },
      { severity: "high", method: "PUT", path: "/a" },
    ]);
    expect(sorted.map((finding) => finding.severity)).toEqual(["critical", "high", "low"]);
    expect(sorted[0].path).toBe("/z");
  });

  it("computes the highest severity and handles empty lists", () => {
    expect(highestSeverity([])).toBeNull();
    expect(highestSeverity([{ severity: "info" }, { severity: "medium" }])).toBe("medium");
  });
});
