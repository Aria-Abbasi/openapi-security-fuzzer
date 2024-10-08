import { describe, expect, it } from "vitest";

import { formatBody, formatDate, formatDuration, formatNumber, statusTone, truncate } from "./format";

describe("format helpers", () => {
  it("formats durations with unit-aware precision", () => {
    expect(formatDuration(450)).toBe("450 ms");
    expect(formatDuration(1500)).toBe("1.50 s");
    expect(formatDuration(12500)).toBe("12.5 s");
    expect(formatDuration(Number.NaN)).toBe("n/a");
  });

  it("formats numbers and dates", () => {
    expect(formatNumber(1234567)).toBe("1,234,567");
    expect(formatDate("not-a-date")).toBe("not-a-date");
    expect(formatDate(null)).toBe("n/a");
    expect(formatDate("2024-09-24T03:12:00Z")).toContain("2024");
  });

  it("classifies HTTP status tones", () => {
    expect(statusTone(204)).toBe("success");
    expect(statusTone(302)).toBe("neutral");
    expect(statusTone(401)).toBe("warning");
    expect(statusTone(500)).toBe("danger");
  });

  it("truncates and serializes bodies", () => {
    expect(truncate("abcdef", 4)).toHaveLength(4);
    expect(truncate("abc", 10)).toBe("abc");
    expect(formatBody({ a: 1 })).toContain('"a": 1');
    expect(formatBody(null)).toBe("");
  });
});
