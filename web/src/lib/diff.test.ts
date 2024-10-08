import { describe, expect, it } from "vitest";

import { diffStats, lineDiff, splitLines } from "./diff";

describe("line diff", () => {
  it("returns equality for identical bodies", () => {
    const lines = lineDiff('{"a": 1}', '{"a": 1}');
    expect(lines).toEqual([{ kind: "equal", text: '{"a": 1}' }]);
    expect(diffStats(lines)).toEqual({ added: 0, removed: 0, unchanged: 1 });
  });

  it("marks replaced lines as a removal and an addition", () => {
    const lines = lineDiff("one\ntwo", "one\nthree");
    expect(lines.map((line) => line.kind)).toEqual(["equal", "remove", "add"]);
    expect(lines[1].text).toBe("two");
    expect(lines[2].text).toBe("three");
  });

  it("handles pure insertions and deletions", () => {
    const insertion = lineDiff("a", "a\nb");
    expect(diffStats(insertion)).toEqual({ added: 1, removed: 0, unchanged: 1 });
    const deletion = lineDiff("a\nb", "a");
    expect(diffStats(deletion)).toEqual({ added: 0, removed: 1, unchanged: 1 });
  });

  it("handles empty inputs and normalizes CRLF", () => {
    expect(lineDiff("", "")).toEqual([]);
    expect(diffStats(lineDiff("", "x"))).toEqual({ added: 1, removed: 0, unchanged: 0 });
    expect(splitLines("a\r\nb")).toEqual(["a", "b"]);
  });
});
