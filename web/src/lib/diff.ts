export type DiffKind = "equal" | "add" | "remove";

export interface DiffLine {
  kind: DiffKind;
  text: string;
}

export function splitLines(text: string): string[] {
  if (text.length === 0) {
    return [];
  }
  return text.replace(/\r\n/gu, "\n").split("\n");
}

export function lineDiff(before: string, after: string): DiffLine[] {
  const left = splitLines(before);
  const right = splitLines(after);
  const table: number[][] = Array.from({ length: left.length + 1 }, () =>
    new Array<number>(right.length + 1).fill(0),
  );
  for (let i = left.length - 1; i >= 0; i -= 1) {
    for (let j = right.length - 1; j >= 0; j -= 1) {
      table[i][j] = left[i] === right[j] ? table[i + 1][j + 1] + 1 : Math.max(table[i + 1][j], table[i][j + 1]);
    }
  }
  const output: DiffLine[] = [];
  let i = 0;
  let j = 0;
  while (i < left.length && j < right.length) {
    if (left[i] === right[j]) {
      output.push({ kind: "equal", text: left[i] });
      i += 1;
      j += 1;
    } else if (table[i + 1][j] >= table[i][j + 1]) {
      output.push({ kind: "remove", text: left[i] });
      i += 1;
    } else {
      output.push({ kind: "add", text: right[j] });
      j += 1;
    }
  }
  while (i < left.length) {
    output.push({ kind: "remove", text: left[i] });
    i += 1;
  }
  while (j < right.length) {
    output.push({ kind: "add", text: right[j] });
    j += 1;
  }
  return output;
}

export function diffStats(lines: ReadonlyArray<DiffLine>): { added: number; removed: number; unchanged: number } {
  return lines.reduce(
    (totals, line) => {
      if (line.kind === "add") {
        totals.added += 1;
      } else if (line.kind === "remove") {
        totals.removed += 1;
      } else {
        totals.unchanged += 1;
      }
      return totals;
    },
    { added: 0, removed: 0, unchanged: 0 },
  );
}
