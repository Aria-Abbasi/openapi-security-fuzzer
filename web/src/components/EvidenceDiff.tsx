import { diffStats, type DiffLine } from "../lib/diff";

const SIGNS: Record<DiffLine["kind"], string> = {
  equal: " ",
  add: "+",
  remove: "-",
};

export function EvidenceDiff({ lines }: { lines: readonly DiffLine[] }): JSX.Element {
  if (lines.length === 0) {
    return <p className="muted">The selected response bodies are identical.</p>;
  }
  const stats = diffStats(lines);
  return (
    <div className="diff-block">
      <div className="diff-summary">
        <span className="diff-add">+{stats.added}</span>
        <span className="diff-remove">-{stats.removed}</span>
        <span className="muted">{stats.unchanged} unchanged</span>
      </div>
      <div className="diff" role="table" aria-label="Response body diff">
        {lines.map((line, index) => (
          <div className={`diff-line diff-${line.kind}`} role="row" key={`${line.kind}-${index}`}>
            <span className="diff-sign" aria-hidden="true">
              {SIGNS[line.kind]}
            </span>
            <code>{line.text.length > 0 ? line.text : " "}</code>
          </div>
        ))}
      </div>
    </div>
  );
}
