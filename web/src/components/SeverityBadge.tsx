import type { Severity } from "../lib/severity";

export function SeverityBadge({ severity }: { severity: Severity }): JSX.Element {
  return <span className={`badge badge-${severity}`}>{severity}</span>;
}

export function StatusPill({ status }: { status: string }): JSX.Element {
  const tone =
    status === "completed"
      ? "success"
      : status === "failed"
        ? "danger"
        : status === "running"
          ? "warning"
          : "neutral";
  return <span className={`status status-${tone}`}>{status}</span>;
}
