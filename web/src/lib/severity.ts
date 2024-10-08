export const SEVERITIES = ["critical", "high", "medium", "low", "info"] as const;

export type Severity = (typeof SEVERITIES)[number];

export const SEVERITY_ORDER: Record<Severity, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
  info: 4,
};

export function isSeverity(value: string): value is Severity {
  return (SEVERITIES as readonly string[]).includes(value);
}

export function severityRank(severity: string): number {
  return isSeverity(severity) ? SEVERITY_ORDER[severity] : SEVERITIES.length;
}

export function countBySeverity(findings: ReadonlyArray<{ severity: string }>): Record<Severity, number> {
  const counts: Record<Severity, number> = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const finding of findings) {
    if (isSeverity(finding.severity)) {
      counts[finding.severity] += 1;
    }
  }
  return counts;
}

export function sortFindings<T extends { severity: string; method: string; path: string }>(
  findings: ReadonlyArray<T>,
): T[] {
  return [...findings].sort((left, right) => {
    const rank = severityRank(left.severity) - severityRank(right.severity);
    if (rank !== 0) {
      return rank;
    }
    const pathOrder = left.path.localeCompare(right.path);
    return pathOrder !== 0 ? pathOrder : left.method.localeCompare(right.method);
  });
}

export function highestSeverity(findings: ReadonlyArray<{ severity: string }>): Severity | null {
  let best: Severity | null = null;
  for (const finding of findings) {
    if (isSeverity(finding.severity) && (best === null || SEVERITY_ORDER[finding.severity] < SEVERITY_ORDER[best])) {
      best = finding.severity;
    }
  }
  return best;
}
