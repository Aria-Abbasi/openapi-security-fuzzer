import { useState } from "react";

import { api } from "../api";
import { messageFor, useResource } from "../hooks/useResource";
import { coveragePercent, totalMutations, totalRequests } from "../lib/coverage";
import { formatDate, formatDuration, formatNumber } from "../lib/format";
import { findingHref } from "../lib/router";
import { countBySeverity, SEVERITIES, sortFindings, type Severity } from "../lib/severity";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "./States";
import { SeverityBadge, StatusPill } from "./SeverityBadge";

interface Props {
  campaignId: string;
}

export function CampaignView({ campaignId }: Props): JSX.Element {
  const campaign = useResource(() => api.getCampaign(campaignId), [campaignId]);
  const findings = useResource(() => api.listFindings(campaignId, { limit: 200 }), [campaignId]);
  const [severity, setSeverity] = useState<Severity | "all">("all");
  const [busy, setBusy] = useState(false);
  const [actionError, setActionError] = useState<string | null>(null);

  async function rerunAnonymously(): Promise<void> {
    setBusy(true);
    setActionError(null);
    try {
      await api.runCampaign(campaignId, {});
      campaign.reload();
      findings.reload();
    } catch (runError) {
      setActionError(messageFor(runError));
    } finally {
      setBusy(false);
    }
  }

  if (campaign.loading && campaign.data === null) {
    return <LoadingPanel label="Loading campaign" />;
  }
  if (campaign.error) {
    return <ErrorPanel message={campaign.error} onRetry={campaign.reload} />;
  }
  if (campaign.data === null) {
    return <EmptyPanel title="Campaign unavailable">The API returned no campaign payload.</EmptyPanel>;
  }

  const detail = campaign.data;
  const endpoints = detail.endpoints;
  const allFindings = sortFindings(findings.data?.items ?? []);
  const counts = countBySeverity(allFindings);
  const coverage = detail.stats.coverage_percent ?? coveragePercent(endpoints);
  const requestCount = detail.stats.requests ?? totalRequests(endpoints);
  const mutationCount = detail.stats.mutations ?? totalMutations(endpoints);
  const filtered = severity === "all" ? allFindings : allFindings.filter((item) => item.severity === severity);
  const duration = detail.stats.duration_ms;

  return (
    <div className="stack">
      <div className="breadcrumbs">
        <a href="#/">Campaigns</a>
        <span aria-hidden="true">/</span>
        <span>{detail.name}</span>
      </div>

      <section className="hero">
        <div>
          <div className="inline-actions">
            <StatusPill status={detail.status} />
            <span className="muted small">{detail.spec_name}</span>
          </div>
          <h1>{detail.name}</h1>
          <p className="mono small break-all">{detail.target_url}</p>
          <p className="muted small">
            Created {formatDate(detail.created_at)} · seed {detail.seed}
            {detail.started_at ? ` · started ${formatDate(detail.started_at)}` : ""}
            {detail.finished_at ? ` · finished ${formatDate(detail.finished_at)}` : ""}
          </p>
        </div>
        <div className="hero-actions">
          <button type="button" className="button button-secondary" onClick={() => { campaign.reload(); findings.reload(); }}>
            Refresh
          </button>
          <button
            type="button"
            className="button"
            onClick={() => void rerunAnonymously()}
            disabled={busy}
            title="Stored campaigns do not retain credentials, so this rerun is anonymous"
          >
            {busy ? "Running…" : "Re-run anonymously"}
          </button>
        </div>
      </section>

      {actionError ? <ErrorPanel message={actionError} /> : null}
      {detail.status === "failed" && detail.error ? <ErrorPanel message={detail.error} /> : null}
      <p className="hint">
        Stored campaigns never retain credentials. “Re-run anonymously” replays the stored
        specification without identities; start a new campaign with Alice and Bob tokens for a full
        BOLA replay.
      </p>

      <section className="metric-grid" aria-label="Campaign metrics">
        <article className="metric">
          <span className="metric-label">Findings</span>
          <strong className="metric-value">{formatNumber(detail.findings_count)}</strong>
        </article>
        <article className="metric metric-critical">
          <span className="metric-label">Critical + high</span>
          <strong className="metric-value">{formatNumber(counts.critical + counts.high)}</strong>
        </article>
        <article className="metric">
          <span className="metric-label">Requests</span>
          <strong className="metric-value">{formatNumber(requestCount)}</strong>
        </article>
        <article className="metric">
          <span className="metric-label">Coverage</span>
          <strong className="metric-value">{coverage}%</strong>
        </article>
        <article className="metric">
          <span className="metric-label">Mutations planned</span>
          <strong className="metric-value">{formatNumber(mutationCount)}</strong>
        </article>
        <article className="metric">
          <span className="metric-label">Duration</span>
          <strong className="metric-value">{duration === undefined ? "n/a" : formatDuration(duration)}</strong>
        </article>
      </section>

      <section className="panel" aria-labelledby="coverage-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Graph execution</p>
            <h2 id="coverage-heading">Endpoint coverage</h2>
          </div>
          <span className="muted small">{detail.stats.edges ?? 0} producer-consumer edges</span>
        </div>
        {endpoints.length === 0 ? (
          <EmptyPanel title="No operations recorded">The specification produced an empty execution graph.</EmptyPanel>
        ) : (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>#</th>
                  <th>Method</th>
                  <th>Path</th>
                  <th>Auth</th>
                  <th>Mutations</th>
                  <th>Requests</th>
                  <th>Probed</th>
                </tr>
              </thead>
              <tbody>
                {endpoints.map((endpoint) => (
                  <tr key={endpoint.node_id}>
                    <td className="muted">{endpoint.execution_index + 1}</td>
                    <td>
                      <span className={`method method-${endpoint.method.toLowerCase()}`}>{endpoint.method}</span>
                    </td>
                    <td className="mono small">{endpoint.path}</td>
                    <td className="muted small">{endpoint.auth_required ? "required" : "none"}</td>
                    <td>{endpoint.mutation_count}</td>
                    <td>{endpoint.request_count}</td>
                    <td>
                      <span className={endpoint.probed ? "dot dot-on" : "dot dot-off"} aria-label={endpoint.probed ? "probed" : "not probed"} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        )}
      </section>

      <section className="panel" aria-labelledby="findings-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Evidence</p>
            <h2 id="findings-heading">Findings</h2>
          </div>
          <span className="muted small">{findings.data?.total ?? allFindings.length} total</span>
        </div>
        <div className="chip-row" role="group" aria-label="Filter by severity">
          <button type="button" className={`chip ${severity === "all" ? "chip-active" : ""}`} aria-pressed={severity === "all"} onClick={() => setSeverity("all")}>
            all · {allFindings.length}
          </button>
          {SEVERITIES.map((level) => (
            <button
              key={level}
              type="button"
              className={`chip chip-${level} ${severity === level ? "chip-active" : ""}`}
              aria-pressed={severity === level}
              onClick={() => setSeverity(level)}
            >
              {level} · {counts[level]}
            </button>
          ))}
        </div>
        {findings.loading && findings.data === null ? <LoadingPanel label="Loading findings" /> : null}
        {findings.error ? <ErrorPanel message={findings.error} onRetry={findings.reload} /> : null}
        {!findings.loading && !findings.error && filtered.length === 0 ? (
          <EmptyPanel title="No findings for this filter">
            The scan completed without confirming a finding at this severity. Try another campaign or rerun with credentials.
          </EmptyPanel>
        ) : null}
        {filtered.length > 0 ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Severity</th>
                  <th>Endpoint</th>
                  <th>Rule</th>
                  <th>Identity</th>
                  <th>Parameter</th>
                  <th>Confidence</th>
                  <th />
                </tr>
              </thead>
              <tbody>
                {filtered.map((finding) => (
                  <tr key={finding.id}>
                    <td>
                      <SeverityBadge severity={finding.severity} />
                    </td>
                    <td>
                      <span className={`method method-${finding.method.toLowerCase()}`}>{finding.method}</span>{" "}
                      <span className="mono small">{finding.path}</span>
                    </td>
                    <td className="mono small">{finding.rule_id}</td>
                    <td>{finding.identity}</td>
                    <td className="mono small">{finding.parameter || "—"}</td>
                    <td className="muted small">{finding.confidence}</td>
                    <td>
                      <a className="button button-small" href={findingHref(campaignId, finding.id)}>
                        Inspect
                      </a>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>
    </div>
  );
}
