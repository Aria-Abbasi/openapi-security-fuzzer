import { useMemo, useState } from "react";

import { api } from "../api";
import { useResource } from "../hooks/useResource";
import { formatDate, formatBody, statusTone } from "../lib/format";
import { lineDiff } from "../lib/diff";
import { campaignHref } from "../lib/router";
import type { EvidenceExchange } from "../types";
import { EvidenceDiff } from "./EvidenceDiff";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "./States";
import { SeverityBadge } from "./SeverityBadge";

interface Props {
  campaignId: string;
  findingId: string;
}

function HeaderList({ headers }: { headers: Record<string, string> }): JSX.Element {
  const entries = Object.entries(headers).sort(([left], [right]) => left.localeCompare(right));
  return (
    <dl className="headers">
      {entries.map(([name, value]) => (
        <div key={name}>
          <dt>{name}</dt>
          <dd>{value}</dd>
        </div>
      ))}
    </dl>
  );
}

function ExchangePane({ evidence }: { evidence: EvidenceExchange }): JSX.Element {
  const tone = statusTone(evidence.response.status);
  return (
    <div className="exchange-pane">
      <h3>{evidence.label ?? "exchange"}</h3>
      <p className="mono small break-all">
        {evidence.request.method} {evidence.request.url}
      </p>
      <h4>Request headers</h4>
      <HeaderList headers={evidence.request.headers} />
      <h4>Request body</h4>
      <pre>{formatBody(evidence.request.body) || "(empty)"}</pre>
      <h4>
        Response <span className={`status-text status-${tone}`}>{evidence.response.status}</span>
        <span className="muted small"> · {evidence.response.elapsed_ms.toFixed(1)} ms</span>
      </h4>
      <h4>Response headers</h4>
      <HeaderList headers={evidence.response.headers} />
      <h4>Response body</h4>
      <pre>{evidence.response.body || "(empty)"}</pre>
    </div>
  );
}

export function FindingView({ campaignId, findingId }: Props): JSX.Element {
  const finding = useResource(() => api.getFinding(findingId), [findingId]);
  const [selected, setSelected] = useState(0);

  const evidence = finding.data?.evidence ?? [];
  const primary = evidence[0];
  const current = evidence[selected] ?? primary;
  const diff = useMemo(() => {
    if (!primary || !current || primary === current) {
      return [];
    }
    return lineDiff(primary.response.body, current.response.body);
  }, [primary, current]);

  if (finding.loading && finding.data === null) {
    return <LoadingPanel label="Loading finding" />;
  }
  if (finding.error) {
    return <ErrorPanel message={finding.error} onRetry={finding.reload} />;
  }
  if (finding.data === null) {
    return <EmptyPanel title="Finding unavailable">The API returned no finding payload.</EmptyPanel>;
  }

  const item = finding.data;
  return (
    <div className="stack">
      <div className="breadcrumbs">
        <a href={campaignHref(campaignId)}>Campaign</a>
        <span aria-hidden="true">/</span>
        <span>{item.rule_id}</span>
      </div>

      <section className="hero">
        <div>
          <div className="inline-actions">
            <SeverityBadge severity={item.severity} />
            <span className="muted small">{item.confidence} confidence</span>
          </div>
          <h1>{item.title}</h1>
          <p className="mono small break-all">
            {item.method} {item.path}
          </p>
          <p className="muted small">
            Identity {item.identity} · parameter {item.parameter || "n/a"} · {item.location}
          </p>
        </div>
        <div className="hero-actions">
          <a className="button button-secondary" href={campaignHref(campaignId)}>
            Back to campaign
          </a>
          <button type="button" className="button button-ghost" onClick={finding.reload}>
            Refresh
          </button>
        </div>
      </section>

      <section className="finding-layout">
        <article className="panel">
          <h2>Description</h2>
          <p>{item.description}</p>
          <h2>Remediation</h2>
          <p>{item.remediation}</p>
          <h2>Metadata</h2>
          <dl className="meta-list">
            <div>
              <dt>Rule</dt>
              <dd className="mono">{item.rule_id}</dd>
            </div>
            <div>
              <dt>Operation</dt>
              <dd className="mono">{item.operation_id || "n/a"}</dd>
            </div>
            <div>
              <dt>Fingerprint</dt>
              <dd className="mono small">{item.fingerprint}</dd>
            </div>
            <div>
              <dt>Recorded</dt>
              <dd>{formatDate(item.created_at)}</dd>
            </div>
          </dl>
        </article>

        <aside className="panel">
          <h2>Identity and impact</h2>
          <p className="muted">
            The finding is scoped to the caller that received an unauthorized 2xx response or triggered a
            detector signature. Evidence below is captured verbatim with credential headers redacted.
          </p>
          <dl className="meta-list">
            <div>
              <dt>Identity</dt>
              <dd>{item.identity}</dd>
            </div>
            <div>
              <dt>Severity</dt>
              <dd>{item.severity}</dd>
            </div>
            <div>
              <dt>Parameter</dt>
              <dd className="mono">{item.parameter || "n/a"}</dd>
            </div>
            <div>
              <dt>Location</dt>
              <dd>{item.location}</dd>
            </div>
          </dl>
        </aside>
      </section>

      <section className="panel" aria-labelledby="evidence-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Raw HTTP</p>
            <h2 id="evidence-heading">Request and response evidence</h2>
          </div>
          <span className="muted small">{evidence.length} exchanges</span>
        </div>
        {evidence.length === 0 ? (
          <EmptyPanel title="No evidence captured">
            This finding was persisted without exchange evidence, which should not happen for scanner output.
          </EmptyPanel>
        ) : (
          <>
            <div className="chip-row" role="group" aria-label="Select evidence exchange">
              {evidence.map((entry, index) => (
                <button
                  key={`${entry.label ?? "exchange"}-${index}`}
                  type="button"
                  className={`chip ${selected === index ? "chip-active" : ""}`}
                  aria-pressed={selected === index}
                  onClick={() => setSelected(index)}
                >
                  {entry.label ?? `exchange ${index + 1}`} · {entry.response.status}
                </button>
              ))}
            </div>
            {current ? (
              <div className="evidence-grid">
                <ExchangePane evidence={primary ?? current} />
                {current !== primary ? <ExchangePane evidence={current} /> : null}
              </div>
            ) : null}
            {primary && current && current !== primary ? (
              <div className="diff-panel">
                <h3>Response body diff</h3>
                <p className="muted small">
                  Comparing {primary.label ?? "baseline"} with {current.label ?? "selected exchange"}.
                </p>
                <EvidenceDiff lines={diff} />
              </div>
            ) : (
              <p className="muted small">
                Select a replayed exchange to diff its response body against the owner baseline.
              </p>
            )}
          </>
        )}
      </section>
    </div>
  );
}
