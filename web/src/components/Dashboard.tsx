import { useState } from "react";

import { api } from "../api";
import { useResource } from "../hooks/useResource";
import { formatDate, formatNumber } from "../lib/format";
import { campaignHref } from "../lib/router";
import { navigate } from "../hooks/useRoute";
import { SEVERITIES } from "../lib/severity";
import type { CampaignDetail } from "../types";
import { NewCampaignForm } from "./NewCampaignForm";
import { EmptyPanel, ErrorPanel, LoadingPanel } from "./States";
import { StatusPill } from "./SeverityBadge";

export function Dashboard(): JSX.Element {
  const campaigns = useResource(() => api.listCampaigns(50, 0), []);
  const overview = useResource(() => api.getStats(), []);
  const [showForm, setShowForm] = useState(false);

  const onCreated = (campaign: CampaignDetail): void => {
    setShowForm(false);
    campaigns.reload();
    overview.reload();
    navigate(campaignHref(campaign.id));
  };

  const items = campaigns.data?.items ?? [];
  const overviewSeverity = overview.data?.by_severity ?? { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  const severityTotal = Math.max(
    1,
    SEVERITIES.reduce((total, severity) => total + (overviewSeverity[severity] ?? 0), 0),
  );

  return (
    <div className="stack">
      <section className="hero">
        <div>
          <p className="eyebrow">Stateful API security testing</p>
          <h1>OpenAPI Security Fuzzer</h1>
          <p className="lede">
            Map producer-consumer flows, replay object ownership as a second identity, fuzz typed inputs,
            and keep SARIF-ready evidence in one campaign history.
          </p>
        </div>
        <div className="hero-actions">
          <button
            type="button"
            className="button"
            onClick={() => setShowForm((value) => !value)}
            aria-expanded={showForm}
          >
            {showForm ? "Close form" : "New campaign"}
          </button>
          <button
            type="button"
            className="button button-secondary"
            onClick={() => {
              campaigns.reload();
              overview.reload();
            }}
          >
            Refresh
          </button>
        </div>
      </section>

      {showForm ? <NewCampaignForm onCreated={onCreated} onCancel={() => setShowForm(false)} /> : null}

      {overview.error ? <ErrorPanel message={overview.error} onRetry={overview.reload} /> : null}
      {overview.loading && overview.data === null ? <LoadingPanel label="Loading portfolio totals" /> : null}

      <section className="metric-grid" aria-label="Campaign overview">
        <article className="metric">
          <span className="metric-label">Campaigns</span>
          <strong className="metric-value">{formatNumber(overview.data?.campaigns ?? 0)}</strong>
        </article>
        <article className="metric">
          <span className="metric-label">Findings</span>
          <strong className="metric-value">{formatNumber(overview.data?.findings ?? 0)}</strong>
        </article>
        <article className="metric metric-critical">
          <span className="metric-label">Critical</span>
          <strong className="metric-value">{formatNumber(overviewSeverity.critical ?? 0)}</strong>
        </article>
        <article className="metric metric-high">
          <span className="metric-label">High</span>
          <strong className="metric-value">{formatNumber(overviewSeverity.high ?? 0)}</strong>
        </article>
      </section>

      <section className="panel" aria-labelledby="campaigns-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">History</p>
            <h2 id="campaigns-heading">Campaigns</h2>
          </div>
          <span className="muted">{items.length} loaded</span>
        </div>
        {campaigns.loading && campaigns.data === null ? <LoadingPanel label="Loading campaigns" /> : null}
        {campaigns.error ? <ErrorPanel message={campaigns.error} onRetry={campaigns.reload} /> : null}
        {!campaigns.loading && !campaigns.error && items.length === 0 ? (
          <EmptyPanel title="No campaigns yet">
            Run a scan against the bundled vulnerable target to see coverage, severity and raw evidence.
            <div className="empty-actions">
              <button type="button" className="button" onClick={() => setShowForm(true)}>
                Create the first campaign
              </button>
            </div>
          </EmptyPanel>
        ) : null}
        {items.length > 0 ? (
          <div className="table-scroll">
            <table>
              <thead>
                <tr>
                  <th>Campaign</th>
                  <th>Target</th>
                  <th>Status</th>
                  <th>Findings</th>
                  <th>Created</th>
                </tr>
              </thead>
              <tbody>
                {items.map((campaign) => (
                  <tr key={campaign.id}>
                    <td>
                      <a className="row-link" href={campaignHref(campaign.id)}>
                        {campaign.name}
                      </a>
                      <div className="muted mono small">{campaign.spec_name}</div>
                    </td>
                    <td className="mono small">{campaign.target_url}</td>
                    <td>
                      <StatusPill status={campaign.status} />
                    </td>
                    <td>
                      <span className="count">{campaign.findings_count}</span>
                    </td>
                    <td className="muted small">{formatDate(campaign.created_at)}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
        ) : null}
      </section>

      <section className="panel" aria-labelledby="severity-heading">
        <div className="section-heading">
          <div>
            <p className="eyebrow">Portfolio totals</p>
            <h2 id="severity-heading">Severity distribution</h2>
          </div>
          <a className="muted small" href="#/">
            All persisted campaigns
          </a>
        </div>
        <div className="severity-bars">
          {SEVERITIES.map((severity) => {
            const value = overviewSeverity[severity] ?? 0;
            return (
              <div className="severity-bar" key={severity}>
                <span className="severity-bar-label">{severity}</span>
                <div className="severity-bar-track">
                  <div
                    className={`severity-bar-fill fill-${severity}`}
                    style={{ width: `${Math.min(100, (value / severityTotal) * 100)}%` }}
                  />
                </div>
                <span className="severity-bar-value">{value}</span>
              </div>
            );
          })}
        </div>
      </section>
    </div>
  );
}
