import { CampaignView } from "./components/CampaignView";
import { Dashboard } from "./components/Dashboard";
import { FindingView } from "./components/FindingView";
import { useRoute } from "./hooks/useRoute";

export function App(): JSX.Element {
  const route = useRoute();
  return (
    <div className="app">
      <a className="skip-link" href="#main">
        Skip to content
      </a>
      <header className="site-header">
        <a className="brand" href="#/">
          <span className="brand-mark" aria-hidden="true">
            ⌁
          </span>
          <span>
            openapi-security-fuzzer
            <small>coverage · BOLA replay · SARIF</small>
          </span>
        </a>
        <nav aria-label="Primary">
          <a href="#/">Campaigns</a>
        </nav>
      </header>

      <main id="main" className="shell">
        {route.name === "dashboard" ? <Dashboard /> : null}
        {route.name === "campaign" ? <CampaignView campaignId={route.campaignId} /> : null}
        {route.name === "finding" ? (
          <FindingView campaignId={route.campaignId} findingId={route.findingId} />
        ) : null}
        {route.name === "not-found" ? (
          <section className="panel panel-empty">
            <h1>Route not found</h1>
            <p className="muted">No dashboard route matches {route.path}.</p>
            <a className="button" href="#/">
              Back to campaigns
            </a>
          </section>
        ) : null}
      </main>

      <footer className="site-footer">
        <span>OpenAPI Security Fuzzer · evidence captured with credential headers redacted.</span>
      </footer>
    </div>
  );
}
