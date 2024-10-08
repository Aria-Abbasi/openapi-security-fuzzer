import { useState, type ChangeEvent, type FormEvent } from "react";

import { api } from "../api";
import { messageFor } from "../hooks/useResource";
import type { CampaignDetail } from "../types";

interface Props {
  onCreated: (campaign: CampaignDetail) => void;
  onCancel: () => void;
}

interface IdentityDraft {
  name: string;
  header: string;
  value: string;
}

function countPaths(document: Record<string, unknown>): number {
  const paths = document.paths;
  if (paths && typeof paths === "object" && !Array.isArray(paths)) {
    return Object.keys(paths as Record<string, unknown>).length;
  }
  return 0;
}

function normalizeToken(value: string): string {
  const trimmed = value.trim();
  if (trimmed.length === 0) {
    return "";
  }
  return /^bearer\s/iu.test(trimmed) ? trimmed : `Bearer ${trimmed}`;
}

export function NewCampaignForm({ onCreated, onCancel }: Props): JSX.Element {
  const [name, setName] = useState("Sample target baseline scan");
  const [targetUrl, setTargetUrl] = useState("http://127.0.0.1:8081");
  const [seed, setSeed] = useState("1337");
  const [aliceToken, setAliceToken] = useState("");
  const [bobToken, setBobToken] = useState("");
  const [spec, setSpec] = useState<Record<string, unknown> | null>(null);
  const [specSummary, setSpecSummary] = useState("No specification loaded");
  const [specLoading, setSpecLoading] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function loadSampleSpec(): Promise<void> {
    setSpecLoading(true);
    setError(null);
    try {
      const document = await api.getSampleSpec();
      setSpec(document);
      setSpecSummary(`Bundled sample target · ${countPaths(document)} documented paths`);
    } catch (loadError) {
      setError(messageFor(loadError));
    } finally {
      setSpecLoading(false);
    }
  }

  async function loadUploadedSpec(event: ChangeEvent<HTMLInputElement>): Promise<void> {
    const file = event.target.files?.[0];
    if (!file) {
      return;
    }
    setError(null);
    try {
      const parsed = JSON.parse(await file.text()) as Record<string, unknown>;
      if (typeof parsed.openapi !== "string") {
        setError("The uploaded file is not an OpenAPI 3.x document.");
        return;
      }
      setSpec(parsed);
      setSpecSummary(`${file.name} · ${countPaths(parsed)} documented paths`);
    } catch (uploadError) {
      setError(`Could not parse the uploaded JSON: ${messageFor(uploadError)}`);
    }
  }

  async function handleSubmit(event: FormEvent<HTMLFormElement>): Promise<void> {
    event.preventDefault();
    setError(null);
    if (spec === null) {
      setError("Load the bundled specification or upload an OpenAPI JSON file first.");
      return;
    }
    if (name.trim().length < 3) {
      setError("Campaign names need at least three characters.");
      return;
    }
    const parsedSeed = Number.parseInt(seed, 10);
    if (!Number.isInteger(parsedSeed) || parsedSeed < 0) {
      setError("Seed must be a non-negative integer.");
      return;
    }
    try {
      const parsedTarget = new URL(targetUrl.trim());
      if (parsedTarget.protocol !== "http:" && parsedTarget.protocol !== "https:") {
        setError("Target URL must use http or https.");
        return;
      }
    } catch {
      setError("Target URL is not a valid absolute URL.");
      return;
    }
    const identities: IdentityDraft[] = [
      { name: "alice", header: "Authorization", value: normalizeToken(aliceToken) },
      { name: "bob", header: "Authorization", value: normalizeToken(bobToken) },
    ].filter((identity) => identity.value.length > 0);
    setSubmitting(true);
    try {
      const campaign = await api.createCampaign({
        name: name.trim(),
        target_url: targetUrl.trim(),
        spec,
        spec_name: specSummary,
        seed: parsedSeed,
        identities,
        execute: true,
        max_requests: 400,
      });
      onCreated(campaign);
    } catch (submitError) {
      setError(messageFor(submitError));
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <section className="panel form-panel" aria-labelledby="new-campaign-heading">
      <div className="section-heading">
        <div>
          <p className="eyebrow">New campaign</p>
          <h2 id="new-campaign-heading">Configure a stateful scan</h2>
        </div>
        <button type="button" className="button button-ghost" onClick={onCancel}>
          Cancel
        </button>
      </div>
      <form onSubmit={handleSubmit} className="form-grid">
        <label className="field">
          <span>Campaign name</span>
          <input
            type="text"
            value={name}
            onChange={(event) => setName(event.target.value)}
            maxLength={80}
            minLength={3}
            required
          />
        </label>
        <label className="field">
          <span>Target base URL</span>
          <input
            type="url"
            value={targetUrl}
            onChange={(event) => setTargetUrl(event.target.value)}
            placeholder="http://127.0.0.1:8081"
            required
          />
        </label>
        <label className="field">
          <span>Mutation seed</span>
          <input
            type="number"
            min={0}
            step={1}
            value={seed}
            onChange={(event) => setSeed(event.target.value)}
            required
          />
        </label>
        <div className="field">
          <span>OpenAPI document</span>
          <div className="inline-actions">
            <button
              type="button"
              className="button button-secondary"
              onClick={() => void loadSampleSpec()}
              disabled={specLoading}
            >
              {specLoading ? "Loading sample…" : "Use bundled sample"}
            </button>
            <label className="file-button">
              Upload JSON
              <input type="file" accept=".json,application/json" onChange={(event) => void loadUploadedSpec(event)} />
            </label>
          </div>
          <p className="hint">{specSummary}</p>
        </div>
        <label className="field">
          <span>Alice bearer token (optional)</span>
          <input
            type="password"
            value={aliceToken}
            onChange={(event) => setAliceToken(event.target.value)}
            autoComplete="off"
            spellCheck={false}
            placeholder="Paste the token only; Bearer is added automatically"
          />
        </label>
        <label className="field">
          <span>Bob bearer token (optional)</span>
          <input
            type="password"
            value={bobToken}
            onChange={(event) => setBobToken(event.target.value)}
            autoComplete="off"
            spellCheck={false}
            placeholder="Second identity enables BOLA replay"
          />
        </label>
        <div className="form-footer">
          <p className="hint">
            Credentials are used for this scan only and are never written to the campaign database.
          </p>
          <div className="inline-actions">
            <button type="submit" className="button" disabled={submitting || spec === null}>
              {submitting ? "Scanning…" : "Start scan"}
            </button>
          </div>
        </div>
        {error ? (
          <div className="form-error" role="alert">
            {error}
          </div>
        ) : null}
      </form>
    </section>
  );
}
