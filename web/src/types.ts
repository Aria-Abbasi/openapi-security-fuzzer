import type { Severity } from "./lib/severity";

export type { Severity } from "./lib/severity";

export interface CampaignStats {
  seed?: number;
  requests?: number;
  operations?: number;
  edges?: number;
  mutations?: number;
  injection_probes?: number;
  bola_replays?: number;
  findings?: number;
  by_severity?: Partial<Record<Severity, number>>;
  by_rule?: Record<string, number>;
  coverage_percent?: number;
  probed_operations?: number;
  duration_ms?: number;
  truncated?: boolean;
  errors?: number;
  skipped?: number;
  [key: string]: unknown;
}

export interface Endpoint {
  node_id: string;
  operation_id: string;
  method: string;
  path: string;
  execution_index: number;
  auth_required: boolean;
  mutation_count: number;
  request_count: number;
  probed: boolean;
}

export interface CampaignSummary {
  id: string;
  name: string;
  target_url: string;
  spec_name: string;
  seed: number;
  status: string;
  created_at: string;
  started_at: string | null;
  finished_at: string | null;
  stats: CampaignStats;
  error: string | null;
  findings_count: number;
}

export interface CampaignDetail extends CampaignSummary {
  spec: Record<string, unknown>;
  endpoints: Endpoint[];
}

export interface CampaignPage {
  items: CampaignSummary[];
  total: number;
  limit: number;
  offset: number;
}

export interface RequestEvidence {
  method: string;
  url: string;
  headers: Record<string, string>;
  body: unknown;
}

export interface ResponseEvidence {
  status: number;
  headers: Record<string, string>;
  body: string;
  elapsed_ms: number;
}

export interface EvidenceExchange {
  label?: string;
  identity: string;
  request: RequestEvidence;
  response: ResponseEvidence;
}

export interface Finding {
  id: string;
  campaign_id: string;
  fingerprint: string;
  rule_id: string;
  title: string;
  severity: Severity;
  confidence: string;
  method: string;
  path: string;
  operation_id: string;
  identity: string;
  parameter: string;
  location: string;
  description: string;
  remediation: string;
  evidence: EvidenceExchange[];
  created_at: string;
}

export interface FindingPage {
  items: Finding[];
  total: number;
  limit: number;
  offset: number;
}

export interface ReliabilityStats {
  campaigns: number;
  findings: number;
  by_severity: Record<Severity, number>;
  by_rule: Record<string, number>;
  campaigns_by_status: Record<string, number>;
  schema_version: number;
}

export interface RuleInfo {
  id: string;
  name: string;
  severity: Severity;
  sarif_level: string;
  cwe: string;
  short_description: string;
  remediation: string;
  tags: string[];
}

export interface IdentityInput {
  name: string;
  header: string;
  value: string;
}

export interface CreateCampaignPayload {
  name: string;
  target_url: string;
  spec: Record<string, unknown>;
  spec_name?: string;
  seed: number;
  identities: IdentityInput[];
  execute: boolean;
  max_requests: number;
}

export interface RunOptionsPayload {
  identities?: IdentityInput[];
  seed?: number;
  max_requests?: number;
}
