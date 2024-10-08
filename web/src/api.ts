import type {
  CampaignDetail,
  CampaignPage,
  CreateCampaignPayload,
  Finding,
  FindingPage,
  ReliabilityStats,
  RuleInfo,
  RunOptionsPayload,
  Severity,
} from "./types";

const configuredBase = import.meta.env.VITE_API_BASE;

export const API_BASE =
  typeof configuredBase === "string" && configuredBase.trim().length > 0
    ? configuredBase.trim().replace(/\/$/u, "")
    : "/api";

interface ErrorEnvelope {
  error?: {
    code?: string;
    message?: string;
    details?: unknown;
  };
}

export class ApiError extends Error {
  readonly status: number;
  readonly code: string;
  readonly details: unknown;

  constructor(status: number, code: string, message: string, details?: unknown) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
    this.details = details;
  }
}

async function parseError(response: Response): Promise<ApiError> {
  let code = `http_${response.status}`;
  let message = response.statusText.length > 0 ? response.statusText : "Request failed";
  let details: unknown;
  try {
    const body = (await response.json()) as ErrorEnvelope;
    if (body.error) {
      code = body.error.code ?? code;
      message = body.error.message ?? message;
      details = body.error.details;
    }
  } catch {
    message = `${message} (HTTP ${response.status})`;
  }
  return new ApiError(response.status, code, message, details);
}

async function request<T>(path: string, init?: RequestInit): Promise<T> {
  const headers = new Headers(init?.headers);
  headers.set("Accept", "application/json");
  if (init?.body !== undefined) {
    headers.set("Content-Type", "application/json");
  }
  const response = await fetch(`${API_BASE}${path}`, { ...init, headers });
  if (!response.ok) {
    throw await parseError(response);
  }
  return (await response.json()) as T;
}

export const api = {
  listCampaigns(limit = 50, offset = 0): Promise<CampaignPage> {
    return request<CampaignPage>(`/campaigns?limit=${limit}&offset=${offset}`);
  },
  getCampaign(campaignId: string): Promise<CampaignDetail> {
    return request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}`);
  },
  listFindings(
    campaignId: string,
    options: { severity?: Severity; limit?: number; offset?: number } = {},
  ): Promise<FindingPage> {
    const query = new URLSearchParams();
    if (options.severity) {
      query.set("severity", options.severity);
    }
    query.set("limit", String(options.limit ?? 200));
    query.set("offset", String(options.offset ?? 0));
    return request<FindingPage>(
      `/campaigns/${encodeURIComponent(campaignId)}/findings?${query.toString()}`,
    );
  },
  getFinding(findingId: string): Promise<Finding> {
    return request<Finding>(`/findings/${encodeURIComponent(findingId)}`);
  },
  getStats(): Promise<ReliabilityStats> {
    return request<ReliabilityStats>("/stats");
  },
  getRules(): Promise<{ rules: RuleInfo[] }> {
    return request<{ rules: RuleInfo[] }>("/rules");
  },
  getSampleSpec(): Promise<Record<string, unknown>> {
    return request<Record<string, unknown>>("/sample-spec");
  },
  createCampaign(payload: CreateCampaignPayload): Promise<CampaignDetail> {
    return request<CampaignDetail>("/campaigns", {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  runCampaign(campaignId: string, payload: RunOptionsPayload = {}): Promise<CampaignDetail> {
    return request<CampaignDetail>(`/campaigns/${encodeURIComponent(campaignId)}/run`, {
      method: "POST",
      body: JSON.stringify(payload),
    });
  },
  async health(): Promise<{ status: string; schema_version: number }> {
    return request<{ status: string; schema_version: number }>("/healthz");
  },
};
