/**
 * Official Zero-Dependency TypeScript SDK for MCP Sentinel Control Plane.
 * Compatible with Node 20+, Deno, Bun, and modern browsers.
 */

export interface SentinelHealth {
  status: string;
  service: string;
}

export interface CisoKpiSummary {
  total_calls: number;
  blocked_calls: number;
  block_rate_pct: number;
  dlp_redactions: number;
  drift_alerts: number;
  avg_latency_ms: number;
}

export class SentinelClient {
  private readonly baseUrl: string;
  private readonly bearerToken: string;

  constructor(baseUrl = "http://127.0.0.1:8420", bearerToken = "") {
    this.baseUrl = baseUrl.replace(/\/+$/, "");
    this.bearerToken = bearerToken;
  }

  private async getJson<T>(path: string): Promise<T> {
    const headers: Record<string, string> = { Accept: "application/json" };
    if (this.bearerToken) {
      headers.Authorization = `Bearer ${this.bearerToken}`;
    }
    const resp = await fetch(`${this.baseUrl}${path}`, { headers });
    if (!resp.ok) {
      throw new Error(`MCP Sentinel HTTP ${resp.status} for ${path}`);
    }
    return (await resp.json()) as T;
  }

  health(): Promise<SentinelHealth> {
    return this.getJson<SentinelHealth>("/healthz");
  }

  cisoKpi(): Promise<CisoKpiSummary> {
    return this.getJson<CisoKpiSummary>("/api/ciso/kpi");
  }

  complianceCrosswalk(): Promise<Record<string, unknown>> {
    return this.getJson<Record<string, unknown>>("/api/compliance/crosswalk");
  }
}
