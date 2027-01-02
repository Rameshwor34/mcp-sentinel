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

  enterpriseStatus(): Promise<Record<string, unknown>> {
    return this.getJson<Record<string, unknown>>("/api/enterprise/status");
  }

  verifyAudit(): Promise<Record<string, unknown>> {
    return this.getJson<Record<string, unknown>>("/api/audit/verify");
  }

  async *events(limit = 100): AsyncGenerator<Record<string, unknown>> {
    if (!Number.isInteger(limit) || limit < 1 || limit > 500) {
      throw new RangeError("Page size must be within 1..500");
    }
    let before: number | undefined;
    for (;;) {
      const query = new URLSearchParams({ limit: String(limit) });
      if (before !== undefined) query.set("before", String(before));
      const page = await this.getJson<{
        events: Record<string, unknown>[];
        next_before?: number | null;
      }>("/api/events" + "?" + query);
      if (!Array.isArray(page.events)) throw new Error("Missing events list");
      const cursor = page.next_before;
      if (cursor != null && (!Number.isSafeInteger(cursor) || cursor <= 0 ||
          !page.events.length || (before !== undefined && cursor >= before))) {
        throw new Error("Invalid audit cursor");
      }
      yield* page.events;
      if (cursor == null) break;
      before = cursor;
    }
  }

  cisoKpi(): Promise<CisoKpiSummary> {
    return this.getJson<CisoKpiSummary>("/api/ciso/kpi");
  }

  complianceCrosswalk(): Promise<Record<string, unknown>> {
    return this.getJson<Record<string, unknown>>("/api/compliance/crosswalk");
  }
}
