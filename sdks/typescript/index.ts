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

export type PolicyDecision = "ALLOW" | "DENY" | "REQUIRE_HITL";

export interface PolicyCase {
  id: string;
  server_id: string;
  tool_name: string;
  arguments?: Record<string, unknown>;
  pinned_match?: boolean;
  session_tainted?: boolean;
  observed_hash?: string;
  expect: PolicyDecision;
  rule_id?: string;
}

export interface PolicyReport {
  ok: boolean;
  lint: Array<{code: string; tool: string; message: string}>;
  coverage: {configured: number; covered: number; missing: string[]; percent: number | null};
  results: Array<{
    id: string; ok: boolean; expected: PolicyDecision; actual: PolicyDecision;
    expected_rule_id: string | null; rule_id: string;
  }>;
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

  /**
   * Test synthetic tool calls against the local dashboard's configured policy.
   * Requires Node.js with node:http for a direct connection without environment
   * proxies or redirects. Browser consumers can still use all GET methods.
   */
  async checkPolicy(cases: readonly PolicyCase[]): Promise<PolicyReport> {
    const origin = /^http:\/\/(?:127\.0\.0\.1|localhost)(?::([1-9][0-9]{0,4}))?$/.exec(this.baseUrl);
    const port = Number(origin?.[1] ?? 80);
    if (!origin || port > 65535) throw new Error("Expected an HTTP loopback origin");
    if (!/^[A-Za-z0-9_-]{32,256}$/.test(this.bearerToken)) throw new Error("Operator token required");
    if (!Array.isArray(cases) || !cases.length || cases.length > 500) {
      throw new RangeError("Expected 1 to 500 policy cases");
    }
    let body: Uint8Array;
    try {
      body = new TextEncoder().encode(JSON.stringify(cases, (_, value) => {
        if (typeof value === "number" && !Number.isFinite(value)) throw new TypeError();
        return value;
      }));
    } catch {
      throw new Error("Invalid policy cases");
    }
    if (body.length > 1048576) throw new RangeError("Policy cases exceed 1 MiB");
    const moduleName = "node:http";
    const http = await import(moduleName).catch(() => {
      throw new Error("Policy checks require a Node.js runtime");
    });
    type ResponseStream = AsyncIterable<Uint8Array> & {statusCode: number; destroy(): void};
    const data = await new Promise<PolicyReport>((resolve, reject) => {
      const fail = () => reject(new Error("Local policy check failed"));
      const req = http.request({
        hostname: "127.0.0.1", port, agent: false, method: "POST", path: "/api/policy/check",
        headers: {
          Authorization: `Bearer ${this.bearerToken}`, Accept: "application/json",
          "Content-Type": "application/json", "Content-Length": body.length,
        },
      }, async (resp: ResponseStream) => {
        if (resp.statusCode !== 200) {
          reject(new Error(`MCP Sentinel HTTP ${resp.statusCode}`));
          resp.destroy();
          return;
        }
        try {
          let raw = "", size = 0;
          const decoder = new TextDecoder("utf8", {fatal:true});
          for await (const chunk of resp) {
            size += chunk.length;
            if (size > 8388608) throw new RangeError();
            raw += decoder.decode(chunk, {stream:true});
          }
          resolve(JSON.parse(raw + decoder.decode()));
        } catch {
          fail();
        }
      });
      req.on("error", fail);
      req.setTimeout(10000, () => req.destroy(new Error("Timeout")));
      req.end(body);
    });
    if (typeof data?.ok !== "boolean" || !Array.isArray(data.lint) ||
        !data.coverage || typeof data.coverage !== "object" || Array.isArray(data.coverage) ||
        !Array.isArray(data.results) || data.results.length !== cases.length ||
        !data.results.every((row, index) => row?.id === cases[index]?.id &&
          row?.expected === cases[index]?.expect && typeof row?.ok === "boolean" &&
          typeof row.rule_id === "string" && ["ALLOW", "DENY", "REQUIRE_HITL"].includes(row.actual))) {
      throw new Error("Invalid policy response");
    }
    return data;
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
