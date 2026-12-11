import { afterEach, describe, expect, it, vi } from "vitest";
import type {
  AuditReport,
  HealthResponse,
  TelemetryStatsResponse,
} from "../shared/auditTypes";
import type { Env } from "./env";
import { app } from "./index";
import { SECURITY_HEADERS } from "./middleware/securityHeaders";
import { TURNSTILE_VERIFY_URL } from "./security/turnstile";
import { AUDIT_CACHE_TTL_SECONDS, getAuditCacheKey } from "./storage/auditCache";

function assertSecurityHeaders(res: Response): void {
  for (const [header, expected] of Object.entries(SECURITY_HEADERS)) {
    expect(res.headers.get(header)).toBe(expected);
  }
}

function createHardenedAuditFetch(): typeof fetch {
  return vi.fn(async (input) => {
    const url = typeof input === "string" ? input : input.toString();

    if (url === TURNSTILE_VERIFY_URL) {
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    }

    if (url === "http://example.com/") {
      return new Response(null, {
        status: 301,
        headers: { Location: "https://example.com/" },
      });
    }

    if (url === "https://example.com/") {
      const headers = new Headers({
        "Strict-Transport-Security": "max-age=31536000; includeSubDomains",
        "Content-Security-Policy": "default-src 'self'; frame-ancestors 'none'",
        "X-Content-Type-Options": "nosniff",
        "X-Frame-Options": "DENY",
        "Referrer-Policy": "strict-origin-when-cross-origin",
        "Permissions-Policy": "geolocation=()",
      });
      headers.append(
        "Set-Cookie",
        "auth_cookie_secret=NEVER_ECHO_THIS_TOKEN_12345; Secure; HttpOnly; SameSite=Strict",
      );
      return new Response(null, { status: 200, headers });
    }

    if (url.startsWith("https://cloudflare-dns.com/dns-query")) {
      const parsed = new URL(url);
      const name = parsed.searchParams.get("name");
      const type = parsed.searchParams.get("type");

      if (name === "example.com" && type === "TXT") {
        return new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [
              { name: "example.com.", type: 16, data: '"v=spf1 -all"' },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
      if (name === "_dmarc.example.com" && type === "TXT") {
        return new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [
              {
                name: "_dmarc.example.com.",
                type: 16,
                data: '"v=DMARC1; p=reject"',
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
      if (name === "example.com" && type === "CAA") {
        return new Response(
          JSON.stringify({
            Status: 0,
            AD: true,
            Answer: [
              {
                name: "example.com.",
                type: 257,
                data: '0 issue "letsencrypt.org"',
              },
            ],
          }),
          { status: 200, headers: { "Content-Type": "application/dns-json" } },
        );
      }
    }

    throw new Error(`Unexpected URL in test: ${url}`);
  });
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("header-lens Edge API", () => {
  it("GET /api/health returns v1.0.0 with degraded capabilities when no bindings exist", async () => {
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const body = (await res.json()) as HealthResponse;
    expect(body).toEqual({
      status: "ok",
      service: "header-lens",
      version: "1.0.0",
      capabilities: {
        cache: false,
        telemetry: false,
        turnstile: false,
      },
      turnstileSiteKey: null,
    });
  });

  it("GET /api/health reports active capabilities and exposes only site key (never secret key)", async () => {
    const env: Env = {
      AUDIT_CACHE: {} as unknown as KVNamespace,
      AUDIT_DB: {} as unknown as D1Database,
      TURNSTILE_SITE_KEY: "0x4AAAAAAA_PUBLIC_SITE_KEY",
      TURNSTILE_SECRET_KEY: "0x4AAAAAAA_SUPER_SECRET_KEY",
    };

    const res = await app.request("/api/health", {}, env);
    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const raw = await res.text();
    expect(raw).not.toContain("0x4AAAAAAA_SUPER_SECRET_KEY");

    const body = JSON.parse(raw) as HealthResponse;
    expect(body).toEqual({
      status: "ok",
      service: "header-lens",
      version: "1.0.0",
      capabilities: {
        cache: true,
        telemetry: true,
        turnstile: true,
      },
      turnstileSiteKey: "0x4AAAAAAA_PUBLIC_SITE_KEY",
    });
  });

  it("GET /api/stats degrades gracefully when D1 is unbound", async () => {
    const res = await app.request("/api/stats");
    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const body = (await res.json()) as TelemetryStatsResponse;
    expect(body.enabled).toBe(false);
    expect(body.totalAudits).toBe(0);
    expect(body.averageScore).toBeNull();
  });

  it("POST /api/validate returns normalized domain for valid input", async () => {
    const res = await app.request("/api/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "  HTTPS://Cloudflare.COM/  " }),
    });

    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const body: unknown = await res.json();
    expect(body).toEqual({
      valid: true,
      domain: "cloudflare.com",
    });
  });

  it("POST /api/validate rejects SSRF target with 400 and defensive headers", async () => {
    const res = await app.request("/api/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "http://169.254.169.254" }),
    });

    expect(res.status).toBe(400);
    assertSecurityHeaders(res);

    const body = (await res.json()) as {
      valid: boolean;
      code: string;
      error: string;
    };
    expect(body.valid).toBe(false);
    expect(body.code).toBe("IP_LITERAL_NOT_ALLOWED");
    expect(body.error.length).toBeGreaterThan(0);
  });

  it("POST /api/validate rejects malformed JSON and invalid payload shape with 400", async () => {
    const badJson = await app.request("/api/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{not-json",
    });
    expect(badJson.status).toBe(400);
    assertSecurityHeaders(badJson);

    const missingField = await app.request("/api/validate", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ host: "example.com" }),
    });
    expect(missingField.status).toBe(400);
    assertSecurityHeaders(missingField);
  });

  it("POST /api/audit returns full HTTP + DNS report without leaking Set-Cookie secrets", async () => {
    vi.stubGlobal("fetch", createHardenedAuditFetch());

    const res = await app.request("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: "https://EXAMPLE.COM/" }),
    });

    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const rawText = await res.text();
    expect(rawText).not.toContain("auth_cookie_secret");
    expect(rawText).not.toContain("NEVER_ECHO_THIS_TOKEN_12345");

    const report = JSON.parse(rawText) as AuditReport;
    expect(report.domain).toBe("example.com");
    expect(report.score).toBe(100);
    expect(report.grade).toBe("A+");
    expect(report.categories.http.score).toBe(65);
    expect(report.categories.dns.score).toBe(35);
    expect(report.cache).toEqual({
      hit: false,
      ttlSeconds: AUDIT_CACHE_TTL_SECONDS,
      cachedAt: null,
    });
  });

  it("POST /api/audit caches live scan in KV, records telemetry in D1 only on live miss, and serves subsequent hits without external fetch", async () => {
    const kvStore = new Map<string, string>();
    const kvPutSpy = vi.fn(async (key: string, value: string) => {
      kvStore.set(key, value);
    });
    const kvGetSpy = vi.fn(async (key: string) => kvStore.get(key) ?? null);
    const d1RunSpy = vi.fn(async () => ({ success: true }));

    const env: Env = {
      AUDIT_CACHE: {
        get: kvGetSpy,
        put: kvPutSpy,
      } as unknown as KVNamespace,
      AUDIT_DB: {
        prepare: vi.fn(() => ({
          bind: vi.fn(() => ({ run: d1RunSpy })),
        })),
      } as unknown as D1Database,
    };

    const mockFetch = createHardenedAuditFetch();
    vi.stubGlobal("fetch", mockFetch);

    // First call: live scan (cache miss) -> writes KV + records D1
    const first = await app.request(
      "/api/audit",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: "example.com" }),
      },
      env,
    );
    expect(first.status).toBe(200);
    const firstReport = (await first.json()) as AuditReport;
    expect(firstReport.cache?.hit).toBe(false);
    expect(kvPutSpy).toHaveBeenCalledTimes(1);
    expect(kvStore.has(getAuditCacheKey("example.com"))).toBe(true);
    expect(d1RunSpy).toHaveBeenCalledTimes(1);

    // Second call: KV hit -> ZERO outbound fetch and ZERO additional D1 insert
    const secondFetchSpy = vi.fn();
    vi.stubGlobal("fetch", secondFetchSpy);

    const second = await app.request(
      "/api/audit",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: "HTTPS://EXAMPLE.COM/" }),
      },
      env,
    );
    expect(second.status).toBe(200);
    assertSecurityHeaders(second);

    const secondReport = (await second.json()) as AuditReport;
    expect(secondReport.cache?.hit).toBe(true);
    expect(secondReport.cache?.ttlSeconds).toBe(600);
    expect(secondReport.cache?.cachedAt).not.toBeNull();
    expect(secondFetchSpy).not.toHaveBeenCalled();
    expect(d1RunSpy).toHaveBeenCalledTimes(1);
  });

  it("POST /api/audit enforces Turnstile (403 on missing/rejected, 200 on valid) when configured", async () => {
    const env: Env = {
      TURNSTILE_SITE_KEY: "0x4AAAAAAA_SITE",
      TURNSTILE_SECRET_KEY: "0x4AAAAAAA_SECRET",
    };

    // Missing token -> 403 TURNSTILE_REQUIRED
    const missingToken = await app.request(
      "/api/audit",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ target: "example.com" }),
      },
      env,
    );
    expect(missingToken.status).toBe(403);
    assertSecurityHeaders(missingToken);
    expect(await missingToken.json()).toMatchObject({
      code: "TURNSTILE_REQUIRED",
    });

    // Rejected token -> 403 TURNSTILE_VERIFICATION_FAILED
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => {
        return new Response(JSON.stringify({ success: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }),
    );

    const rejectedToken = await app.request(
      "/api/audit",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: "example.com",
          turnstileToken: "bad-token",
        }),
      },
      env,
    );
    expect(rejectedToken.status).toBe(403);
    assertSecurityHeaders(rejectedToken);
    expect(await rejectedToken.json()).toMatchObject({
      code: "TURNSTILE_VERIFICATION_FAILED",
    });

    // Valid token -> 200 full report
    vi.stubGlobal("fetch", createHardenedAuditFetch());

    const validToken = await app.request(
      "/api/audit",
      {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          target: "example.com",
          turnstileToken: "good-token",
        }),
      },
      env,
    );
    expect(validToken.status).toBe(200);
    assertSecurityHeaders(validToken);
    const validReport = (await validToken.json()) as AuditReport;
    expect(validReport.score).toBe(100);
  });

  it("POST /api/audit rejects SSRF input with 400 before making any outbound fetch", async () => {
    const fetchSpy = vi.fn();
    vi.stubGlobal("fetch", fetchSpy);

    const res = await app.request("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: "http://127.0.0.1" }),
    });

    expect(res.status).toBe(400);
    assertSecurityHeaders(res);
    expect(fetchSpy).not.toHaveBeenCalled();

    const body = (await res.json()) as { code: string; error: string };
    expect(body.code).toBe("IP_LITERAL_NOT_ALLOWED");
  });

  it("POST /api/audit aborts with 400 when a redirect targets metadata IP 169.254.169.254", async () => {
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.startsWith("https://cloudflare-dns.com/")) {
        return new Response(JSON.stringify({ Status: 0, AD: false }), {
          status: 200,
        });
      }
      if (url === "https://ssrf-hop.example/") {
        return new Response(null, {
          status: 302,
          headers: { Location: "http://169.254.169.254/latest/meta-data/" },
        });
      }
      return new Response(null, {
        status: 301,
        headers: { Location: "https://ssrf-hop.example/" },
      });
    });

    vi.stubGlobal("fetch", mockFetch);

    const res = await app.request("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ target: "ssrf-hop.example" }),
    });

    expect(res.status).toBe(400);
    assertSecurityHeaders(res);

    const body = (await res.json()) as { code: string; error: string };
    expect(body.code).toBe("REDIRECT_SSRF_BLOCKED");
  });

  it("POST /api/audit rejects invalid JSON or missing target with 400", async () => {
    const badJson = await app.request("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: "{bad",
    });
    expect(badJson.status).toBe(400);
    assertSecurityHeaders(badJson);

    const missingTarget = await app.request("/api/audit", {
      method: "POST",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ domain: "example.com" }),
    });
    expect(missingTarget.status).toBe(400);
    assertSecurityHeaders(missingTarget);
  });

  it("returns 404 with defensive headers for unknown /api/* routes", async () => {
    const res = await app.request("/api/does-not-exist");
    expect(res.status).toBe(404);
    assertSecurityHeaders(res);
  });
});
