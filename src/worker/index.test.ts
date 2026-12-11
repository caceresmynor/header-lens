import { afterEach, describe, expect, it, vi } from "vitest";
import type { AuditReport } from "../shared/auditTypes";
import { app } from "./index";
import { SECURITY_HEADERS } from "./middleware/securityHeaders";

function assertSecurityHeaders(res: Response): void {
  for (const [header, expected] of Object.entries(SECURITY_HEADERS)) {
    expect(res.headers.get(header)).toBe(expected);
  }
}

afterEach(() => {
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
});

describe("header-lens Edge API", () => {
  it("GET /api/health returns service status, version 0.2.0, and defensive headers", async () => {
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const body: unknown = await res.json();
    expect(body).toEqual({
      status: "ok",
      service: "header-lens",
      version: "0.2.0",
    });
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
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = typeof input === "string" ? input : input.toString();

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

    vi.stubGlobal("fetch", mockFetch);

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
    expect(report.durationMs).toBeGreaterThanOrEqual(0);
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
