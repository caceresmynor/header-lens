import { describe, expect, it } from "vitest";
import { app } from "./index";
import { SECURITY_HEADERS } from "./middleware/securityHeaders";

function assertSecurityHeaders(res: Response): void {
  for (const [header, expected] of Object.entries(SECURITY_HEADERS)) {
    expect(res.headers.get(header)).toBe(expected);
  }
}

describe("header-lens Edge API", () => {
  it("GET /api/health returns service status and defensive headers", async () => {
    const res = await app.request("/api/health");
    expect(res.status).toBe(200);
    assertSecurityHeaders(res);

    const body: unknown = await res.json();
    expect(body).toEqual({
      status: "ok",
      service: "header-lens",
      version: "0.1.0",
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

  it("returns 404 with defensive headers for unknown /api/* routes", async () => {
    const res = await app.request("/api/does-not-exist");
    expect(res.status).toBe(404);
    assertSecurityHeaders(res);
  });
});
