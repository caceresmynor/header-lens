import { describe, expect, it, vi } from "vitest";
import { auditHttp, MAX_HEADER_VALUE_LENGTH } from "./httpAudit";

function createResponse(
  status: number,
  headersInit?: Record<string, string | string[]>,
  withBody?: ReadableStream<Uint8Array>,
): Response {
  const headers = new Headers();
  if (headersInit !== undefined) {
    for (const [key, value] of Object.entries(headersInit)) {
      if (Array.isArray(value)) {
        for (const item of value) {
          headers.append(key, item);
        }
      } else {
        headers.set(key, value);
      }
    }
  }
  return new Response(withBody ?? null, { status, headers });
}

describe("auditHttp (defensive HTTP inspector)", () => {
  it("blocks SSRF bypass when a redirect points to http://127.0.0.1/", async () => {
    const requestedUrls: string[] = [];
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      requestedUrls.push(url);

      if (url === "https://evil-redirect.example/") {
        return createResponse(302, { Location: "http://127.0.0.1/" });
      }
      return createResponse(301, { Location: "https://evil-redirect.example/" });
    });

    const result = await auditHttp("evil-redirect.example", {
      fetchFn: mockFetch,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("REDIRECT_SSRF_BLOCKED");
      expect(result.httpStatus).toBe(400);
    }
    expect(requestedUrls.some((url) => url.includes("127.0.0.1"))).toBe(false);
  });

  it("blocks SSRF bypass when a redirect points to AWS metadata 169.254.169.254", async () => {
    const requestedUrls: string[] = [];
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      requestedUrls.push(url);

      if (url === "https://cloud-ssrf.example/") {
        return createResponse(307, {
          Location: "http://169.254.169.254/latest/meta-data/",
        });
      }
      return createResponse(301, { Location: "https://cloud-ssrf.example/" });
    });

    const result = await auditHttp("cloud-ssrf.example", {
      fetchFn: mockFetch,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("REDIRECT_SSRF_BLOCKED");
      expect(result.httpStatus).toBe(400);
    }
    expect(
      requestedUrls.some((url) => url.includes("169.254.169.254")),
    ).toBe(false);
  });

  it("blocks redirects targeting localhost, reserved suffixes, non-standard ports, or non-HTTP schemes", async () => {
    const maliciousLocations = [
      "http://localhost/admin",
      "https://metadata.google.internal/",
      "https://example.com:8443/secret",
      "https://user:pass@example.com/",
      "file:///etc/passwd",
      "http://[::1]/",
    ];

    for (const location of maliciousLocations) {
      const mockFetch: typeof fetch = vi.fn(async (input) => {
        const url = typeof input === "string" ? input : input.toString();
        if (url.startsWith("https://")) {
          return createResponse(302, { Location: location });
        }
        return createResponse(301, { Location: "https://target.example/" });
      });

      const result = await auditHttp("target.example", { fetchFn: mockFetch });
      expect(result.ok).toBe(false);
      if (!result.ok) {
        expect(result.code).toBe("REDIRECT_SSRF_BLOCKED");
        expect(result.httpStatus).toBe(400);
      }
    }
  });

  it("enforces the maximum redirect limit on infinite loops", async () => {
    let httpsCalls = 0;
    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.startsWith("http://")) {
        return createResponse(301, { Location: "https://loop.example/" });
      }
      httpsCalls += 1;
      return createResponse(302, { Location: `/hop-${httpsCalls}` });
    });

    const result = await auditHttp("loop.example", { fetchFn: mockFetch });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("TOO_MANY_REDIRECTS");
      expect(result.httpStatus).toBe(502);
    }
    // Initial request + 3 followed hops = 4 total HTTPS requests before aborting
    expect(httpsCalls).toBe(4);
  });

  it("aborts and returns UPSTREAM_TIMEOUT (504) when target exceeds timeout", async () => {
    const mockFetch: typeof fetch = vi.fn(async (_input, init) => {
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const err = new Error("The operation was aborted.");
          err.name = "AbortError";
          reject(err);
        });
      });
    });

    const result = await auditHttp("slow.example", {
      fetchFn: mockFetch,
      timeoutMs: 30,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("UPSTREAM_TIMEOUT");
      expect(result.httpStatus).toBe(504);
    }
  });

  it("follows valid relative/public redirects, cancels response bodies, truncates long headers, and never leaks Set-Cookie names/values", async () => {
    const cancelSpy = vi.fn(async () => undefined);
    const fakeStream = new ReadableStream<Uint8Array>({
      cancel: cancelSpy,
    });
    const oversizedCsp = `default-src 'self' ${"https://cdn.example.com ".repeat(40)}`;

    const mockFetch: typeof fetch = vi.fn(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url === "http://secure.example/") {
        return createResponse(301, { Location: "https://secure.example/" });
      }
      if (url === "https://secure.example/") {
        return createResponse(301, { Location: "https://www.secure.example/home?token=secret123" });
      }
      if (url === "https://www.secure.example/home?token=secret123") {
        return createResponse(
          200,
          {
            "Strict-Transport-Security":
              "max-age=31536000; includeSubDomains; preload",
            "Content-Security-Policy": oversizedCsp,
            "X-Content-Type-Options": "nosniff",
            "X-Frame-Options": "DENY",
            "Referrer-Policy": "no-referrer",
            "Permissions-Policy": "camera=(), microphone=()",
            "Set-Cookie": [
              "__Host-session_id=SUPER_SECRET_SESSION_9999; Secure; HttpOnly; SameSite=Strict; Path=/",
              "prefs_token=LEAK_TEST_VALUE_ABC; Secure; SameSite=Lax",
            ],
          },
          fakeStream,
        );
      }
      throw new Error(`Unexpected URL: ${url}`);
    });

    const result = await auditHttp("secure.example", { fetchFn: mockFetch });

    expect(result.ok).toBe(true);
    if (!result.ok) return;

    expect(cancelSpy).toHaveBeenCalledTimes(1);
    expect(result.data.finalUrl).toBe("https://www.secure.example/home");
    expect(result.data.redirectChain).toEqual([
      { url: "https://secure.example/", status: 301 },
      { url: "https://www.secure.example/home", status: 200 },
    ]);
    expect(result.data.httpRedirectProbe.state).toBe("redirects_to_https");

    // Truncated header value <= 512 chars
    expect(result.data.headers.contentSecurityPolicy).not.toBeNull();
    expect(
      result.data.headers.contentSecurityPolicy!.length,
    ).toBeLessThanOrEqual(MAX_HEADER_VALUE_LENGTH);

    // Cookie counts only, ZERO leakage of cookie names/values or query tokens
    expect(result.data.cookies).toEqual({
      total: 2,
      withSecure: 2,
      withHttpOnly: 1,
      withSameSite: 2,
      invalidSameSiteNone: 0,
    });

    const serialized = JSON.stringify(result.data);
    expect(serialized).not.toContain("__Host-session_id");
    expect(serialized).not.toContain("SUPER_SECRET_SESSION_9999");
    expect(serialized).not.toContain("prefs_token");
    expect(serialized).not.toContain("LEAK_TEST_VALUE_ABC");
    expect(serialized).not.toContain("secret123");
  });
});
