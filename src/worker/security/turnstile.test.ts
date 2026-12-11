import { describe, expect, it, vi } from "vitest";
import { TURNSTILE_VERIFY_URL, verifyTurnstileToken } from "./turnstile";

describe("verifyTurnstileToken (Cloudflare Turnstile)", () => {
  it("returns TURNSTILE_REQUIRED when token is missing or blank without calling siteverify", async () => {
    const fetchSpy = vi.fn();

    const missing = await verifyTurnstileToken({
      secretKey: "test-secret",
      token: undefined,
      fetchFn: fetchSpy,
    });
    expect(missing.ok).toBe(false);
    if (!missing.ok) {
      expect(missing.code).toBe("TURNSTILE_REQUIRED");
    }

    const blank = await verifyTurnstileToken({
      secretKey: "test-secret",
      token: "   ",
      fetchFn: fetchSpy,
    });
    expect(blank.ok).toBe(false);
    if (!blank.ok) {
      expect(blank.code).toBe("TURNSTILE_REQUIRED");
    }

    expect(fetchSpy).not.toHaveBeenCalled();
  });

  it("succeeds when siteverify returns { success: true } and omits remoteip (Zero PII)", async () => {
    let capturedBody = "";
    const mockFetch: typeof fetch = vi.fn(async (input, init) => {
      expect(input).toBe(TURNSTILE_VERIFY_URL);
      expect(init?.method).toBe("POST");
      capturedBody = String(init?.body ?? "");
      return new Response(JSON.stringify({ success: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const result = await verifyTurnstileToken({
      secretKey: "secret-key-123",
      token: "valid-token-abc",
      fetchFn: mockFetch,
    });

    expect(result).toEqual({ ok: true });
    expect(capturedBody).toContain("secret=secret-key-123");
    expect(capturedBody).toContain("response=valid-token-abc");
    expect(capturedBody).not.toContain("remoteip");
  });

  it("fails with TURNSTILE_VERIFICATION_FAILED when siteverify rejects token", async () => {
    const mockFetch: typeof fetch = vi.fn(async () => {
      return new Response(
        JSON.stringify({
          success: false,
          "error-codes": ["invalid-input-response"],
        }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    const result = await verifyTurnstileToken({
      secretKey: "secret-key-123",
      token: "bad-token",
      fetchFn: mockFetch,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("TURNSTILE_VERIFICATION_FAILED");
    }
  });

  it("fails cleanly with TURNSTILE_VERIFICATION_FAILED on timeout", async () => {
    const mockFetch: typeof fetch = vi.fn(async (_input, init) => {
      return await new Promise<Response>((_resolve, reject) => {
        init?.signal?.addEventListener("abort", () => {
          const err = new Error("aborted");
          err.name = "AbortError";
          reject(err);
        });
      });
    });

    const result = await verifyTurnstileToken({
      secretKey: "secret-key-123",
      token: "slow-token",
      fetchFn: mockFetch,
      timeoutMs: 25,
    });

    expect(result.ok).toBe(false);
    if (!result.ok) {
      expect(result.code).toBe("TURNSTILE_VERIFICATION_FAILED");
    }
  });
});
