import { describe, expect, it, vi } from "vitest";
import type { AuditReport } from "../../shared/auditTypes";
import {
  AUDIT_CACHE_TTL_SECONDS,
  getAuditCacheKey,
  readAuditCache,
  writeAuditCache,
} from "./auditCache";

function makeSampleReport(): AuditReport {
  return {
    domain: "example.com",
    finalUrl: "https://example.com/",
    httpStatus: 200,
    score: 92,
    grade: "A",
    durationMs: 118,
    auditedAt: "2026-12-10T21:00:00.000Z",
    redirectChain: [{ url: "https://example.com/", status: 200 }],
    categories: {
      http: {
        score: 60,
        maxScore: 65,
        findings: [
          {
            id: "hsts",
            category: "http",
            title: "Strict-Transport-Security (HSTS)",
            status: "pass",
            points: 12,
            maxPoints: 12,
            observed: "max-age=31536000; includeSubDomains",
            summary: "HSTS activo.",
          },
        ],
      },
      dns: {
        score: 32,
        maxScore: 35,
        findings: [
          {
            id: "dns-spf",
            category: "dns",
            title: "SPF",
            status: "pass",
            points: 10,
            maxPoints: 10,
            observed: "v=spf1 -all",
            summary: "SPF estricto.",
          },
        ],
      },
    },
  };
}

function createMemoryKv(): {
  readonly kv: KVNamespace;
  readonly store: Map<string, string>;
  readonly putSpy: ReturnType<typeof vi.fn>;
  readonly getSpy: ReturnType<typeof vi.fn>;
} {
  const store = new Map<string, string>();
  const getSpy = vi.fn(async (key: string) => store.get(key) ?? null);
  const putSpy = vi.fn(
    async (
      key: string,
      value: string,
      _options?: KVNamespacePutOptions,
    ): Promise<void> => {
      store.set(key, value);
    },
  );

  const kv = {
    get: getSpy,
    put: putSpy,
  } as unknown as KVNamespace;

  return { kv, store, putSpy, getSpy };
}

describe("auditCache (Cloudflare KV)", () => {
  it("uses deterministic audit:v1:<domain> key and 600s TTL on write/read hit", async () => {
    const { kv, putSpy } = createMemoryKv();
    const report = makeSampleReport();
    const cachedAt = "2026-12-10T21:05:00.000Z";

    expect(await readAuditCache(kv, "example.com")).toBeNull();

    await writeAuditCache(kv, "example.com", report, cachedAt);

    expect(putSpy).toHaveBeenCalledTimes(1);
    expect(putSpy).toHaveBeenCalledWith(
      getAuditCacheKey("example.com"),
      expect.any(String),
      { expirationTtl: AUDIT_CACHE_TTL_SECONDS },
    );
    expect(AUDIT_CACHE_TTL_SECONDS).toBe(600);

    const hit = await readAuditCache(kv, "example.com");
    expect(hit).not.toBeNull();
    expect(hit?.domain).toBe("example.com");
    expect(hit?.score).toBe(92);
    expect(hit?.cache).toEqual({
      hit: true,
      ttlSeconds: 600,
      cachedAt,
    });
  });

  it("degrades silently to cache miss when KV contains corrupted JSON or invalid schema", async () => {
    const { kv, store } = createMemoryKv();

    store.set(getAuditCacheKey("corrupt.example"), "{not-valid-json");
    expect(await readAuditCache(kv, "corrupt.example")).toBeNull();

    store.set(
      getAuditCacheKey("wrong-shape.example"),
      JSON.stringify({ cachedAt: "2026-12-10T00:00:00Z", report: { bad: 1 } }),
    );
    expect(await readAuditCache(kv, "wrong-shape.example")).toBeNull();
  });

  it("degrades silently when KV throws on read or write, or when KV is undefined", async () => {
    expect(await readAuditCache(undefined, "example.com")).toBeNull();
    await expect(
      writeAuditCache(undefined, "example.com", makeSampleReport()),
    ).resolves.toBeUndefined();

    const failingKv = {
      get: vi.fn(async () => {
        throw new Error("KV read error");
      }),
      put: vi.fn(async () => {
        throw new Error("KV write error");
      }),
    } as unknown as KVNamespace;

    expect(await readAuditCache(failingKv, "example.com")).toBeNull();
    await expect(
      writeAuditCache(failingKv, "example.com", makeSampleReport()),
    ).resolves.toBeUndefined();
  });
});
