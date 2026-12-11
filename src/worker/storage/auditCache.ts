import { z } from "zod";
import type { AuditReport } from "../../shared/auditTypes";

export const AUDIT_CACHE_TTL_SECONDS = 600;
const AUDIT_CACHE_KEY_PREFIX = "audit:v1:";

const findingSchema = z.object({
  id: z.string(),
  category: z.enum(["http", "dns"]),
  title: z.string(),
  status: z.enum(["pass", "warn", "fail", "info"]),
  points: z.number(),
  maxPoints: z.number(),
  observed: z.string().nullable(),
  summary: z.string(),
});

const categorySchema = z.object({
  score: z.number(),
  maxScore: z.number(),
  findings: z.array(findingSchema),
});

const cachedReportSchema = z.object({
  domain: z.string(),
  finalUrl: z.string(),
  httpStatus: z.number(),
  score: z.number(),
  grade: z.enum(["A+", "A", "B", "C", "D", "F"]),
  durationMs: z.number(),
  auditedAt: z.string(),
  redirectChain: z.array(
    z.object({
      url: z.string(),
      status: z.number(),
    }),
  ),
  categories: z.object({
    http: categorySchema,
    dns: categorySchema,
  }),
});

const cachedEnvelopeSchema = z.object({
  cachedAt: z.string(),
  report: cachedReportSchema,
});

export function getAuditCacheKey(normalizedDomain: string): string {
  return `${AUDIT_CACHE_KEY_PREFIX}${normalizedDomain}`;
}

/**
 * Reads and schema-validates a cached audit report from Cloudflare KV.
 * Any KV error or corrupted JSON degrades silently to a cache miss (`null`).
 */
export async function readAuditCache(
  kv: KVNamespace | undefined,
  normalizedDomain: string,
): Promise<AuditReport | null> {
  if (kv === undefined) {
    return null;
  }

  try {
    const raw = await kv.get(getAuditCacheKey(normalizedDomain), "text");
    if (raw === null) {
      return null;
    }

    const parsedJson: unknown = JSON.parse(raw);
    const validated = cachedEnvelopeSchema.safeParse(parsedJson);
    if (!validated.success) {
      return null;
    }

    return {
      ...validated.data.report,
      cache: {
        hit: true,
        ttlSeconds: AUDIT_CACHE_TTL_SECONDS,
        cachedAt: validated.data.cachedAt,
      },
    };
  } catch {
    return null;
  }
}

/**
 * Persists a live audit report in Cloudflare KV with a fixed 600-second TTL.
 * Any KV write failure degrades silently so audits never fail because of cache.
 */
export async function writeAuditCache(
  kv: KVNamespace | undefined,
  normalizedDomain: string,
  report: AuditReport,
  cachedAt: string = new Date().toISOString(),
): Promise<void> {
  if (kv === undefined) {
    return;
  }

  try {
    const payload = {
      cachedAt,
      report: {
        domain: report.domain,
        finalUrl: report.finalUrl,
        httpStatus: report.httpStatus,
        score: report.score,
        grade: report.grade,
        durationMs: report.durationMs,
        auditedAt: report.auditedAt,
        redirectChain: report.redirectChain,
        categories: report.categories,
      },
    };

    await kv.put(getAuditCacheKey(normalizedDomain), JSON.stringify(payload), {
      expirationTtl: AUDIT_CACHE_TTL_SECONDS,
    });
  } catch {
    // Graceful degradation on KV write error
  }
}
