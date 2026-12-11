import { Hono, type Context } from "hono";
import { z } from "zod";
import type { AuditReport } from "../shared/auditTypes";
import { auditDns } from "./audit/dnsAudit";
import { auditHttp } from "./audit/httpAudit";
import { buildAuditReport } from "./audit/scoring";
import {
  getRuntimeCapabilities,
  isTurnstileConfigured,
  type Env,
} from "./env";
import { securityHeadersMiddleware } from "./middleware/securityHeaders";
import { validateDomain } from "./security/domainValidator";
import { verifyTurnstileToken } from "./security/turnstile";
import {
  AUDIT_CACHE_TTL_SECONDS,
  readAuditCache,
  writeAuditCache,
} from "./storage/auditCache";
import {
  getTelemetryStats,
  recordAuditTelemetry,
} from "./storage/telemetryStore";

export const SERVICE_NAME = "header-lens";
export const SERVICE_VERSION = "1.0.0";

const validateRequestSchema = z.object({
  domain: z.string(),
});

const auditRequestSchema = z.object({
  target: z.string(),
  turnstileToken: z.string().optional(),
});

interface WaitUntilContext {
  waitUntil(promise: Promise<unknown>): void;
}

function getSafeExecutionContext(
  c: Context<{ Bindings: Env }>,
): WaitUntilContext | null {
  try {
    return c.executionCtx;
  } catch {
    return null;
  }
}

async function runNonBlockingTask(
  executionCtx: WaitUntilContext | null,
  task: () => Promise<void>,
): Promise<void> {
  const safePromise = task().catch(() => undefined);
  if (executionCtx !== null) {
    executionCtx.waitUntil(safePromise);
    return;
  }
  await safePromise;
}

export const app = new Hono<{ Bindings: Env }>();

app.use("/api/*", securityHeadersMiddleware);

app.get("/api/health", (c) => {
  const { capabilities, turnstileSiteKey } = getRuntimeCapabilities(c.env);
  return c.json({
    status: "ok" as const,
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
    capabilities,
    turnstileSiteKey,
  });
});

app.get("/api/stats", async (c) => {
  const stats = await getTelemetryStats(c.env?.AUDIT_DB);
  return c.json(stats, 200);
});

app.post("/api/validate", async (c) => {
  let rawBody: unknown;
  try {
    rawBody = await c.req.json();
  } catch {
    return c.json(
      {
        valid: false,
        code: "INVALID_JSON",
        error: "Request body must be valid JSON.",
      },
      400,
    );
  }

  const parsed = validateRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json(
      {
        valid: false,
        code: "INVALID_PAYLOAD",
        error: 'Request payload must include a string "domain" field.',
      },
      400,
    );
  }

  const result = validateDomain(parsed.data.domain);
  if (!result.ok) {
    return c.json(
      {
        valid: false,
        code: result.code,
        error: result.message,
      },
      400,
    );
  }

  return c.json({
    valid: true,
    domain: result.domain,
  });
});

app.post("/api/audit", async (c) => {
  let rawBody: unknown;
  try {
    rawBody = await c.req.json();
  } catch {
    return c.json(
      {
        code: "INVALID_JSON",
        error: "El cuerpo de la solicitud debe ser JSON válido.",
      },
      400,
    );
  }

  const parsed = auditRequestSchema.safeParse(rawBody);
  if (!parsed.success) {
    return c.json(
      {
        code: "INVALID_PAYLOAD",
        error: 'El cuerpo de la solicitud debe incluir un campo de texto "target".',
      },
      400,
    );
  }

  const domainResult = validateDomain(parsed.data.target);
  if (!domainResult.ok) {
    return c.json(
      {
        code: domainResult.code,
        error: domainResult.message,
      },
      400,
    );
  }

  if (isTurnstileConfigured(c.env)) {
    const verification = await verifyTurnstileToken({
      secretKey: c.env.TURNSTILE_SECRET_KEY ?? "",
      token: parsed.data.turnstileToken,
    });
    if (!verification.ok) {
      return c.json(
        {
          code: verification.code,
          error: verification.message,
        },
        403,
      );
    }
  }

  const cachedReport = await readAuditCache(
    c.env?.AUDIT_CACHE,
    domainResult.domain,
  );
  if (cachedReport !== null) {
    return c.json(cachedReport, 200);
  }

  const startedAt = performance.now();
  const [httpResult, dnsData] = await Promise.all([
    auditHttp(domainResult.domain),
    auditDns(domainResult.domain),
  ]);
  const durationMs = Math.max(0, Math.round(performance.now() - startedAt));

  if (!httpResult.ok) {
    return c.json(
      {
        code: httpResult.code,
        error: httpResult.message,
      },
      httpResult.httpStatus,
    );
  }

  const liveReport: AuditReport = {
    ...buildAuditReport({
      domain: domainResult.domain,
      httpData: httpResult.data,
      dnsData,
      durationMs,
    }),
    cache: {
      hit: false,
      ttlSeconds: AUDIT_CACHE_TTL_SECONDS,
      cachedAt: null,
    },
  };

  const executionCtx = getSafeExecutionContext(c);
  await runNonBlockingTask(executionCtx, async () => {
    await Promise.all([
      writeAuditCache(c.env?.AUDIT_CACHE, domainResult.domain, liveReport),
      recordAuditTelemetry(c.env?.AUDIT_DB, liveReport),
    ]);
  });

  return c.json(liveReport, 200);
});

app.all("/api/*", (c) => {
  return c.json(
    {
      error: "API endpoint not found.",
    },
    404,
  );
});

export default app;
