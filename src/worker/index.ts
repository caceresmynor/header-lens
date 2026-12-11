import { Hono } from "hono";
import { z } from "zod";
import { auditDns } from "./audit/dnsAudit";
import { auditHttp } from "./audit/httpAudit";
import { buildAuditReport } from "./audit/scoring";
import { securityHeadersMiddleware } from "./middleware/securityHeaders";
import { validateDomain } from "./security/domainValidator";

export const SERVICE_NAME = "header-lens";
export const SERVICE_VERSION = "0.2.0";

const validateRequestSchema = z.object({
  domain: z.string(),
});

const auditRequestSchema = z.object({
  target: z.string(),
});

export const app = new Hono();

app.use("/api/*", securityHeadersMiddleware);

app.get("/api/health", (c) => {
  return c.json({
    status: "ok",
    service: SERVICE_NAME,
    version: SERVICE_VERSION,
  });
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

  const report = buildAuditReport({
    domain: domainResult.domain,
    httpData: httpResult.data,
    dnsData,
    durationMs,
  });

  return c.json(report, 200);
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
