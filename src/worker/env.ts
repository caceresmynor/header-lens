import type { RuntimeCapabilities } from "../shared/auditTypes";

/**
 * Optional Cloudflare Workers bindings for Phase 4 (v1.0.0).
 * Every binding is optional so local development, CI, and preview deployments
 * degrade gracefully without requiring production IDs or secrets.
 */
export interface Env {
  readonly AUDIT_CACHE?: KVNamespace;
  readonly AUDIT_DB?: D1Database;
  readonly TURNSTILE_SITE_KEY?: string;
  readonly TURNSTILE_SECRET_KEY?: string;
}

function hasNonEmptyString(value: string | undefined): value is string {
  return typeof value === "string" && value.trim().length > 0;
}

export function isTurnstileConfigured(env: Env | undefined): boolean {
  return (
    hasNonEmptyString(env?.TURNSTILE_SITE_KEY) &&
    hasNonEmptyString(env?.TURNSTILE_SECRET_KEY)
  );
}

export function getRuntimeCapabilities(env: Env | undefined): {
  readonly capabilities: RuntimeCapabilities;
  readonly turnstileSiteKey: string | null;
} {
  const turnstileEnabled = isTurnstileConfigured(env);

  return {
    capabilities: {
      cache: env?.AUDIT_CACHE !== undefined,
      telemetry: env?.AUDIT_DB !== undefined,
      turnstile: turnstileEnabled,
    },
    turnstileSiteKey:
      turnstileEnabled && hasNonEmptyString(env?.TURNSTILE_SITE_KEY)
        ? env.TURNSTILE_SITE_KEY.trim()
        : null,
  };
}
