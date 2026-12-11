import type { RedirectHop } from "../../shared/auditTypes";
import { validateDomain } from "../security/domainValidator";

export const HTTP_AUDIT_TIMEOUT_MS = 4000;
export const MAX_HTTP_REDIRECTS = 3;
export const MAX_HEADER_VALUE_LENGTH = 512;

const REDIRECT_STATUS_CODES = new Set<number>([301, 302, 303, 307, 308]);
const AUDIT_USER_AGENT =
  "header-lens/0.2 (+https://github.com/caceresmynor/header-lens)";

export type HttpRedirectProbeState =
  | "redirects_to_https"
  | "redirects_to_http"
  | "no_redirect"
  | "unsafe_redirect"
  | "unreachable";

export interface HttpRedirectProbe {
  readonly state: HttpRedirectProbeState;
  readonly status: number | null;
  readonly targetUrl: string | null;
}

export interface CookieFlagsSummary {
  readonly total: number;
  readonly withSecure: number;
  readonly withHttpOnly: number;
  readonly withSameSite: number;
  readonly invalidSameSiteNone: number;
}

export interface HttpAuditHeaders {
  readonly strictTransportSecurity: string | null;
  readonly contentSecurityPolicy: string | null;
  readonly contentSecurityPolicyReportOnly: string | null;
  readonly xContentTypeOptions: string | null;
  readonly xFrameOptions: string | null;
  readonly referrerPolicy: string | null;
  readonly permissionsPolicy: string | null;
  readonly server: string | null;
  readonly xPoweredBy: string | null;
}

export interface HttpAuditData {
  readonly domain: string;
  readonly finalUrl: string;
  readonly httpStatus: number;
  readonly redirectChain: readonly RedirectHop[];
  readonly httpRedirectProbe: HttpRedirectProbe;
  readonly headers: HttpAuditHeaders;
  readonly cookies: CookieFlagsSummary;
}

export type HttpAuditErrorCode =
  | "REDIRECT_SSRF_BLOCKED"
  | "TOO_MANY_REDIRECTS"
  | "INVALID_REDIRECT"
  | "UPSTREAM_TIMEOUT"
  | "UPSTREAM_UNREACHABLE";

export type HttpAuditResult =
  | {
      readonly ok: true;
      readonly data: HttpAuditData;
    }
  | {
      readonly ok: false;
      readonly code: HttpAuditErrorCode;
      readonly httpStatus: 400 | 502 | 504;
      readonly message: string;
    };

export interface HttpAuditOptions {
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
}

export type RedirectValidationResult =
  | { readonly ok: true; readonly url: string; readonly hostname: string }
  | { readonly ok: false; readonly reason: string };

/**
 * Strips control characters, collapses excessive whitespace, and truncates
 * remote header values safely to a strict maximum length.
 */
export function sanitizeHeaderValue(
  value: string | null,
  maxLength: number = MAX_HEADER_VALUE_LENGTH,
): string | null {
  if (value === null) {
    return null;
  }
  const cleaned = value
    .replace(/[\u0000-\u001F\u007F]/g, " ")
    .replace(/\s+/g, " ")
    .trim();

  if (cleaned.length === 0) {
    return null;
  }

  if (cleaned.length <= maxLength) {
    return cleaned;
  }

  return `${cleaned.slice(0, maxLength - 1)}…`;
}

/**
 * Strips query strings, fragments, and credentials from URLs before returning
 * them in audit reports to avoid echoing tokens or PII.
 */
function sanitizeDisplayUrl(rawUrl: string): string {
  try {
    const parsed = new URL(rawUrl);
    const display = `${parsed.origin}${parsed.pathname}`;
    return sanitizeHeaderValue(display, MAX_HEADER_VALUE_LENGTH) ?? parsed.origin;
  } catch {
    return sanitizeHeaderValue(rawUrl, MAX_HEADER_VALUE_LENGTH) ?? "";
  }
}

/**
 * Resolves a redirect `Location` header against the current URL and enforces
 * mandatory anti-SSRF validation before any hop is followed.
 */
export function validateRedirectTarget(
  locationHeader: string,
  baseUrl: string,
): RedirectValidationResult {
  const trimmed = locationHeader.trim();
  if (trimmed.length === 0 || trimmed.length > 2048) {
    return {
      ok: false,
      reason: "Cabecera Location vacía o excesivamente larga.",
    };
  }

  if (/[\u0000-\u001F\u007F]/.test(trimmed) || trimmed.includes("\\")) {
    return {
      ok: false,
      reason: "La redirección contiene caracteres de control o barras invertidas no permitidas.",
    };
  }

  let resolved: URL;
  try {
    resolved = new URL(trimmed, baseUrl);
  } catch {
    return {
      ok: false,
      reason: "La cabecera Location no es una URL válida.",
    };
  }

  if (resolved.protocol !== "https:" && resolved.protocol !== "http:") {
    return {
      ok: false,
      reason: `Esquema de redirección no permitido (${resolved.protocol}).`,
    };
  }

  if (resolved.username !== "" || resolved.password !== "") {
    return {
      ok: false,
      reason: "La redirección contiene credenciales embebidas no permitidas.",
    };
  }

  if (resolved.port !== "") {
    return {
      ok: false,
      reason: `La redirección apunta a un puerto no estándar (:${resolved.port}).`,
    };
  }

  const domainResult = validateDomain(resolved.hostname);
  if (!domainResult.ok) {
    return {
      ok: false,
      reason: `Destino de redirección bloqueado por anti-SSRF (${domainResult.code}).`,
    };
  }

  return {
    ok: true,
    url: resolved.toString(),
    hostname: domainResult.domain,
  };
}

/**
 * Extracts only security attribute counts from `Set-Cookie` headers.
 * Cookie names and values are discarded immediately and never stored or echoed.
 */
export function inspectCookieFlags(headers: Headers): CookieFlagsSummary {
  let rawCookies: string[] = [];

  if (typeof headers.getSetCookie === "function") {
    rawCookies = headers.getSetCookie();
  } else {
    const single = headers.get("set-cookie");
    if (single !== null && single.trim().length > 0) {
      rawCookies = [single];
    }
  }

  let withSecure = 0;
  let withHttpOnly = 0;
  let withSameSite = 0;
  let invalidSameSiteNone = 0;

  for (const rawCookie of rawCookies) {
    // Discard index 0 (name=value) immediately to guarantee zero cookie leakage.
    const attributes = rawCookie.split(";").slice(1);
    let hasSecure = false;
    let hasHttpOnly = false;
    let sameSiteValue: string | null = null;

    for (const rawAttribute of attributes) {
      const attr = rawAttribute.trim();
      if (attr.length === 0) {
        continue;
      }

      const lower = attr.toLowerCase();
      if (lower === "secure") {
        hasSecure = true;
      } else if (lower === "httponly") {
        hasHttpOnly = true;
      } else if (lower.startsWith("samesite=")) {
        const value = lower.slice("samesite=".length).trim();
        if (value === "strict" || value === "lax" || value === "none") {
          sameSiteValue = value;
        }
      }
    }

    if (hasSecure) {
      withSecure += 1;
    }
    if (hasHttpOnly) {
      withHttpOnly += 1;
    }
    if (sameSiteValue !== null) {
      withSameSite += 1;
      if (sameSiteValue === "none" && !hasSecure) {
        invalidSameSiteNone += 1;
      }
    }
  }

  return {
    total: rawCookies.length,
    withSecure,
    withHttpOnly,
    withSameSite,
    invalidSameSiteNone,
  };
}

type FetchOnceOutcome =
  | { readonly ok: true; readonly response: Response }
  | { readonly ok: false; readonly timedOut: boolean };

async function fetchWithTimeout(
  url: string,
  fetcher: typeof fetch,
  timeoutMs: number,
  parentSignal?: AbortSignal,
): Promise<FetchOnceOutcome> {
  const controller = new AbortController();
  const onParentAbort = (): void => {
    controller.abort();
  };

  if (parentSignal !== undefined) {
    if (parentSignal.aborted) {
      return { ok: false, timedOut: false };
    }
    parentSignal.addEventListener("abort", onParentAbort, { once: true });
  }

  const timerId = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    const response = await fetcher(url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        "User-Agent": AUDIT_USER_AGENT,
        Accept: "text/html,application/xhtml+xml,*/*;q=0.8",
      },
    });
    return { ok: true, response };
  } catch (error: unknown) {
    const isAbortError =
      (parentSignal?.aborted !== true && controller.signal.aborted) ||
      (error instanceof Error &&
        (error.name === "AbortError" || error.name === "TimeoutError"));
    return { ok: false, timedOut: isAbortError };
  } finally {
    clearTimeout(timerId);
    parentSignal?.removeEventListener("abort", onParentAbort);
  }
}

async function discardBody(response: Response): Promise<void> {
  try {
    await response.body?.cancel();
  } catch {
    // Ignore body cancellation errors once headers have been read
  }
}

async function probeHttpToHttpsRedirect(
  domain: string,
  fetcher: typeof fetch,
  timeoutMs: number,
  signal: AbortSignal,
): Promise<HttpRedirectProbe> {
  const probeUrl = `http://${domain}/`;
  const outcome = await fetchWithTimeout(probeUrl, fetcher, timeoutMs, signal);

  if (!outcome.ok) {
    return {
      state: "unreachable",
      status: null,
      targetUrl: null,
    };
  }

  const { response } = outcome;
  await discardBody(response);

  if (!REDIRECT_STATUS_CODES.has(response.status)) {
    return {
      state: "no_redirect",
      status: response.status,
      targetUrl: null,
    };
  }

  const location = response.headers.get("location");
  if (location === null || location.trim().length === 0) {
    return {
      state: "no_redirect",
      status: response.status,
      targetUrl: null,
    };
  }

  const validated = validateRedirectTarget(location, probeUrl);
  if (!validated.ok) {
    return {
      state: "unsafe_redirect",
      status: response.status,
      targetUrl: null,
    };
  }

  const displayTarget = sanitizeDisplayUrl(validated.url);
  if (validated.url.startsWith("https://")) {
    return {
      state: "redirects_to_https",
      status: response.status,
      targetUrl: displayTarget,
    };
  }

  return {
    state: "redirects_to_http",
    status: response.status,
    targetUrl: displayTarget,
  };
}

/**
 * Inspects a pre-validated public domain over HTTP and HTTPS with strict
 * anti-SSRF redirect validation, per-request timeouts, and body cancellation.
 */
export async function auditHttp(
  validatedDomain: string,
  options?: HttpAuditOptions,
): Promise<HttpAuditResult> {
  // Defensive re-check even though callers must validate first.
  const domainCheck = validateDomain(validatedDomain);
  if (!domainCheck.ok) {
    return {
      ok: false,
      code: "REDIRECT_SSRF_BLOCKED",
      httpStatus: 400,
      message: domainCheck.message,
    };
  }

  const domain = domainCheck.domain;
  const fetcher = options?.fetchFn ?? globalThis.fetch;
  const timeoutMs = options?.timeoutMs ?? HTTP_AUDIT_TIMEOUT_MS;

  const probeAbort = new AbortController();
  const httpProbePromise = probeHttpToHttpsRedirect(
    domain,
    fetcher,
    timeoutMs,
    probeAbort.signal,
  );

  const cancelProbe = async (): Promise<void> => {
    probeAbort.abort();
    await httpProbePromise.catch(() => undefined);
  };

  const redirectChain: RedirectHop[] = [];
  let currentUrl = `https://${domain}/`;
  let finalResponse: Response | null = null;

  for (let hop = 0; hop <= MAX_HTTP_REDIRECTS; hop += 1) {
    const outcome = await fetchWithTimeout(currentUrl, fetcher, timeoutMs);

    if (!outcome.ok) {
      await cancelProbe();
      if (outcome.timedOut) {
        return {
          ok: false,
          code: "UPSTREAM_TIMEOUT",
          httpStatus: 504,
          message: `El servidor objetivo no respondió dentro del límite de ${timeoutMs} ms.`,
        };
      }
      return {
        ok: false,
        code: "UPSTREAM_UNREACHABLE",
        httpStatus: 502,
        message: "No se pudo establecer conexión HTTPS con el dominio objetivo.",
      };
    }

    const { response } = outcome;
    await discardBody(response);

    redirectChain.push({
      url: sanitizeDisplayUrl(currentUrl),
      status: response.status,
    });

    if (REDIRECT_STATUS_CODES.has(response.status)) {
      if (hop === MAX_HTTP_REDIRECTS) {
        await cancelProbe();
        return {
          ok: false,
          code: "TOO_MANY_REDIRECTS",
          httpStatus: 502,
          message: `Se excedió el límite máximo de ${MAX_HTTP_REDIRECTS} redirecciones consecutivas.`,
        };
      }

      const location = response.headers.get("location");
      if (location === null || location.trim().length === 0) {
        await cancelProbe();
        return {
          ok: false,
          code: "INVALID_REDIRECT",
          httpStatus: 502,
          message: "El servidor respondió con una redirección sin cabecera Location válida.",
        };
      }

      const nextHop = validateRedirectTarget(location, currentUrl);
      if (!nextHop.ok) {
        await cancelProbe();
        return {
          ok: false,
          code: "REDIRECT_SSRF_BLOCKED",
          httpStatus: 400,
          message: `Redirección abortada por protección anti-SSRF: ${nextHop.reason}`,
        };
      }

      currentUrl = nextHop.url;
      continue;
    }

    finalResponse = response;
    break;
  }

  const httpRedirectProbe = await httpProbePromise;

  if (finalResponse === null) {
    return {
      ok: false,
      code: "UPSTREAM_UNREACHABLE",
      httpStatus: 502,
      message: "No se obtuvo una respuesta HTTP final válida del objetivo.",
    };
  }

  const headers: HttpAuditHeaders = {
    strictTransportSecurity: sanitizeHeaderValue(
      finalResponse.headers.get("strict-transport-security"),
    ),
    contentSecurityPolicy: sanitizeHeaderValue(
      finalResponse.headers.get("content-security-policy"),
    ),
    contentSecurityPolicyReportOnly: sanitizeHeaderValue(
      finalResponse.headers.get("content-security-policy-report-only"),
    ),
    xContentTypeOptions: sanitizeHeaderValue(
      finalResponse.headers.get("x-content-type-options"),
    ),
    xFrameOptions: sanitizeHeaderValue(
      finalResponse.headers.get("x-frame-options"),
    ),
    referrerPolicy: sanitizeHeaderValue(
      finalResponse.headers.get("referrer-policy"),
    ),
    permissionsPolicy: sanitizeHeaderValue(
      finalResponse.headers.get("permissions-policy"),
    ),
    server: sanitizeHeaderValue(finalResponse.headers.get("server")),
    xPoweredBy: sanitizeHeaderValue(finalResponse.headers.get("x-powered-by")),
  };

  const cookies = inspectCookieFlags(finalResponse.headers);

  return {
    ok: true,
    data: {
      domain,
      finalUrl: sanitizeDisplayUrl(currentUrl),
      httpStatus: finalResponse.status,
      redirectChain,
      httpRedirectProbe,
      headers,
      cookies,
    },
  };
}
