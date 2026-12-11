import { z } from "zod";
import { validateDomain } from "../security/domainValidator";
import { MAX_HEADER_VALUE_LENGTH, sanitizeHeaderValue } from "./httpAudit";

export const DNS_AUDIT_TIMEOUT_MS = 4000;
const DOH_ENDPOINT = "https://cloudflare-dns.com/dns-query";

const DNS_TYPE_TXT = 16;
const DNS_TYPE_CAA = 257;

const dohAnswerSchema = z.object({
  name: z.string(),
  type: z.number(),
  TTL: z.number().optional(),
  data: z.string(),
});

const dohResponseSchema = z.object({
  Status: z.number(),
  AD: z.boolean().optional(),
  Answer: z.array(dohAnswerSchema).optional(),
});

type DohResponse = z.infer<typeof dohResponseSchema>;

export type SpfPolicy =
  | "hardfail"
  | "softfail"
  | "pass_all"
  | "neutral"
  | "redirect"
  | "missing_all"
  | "multiple"
  | "missing"
  | "error";

export interface SpfAuditData {
  readonly policy: SpfPolicy;
  readonly recordCount: number;
  readonly record: string | null;
}

export type DmarcPolicy =
  | "reject"
  | "quarantine"
  | "none"
  | "invalid"
  | "multiple"
  | "missing"
  | "error";

export interface DmarcAuditData {
  readonly policy: DmarcPolicy;
  readonly recordCount: number;
  readonly record: string | null;
}

export interface CaaAuditData {
  readonly status: "present" | "missing" | "error";
  readonly records: readonly string[];
}

export interface DnssecAuditData {
  readonly status: "validated" | "not_validated" | "error";
  readonly adFlag: boolean;
}

export interface DnsAuditData {
  readonly domain: string;
  readonly spf: SpfAuditData;
  readonly dmarc: DmarcAuditData;
  readonly caa: CaaAuditData;
  readonly dnssec: DnssecAuditData;
}

export interface DnsAuditOptions {
  readonly fetchFn?: typeof fetch;
  readonly timeoutMs?: number;
}

/**
 * Unquotes and concatenates DNS TXT record chunks returned by Cloudflare DoH
 * (e.g., `"v=spf1 include:_spf.example.com " "-all"` -> `v=spf1 include:_spf.example.com -all`).
 */
export function normalizeTxtData(raw: string): string {
  const trimmed = raw.trim();
  const quotedChunks = trimmed.match(/"(?:\\.|[^"\\])*"/g);

  let joined: string;
  if (quotedChunks !== null && quotedChunks.length > 0) {
    joined = quotedChunks
      .map((chunk) => chunk.slice(1, -1).replace(/\\"/g, '"').replace(/\\\\/g, "\\"))
      .join("");
  } else {
    joined = trimmed.replace(/^"|"$/g, "");
  }

  return sanitizeHeaderValue(joined, MAX_HEADER_VALUE_LENGTH) ?? "";
}

async function queryDoh(
  host: string,
  recordType: "TXT" | "CAA",
  fetcher: typeof fetch,
  timeoutMs: number,
): Promise<DohResponse | null> {
  const url = `${DOH_ENDPOINT}?name=${encodeURIComponent(host)}&type=${recordType}`;
  const controller = new AbortController();
  const timerId = setTimeout(() => {
    controller.abort();
  }, timeoutMs);

  try {
    const response = await fetcher(url, {
      method: "GET",
      redirect: "manual",
      signal: controller.signal,
      headers: {
        Accept: "application/dns-json",
      },
    });

    if (!response.ok) {
      await response.body?.cancel().catch(() => undefined);
      return null;
    }

    const rawJson: unknown = await response.json();
    const parsed = dohResponseSchema.safeParse(rawJson);
    return parsed.success ? parsed.data : null;
  } catch {
    return null;
  } finally {
    clearTimeout(timerId);
  }
}

function analyzeSpf(txtResponse: DohResponse | null): SpfAuditData {
  if (txtResponse === null) {
    return { policy: "error", recordCount: 0, record: null };
  }

  const txtRecords = (txtResponse.Answer ?? [])
    .filter((answer) => answer.type === DNS_TYPE_TXT)
    .map((answer) => normalizeTxtData(answer.data))
    .filter((text) => /^v=spf1(?:\s|$)/i.test(text));

  if (txtRecords.length === 0) {
    return { policy: "missing", recordCount: 0, record: null };
  }

  if (txtRecords.length > 1) {
    return {
      policy: "multiple",
      recordCount: txtRecords.length,
      record: sanitizeHeaderValue(txtRecords.join(" | "), MAX_HEADER_VALUE_LENGTH),
    };
  }

  const record = txtRecords[0] ?? "";
  const tokens = record.toLowerCase().split(/\s+/);

  if (tokens.includes("-all")) {
    return { policy: "hardfail", recordCount: 1, record };
  }
  if (tokens.includes("~all")) {
    return { policy: "softfail", recordCount: 1, record };
  }
  if (tokens.includes("+all") || tokens.includes("all")) {
    return { policy: "pass_all", recordCount: 1, record };
  }
  if (tokens.includes("?all")) {
    return { policy: "neutral", recordCount: 1, record };
  }
  if (tokens.some((token) => token.startsWith("redirect="))) {
    return { policy: "redirect", recordCount: 1, record };
  }

  return { policy: "missing_all", recordCount: 1, record };
}

function analyzeDmarc(dmarcResponse: DohResponse | null): DmarcAuditData {
  if (dmarcResponse === null) {
    return { policy: "error", recordCount: 0, record: null };
  }

  const dmarcRecords = (dmarcResponse.Answer ?? [])
    .filter((answer) => answer.type === DNS_TYPE_TXT)
    .map((answer) => normalizeTxtData(answer.data))
    .filter((text) => /^v=DMARC1(?:\s*;|$)/i.test(text));

  if (dmarcRecords.length === 0) {
    return { policy: "missing", recordCount: 0, record: null };
  }

  if (dmarcRecords.length > 1) {
    return {
      policy: "multiple",
      recordCount: dmarcRecords.length,
      record: sanitizeHeaderValue(dmarcRecords.join(" | "), MAX_HEADER_VALUE_LENGTH),
    };
  }

  const record = dmarcRecords[0] ?? "";
  const policyMatch = record.match(/(?:^|;)\s*p\s*=\s*([a-z]+)\b/i);
  const rawPolicy = policyMatch?.[1]?.toLowerCase();

  if (rawPolicy === "reject") {
    return { policy: "reject", recordCount: 1, record };
  }
  if (rawPolicy === "quarantine") {
    return { policy: "quarantine", recordCount: 1, record };
  }
  if (rawPolicy === "none") {
    return { policy: "none", recordCount: 1, record };
  }

  return { policy: "invalid", recordCount: 1, record };
}

function analyzeCaa(caaResponse: DohResponse | null): CaaAuditData {
  if (caaResponse === null) {
    return { status: "error", records: [] };
  }

  const records = (caaResponse.Answer ?? [])
    .filter((answer) => answer.type === DNS_TYPE_CAA)
    .map((answer) => sanitizeHeaderValue(answer.data, MAX_HEADER_VALUE_LENGTH))
    .filter((value): value is string => value !== null);

  if (records.length === 0) {
    return { status: "missing", records: [] };
  }

  return { status: "present", records };
}

function analyzeDnssec(
  txtResponse: DohResponse | null,
  caaResponse: DohResponse | null,
): DnssecAuditData {
  if (txtResponse === null && caaResponse === null) {
    return { status: "error", adFlag: false };
  }

  const adFlag = txtResponse?.AD === true || caaResponse?.AD === true;
  return {
    status: adFlag ? "validated" : "not_validated",
    adFlag,
  };
}

/**
 * Inspects SPF, DMARC, CAA, and DNSSEC posture in parallel using Cloudflare
 * DNS-over-HTTPS JSON with strict per-query timeouts.
 */
export async function auditDns(
  validatedDomain: string,
  options?: DnsAuditOptions,
): Promise<DnsAuditData> {
  const domainCheck = validateDomain(validatedDomain);
  if (!domainCheck.ok) {
    return {
      domain: validatedDomain,
      spf: { policy: "error", recordCount: 0, record: null },
      dmarc: { policy: "error", recordCount: 0, record: null },
      caa: { status: "error", records: [] },
      dnssec: { status: "error", adFlag: false },
    };
  }

  const domain = domainCheck.domain;
  const fetcher = options?.fetchFn ?? globalThis.fetch;
  const timeoutMs = options?.timeoutMs ?? DNS_AUDIT_TIMEOUT_MS;

  const [txtResponse, dmarcResponse, caaResponse] = await Promise.all([
    queryDoh(domain, "TXT", fetcher, timeoutMs),
    queryDoh(`_dmarc.${domain}`, "TXT", fetcher, timeoutMs),
    queryDoh(domain, "CAA", fetcher, timeoutMs),
  ]);

  return {
    domain,
    spf: analyzeSpf(txtResponse),
    dmarc: analyzeDmarc(dmarcResponse),
    caa: analyzeCaa(caaResponse),
    dnssec: analyzeDnssec(txtResponse, caaResponse),
  };
}
