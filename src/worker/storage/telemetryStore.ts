import { z } from "zod";
import type {
  AuditFinding,
  AuditGrade,
  AuditReport,
  ControlAdoptionRates,
  GradeDistribution,
  TelemetryStatsResponse,
} from "../../shared/auditTypes";

export interface AnonymousTelemetryRow {
  readonly createdAt: string;
  readonly score: number;
  readonly httpScore: number;
  readonly dnsScore: number;
  readonly grade: AuditGrade;
  readonly isSubdomain: 0 | 1;
  readonly hasHttpsRedirect: 0 | 1;
  readonly hasHsts: 0 | 1;
  readonly hasCsp: 0 | 1;
  readonly hasSpf: 0 | 1;
  readonly hasDmarc: 0 | 1;
  readonly hasCaa: 0 | 1;
  readonly hasDnssec: 0 | 1;
}

const EMPTY_GRADE_DISTRIBUTION: GradeDistribution = {
  "A+": 0,
  A: 0,
  B: 0,
  C: 0,
  D: 0,
  F: 0,
};

const EMPTY_CONTROL_ADOPTION: ControlAdoptionRates = {
  httpsRedirect: 0,
  hsts: 0,
  csp: 0,
  spf: 0,
  dmarc: 0,
  caa: 0,
  dnssec: 0,
};

const statsSqlRowSchema = z.object({
  total_audits: z.coerce.number(),
  avg_score: z.coerce.number().nullable(),
  grade_a_plus: z.coerce.number().nullable(),
  grade_a: z.coerce.number().nullable(),
  grade_b: z.coerce.number().nullable(),
  grade_c: z.coerce.number().nullable(),
  grade_d: z.coerce.number().nullable(),
  grade_f: z.coerce.number().nullable(),
  cnt_https_redirect: z.coerce.number().nullable(),
  cnt_hsts: z.coerce.number().nullable(),
  cnt_csp: z.coerce.number().nullable(),
  cnt_spf: z.coerce.number().nullable(),
  cnt_dmarc: z.coerce.number().nullable(),
  cnt_caa: z.coerce.number().nullable(),
  cnt_dnssec: z.coerce.number().nullable(),
});

const INSERT_TELEMETRY_SQL = `
INSERT INTO audit_telemetry (
  created_at,
  score,
  http_score,
  dns_score,
  grade,
  is_subdomain,
  has_https_redirect,
  has_hsts,
  has_csp,
  has_spf,
  has_dmarc,
  has_caa,
  has_dnssec
) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
`.trim();

const SELECT_STATS_SQL = `
SELECT
  COUNT(*) AS total_audits,
  ROUND(AVG(score), 1) AS avg_score,
  SUM(CASE WHEN grade = 'A+' THEN 1 ELSE 0 END) AS grade_a_plus,
  SUM(CASE WHEN grade = 'A' THEN 1 ELSE 0 END) AS grade_a,
  SUM(CASE WHEN grade = 'B' THEN 1 ELSE 0 END) AS grade_b,
  SUM(CASE WHEN grade = 'C' THEN 1 ELSE 0 END) AS grade_c,
  SUM(CASE WHEN grade = 'D' THEN 1 ELSE 0 END) AS grade_d,
  SUM(CASE WHEN grade = 'F' THEN 1 ELSE 0 END) AS grade_f,
  SUM(has_https_redirect) AS cnt_https_redirect,
  SUM(has_hsts) AS cnt_hsts,
  SUM(has_csp) AS cnt_csp,
  SUM(has_spf) AS cnt_spf,
  SUM(has_dmarc) AS cnt_dmarc,
  SUM(has_caa) AS cnt_caa,
  SUM(has_dnssec) AS cnt_dnssec
FROM audit_telemetry
`.trim();

function hasPassedFinding(
  findings: readonly AuditFinding[],
  id: string,
): 0 | 1 {
  return findings.some((finding) => finding.id === id && finding.status === "pass")
    ? 1
    : 0;
}

function toPercent(count: number | null, total: number): number {
  if (total <= 0 || count === null) {
    return 0;
  }
  return Math.round((count / total) * 100);
}

/**
 * Extracts strictly anonymous aggregate metrics from an AuditReport.
 * NEVER includes the audited domain, final URL, IP address, or User-Agent.
 */
export function extractAnonymousTelemetry(
  report: AuditReport,
): AnonymousTelemetryRow {
  const labels = report.domain.split(".").filter((part) => part.length > 0);
  const httpFindings = report.categories.http.findings;
  const dnsFindings = report.categories.dns.findings;

  return {
    createdAt: report.auditedAt,
    score: report.score,
    httpScore: report.categories.http.score,
    dnsScore: report.categories.dns.score,
    grade: report.grade,
    isSubdomain: labels.length >= 3 ? 1 : 0,
    hasHttpsRedirect: hasPassedFinding(httpFindings, "http-redirect"),
    hasHsts: hasPassedFinding(httpFindings, "hsts"),
    hasCsp: hasPassedFinding(httpFindings, "csp"),
    hasSpf: hasPassedFinding(dnsFindings, "dns-spf"),
    hasDmarc: hasPassedFinding(dnsFindings, "dns-dmarc"),
    hasCaa: hasPassedFinding(dnsFindings, "dns-caa"),
    hasDnssec: hasPassedFinding(dnsFindings, "dns-dnssec"),
  };
}

/**
 * Records a live audit's anonymous metrics into Cloudflare D1.
 * Fails silently if D1 is unbound or the migration has not been applied yet.
 */
export async function recordAuditTelemetry(
  db: D1Database | undefined,
  report: AuditReport,
): Promise<void> {
  if (db === undefined) {
    return;
  }

  const row = extractAnonymousTelemetry(report);

  try {
    await db
      .prepare(INSERT_TELEMETRY_SQL)
      .bind(
        row.createdAt,
        row.score,
        row.httpScore,
        row.dnsScore,
        row.grade,
        row.isSubdomain,
        row.hasHttpsRedirect,
        row.hasHsts,
        row.hasCsp,
        row.hasSpf,
        row.hasDmarc,
        row.hasCaa,
        row.hasDnssec,
      )
      .run();
  } catch {
    // Graceful degradation when D1 is unavailable or table is not yet migrated
  }
}

export function createEmptyTelemetryStats(
  enabled: boolean,
): TelemetryStatsResponse {
  return {
    enabled,
    totalAudits: 0,
    averageScore: null,
    gradeDistribution: EMPTY_GRADE_DISTRIBUTION,
    controlAdoption: EMPTY_CONTROL_ADOPTION,
  };
}

/**
 * Queries aggregate anonymous community stats from Cloudflare D1.
 * Always returns a clean structured payload even when D1 is unbound or empty.
 */
export async function getTelemetryStats(
  db: D1Database | undefined,
): Promise<TelemetryStatsResponse> {
  if (db === undefined) {
    return createEmptyTelemetryStats(false);
  }

  try {
    const rawRow: unknown = await db.prepare(SELECT_STATS_SQL).first();
    if (rawRow === null || rawRow === undefined) {
      return createEmptyTelemetryStats(true);
    }

    const parsed = statsSqlRowSchema.safeParse(rawRow);
    if (!parsed.success) {
      return createEmptyTelemetryStats(true);
    }

    const data = parsed.data;
    const total = data.total_audits;
    if (total <= 0) {
      return createEmptyTelemetryStats(true);
    }

    return {
      enabled: true,
      totalAudits: total,
      averageScore:
        data.avg_score !== null ? Math.round(data.avg_score * 10) / 10 : null,
      gradeDistribution: {
        "A+": data.grade_a_plus ?? 0,
        A: data.grade_a ?? 0,
        B: data.grade_b ?? 0,
        C: data.grade_c ?? 0,
        D: data.grade_d ?? 0,
        F: data.grade_f ?? 0,
      },
      controlAdoption: {
        httpsRedirect: toPercent(data.cnt_https_redirect, total),
        hsts: toPercent(data.cnt_hsts, total),
        csp: toPercent(data.cnt_csp, total),
        spf: toPercent(data.cnt_spf, total),
        dmarc: toPercent(data.cnt_dmarc, total),
        caa: toPercent(data.cnt_caa, total),
        dnssec: toPercent(data.cnt_dnssec, total),
      },
    };
  } catch {
    return createEmptyTelemetryStats(false);
  }
}
