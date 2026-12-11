export type FindingStatus = "pass" | "warn" | "fail" | "info";

export type AuditCategory = "http" | "dns";

export type AuditGrade = "A+" | "A" | "B" | "C" | "D" | "F";

export interface AuditFinding {
  readonly id: string;
  readonly category: AuditCategory;
  readonly title: string;
  readonly status: FindingStatus;
  readonly points: number;
  readonly maxPoints: number;
  readonly observed: string | null;
  readonly summary: string;
}

export interface RedirectHop {
  readonly url: string;
  readonly status: number;
}

export interface CategoryAuditResult {
  readonly score: number;
  readonly maxScore: number;
  readonly findings: readonly AuditFinding[];
}

export interface AuditCacheMetadata {
  readonly hit: boolean;
  readonly ttlSeconds: number;
  readonly cachedAt: string | null;
}

export interface AuditReport {
  readonly domain: string;
  readonly finalUrl: string;
  readonly httpStatus: number;
  readonly score: number;
  readonly grade: AuditGrade;
  readonly durationMs: number;
  readonly auditedAt: string;
  readonly redirectChain: readonly RedirectHop[];
  readonly categories: {
    readonly http: CategoryAuditResult;
    readonly dns: CategoryAuditResult;
  };
  readonly cache?: AuditCacheMetadata;
}

export interface AuditErrorPayload {
  readonly code: string;
  readonly error: string;
}

export interface RuntimeCapabilities {
  readonly cache: boolean;
  readonly telemetry: boolean;
  readonly turnstile: boolean;
}

export interface HealthResponse {
  readonly status: "ok";
  readonly service: string;
  readonly version: string;
  readonly capabilities: RuntimeCapabilities;
  readonly turnstileSiteKey: string | null;
}

export interface GradeDistribution {
  readonly "A+": number;
  readonly A: number;
  readonly B: number;
  readonly C: number;
  readonly D: number;
  readonly F: number;
}

export interface ControlAdoptionRates {
  readonly httpsRedirect: number;
  readonly hsts: number;
  readonly csp: number;
  readonly spf: number;
  readonly dmarc: number;
  readonly caa: number;
  readonly dnssec: number;
}

export interface TelemetryStatsResponse {
  readonly enabled: boolean;
  readonly totalAudits: number;
  readonly averageScore: number | null;
  readonly gradeDistribution: GradeDistribution;
  readonly controlAdoption: ControlAdoptionRates;
}
