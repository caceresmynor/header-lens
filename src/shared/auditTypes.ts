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
}

export interface AuditErrorPayload {
  readonly code: string;
  readonly error: string;
}
