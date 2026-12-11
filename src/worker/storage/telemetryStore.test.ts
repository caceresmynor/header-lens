import { describe, expect, it, vi } from "vitest";
import type { AuditReport } from "../../shared/auditTypes";
import {
  extractAnonymousTelemetry,
  getTelemetryStats,
  recordAuditTelemetry,
} from "./telemetryStore";

function makeAuditReport(domain: string): AuditReport {
  return {
    domain,
    finalUrl: `https://${domain}/`,
    httpStatus: 200,
    score: 88,
    grade: "A",
    durationMs: 130,
    auditedAt: "2026-12-10T21:10:00.000Z",
    redirectChain: [{ url: `https://${domain}/`, status: 200 }],
    categories: {
      http: {
        score: 58,
        maxScore: 65,
        findings: [
          {
            id: "http-redirect",
            category: "http",
            title: "Redirección HTTP -> HTTPS",
            status: "pass",
            points: 8,
            maxPoints: 8,
            observed: "301",
            summary: "ok",
          },
          {
            id: "hsts",
            category: "http",
            title: "HSTS",
            status: "pass",
            points: 12,
            maxPoints: 12,
            observed: "max-age=31536000; includeSubDomains",
            summary: "ok",
          },
          {
            id: "csp",
            category: "http",
            title: "CSP",
            status: "warn",
            points: 7,
            maxPoints: 14,
            observed: "default-src 'self' 'unsafe-inline'",
            summary: "warn",
          },
        ],
      },
      dns: {
        score: 30,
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
            summary: "ok",
          },
          {
            id: "dns-dmarc",
            category: "dns",
            title: "DMARC",
            status: "pass",
            points: 12,
            maxPoints: 12,
            observed: "v=DMARC1; p=reject",
            summary: "ok",
          },
          {
            id: "dns-caa",
            category: "dns",
            title: "CAA",
            status: "warn",
            points: 0,
            maxPoints: 7,
            observed: null,
            summary: "missing",
          },
          {
            id: "dns-dnssec",
            category: "dns",
            title: "DNSSEC",
            status: "pass",
            points: 6,
            maxPoints: 6,
            observed: "AD=true",
            summary: "ok",
          },
        ],
      },
    },
  };
}

describe("telemetryStore (Cloudflare D1 Zero-PII)", () => {
  it("extracts strictly anonymous fields and never passes the audited domain into SQL bind parameters", async () => {
    const secretDomain = "sensitive-internal-portal.example.com";
    const report = makeAuditReport(secretDomain);

    const row = extractAnonymousTelemetry(report);
    expect(row).toEqual({
      createdAt: "2026-12-10T21:10:00.000Z",
      score: 88,
      httpScore: 58,
      dnsScore: 30,
      grade: "A",
      isSubdomain: 1,
      hasHttpsRedirect: 1,
      hasHsts: 1,
      hasCsp: 0,
      hasSpf: 1,
      hasDmarc: 1,
      hasCaa: 0,
      hasDnssec: 1,
    });
    expect(JSON.stringify(row)).not.toContain(secretDomain);
    expect(JSON.stringify(row)).not.toContain("sensitive-internal-portal");

    let boundValues: unknown[] = [];
    const runSpy = vi.fn(async () => ({ success: true }));
    const bindSpy = vi.fn((...values: unknown[]) => {
      boundValues = values;
      return { run: runSpy };
    });
    const prepareSpy = vi.fn((sql: string) => {
      expect(sql).not.toContain(secretDomain);
      return { bind: bindSpy };
    });

    const mockDb = { prepare: prepareSpy } as unknown as D1Database;

    await recordAuditTelemetry(mockDb, report);

    expect(prepareSpy).toHaveBeenCalledTimes(1);
    expect(bindSpy).toHaveBeenCalledTimes(1);
    expect(runSpy).toHaveBeenCalledTimes(1);
    expect(boundValues).toHaveLength(13);
    expect(JSON.stringify(boundValues)).not.toContain(secretDomain);
    expect(JSON.stringify(boundValues)).not.toContain("example.com");
  });

  it("computes aggregate stats from D1 SQL rows", async () => {
    const mockDb = {
      prepare: vi.fn(() => ({
        first: vi.fn(async () => ({
          total_audits: 20,
          avg_score: 76.5,
          grade_a_plus: 4,
          grade_a: 6,
          grade_b: 5,
          grade_c: 3,
          grade_d: 1,
          grade_f: 1,
          cnt_https_redirect: 18,
          cnt_hsts: 15,
          cnt_csp: 10,
          cnt_spf: 16,
          cnt_dmarc: 12,
          cnt_caa: 8,
          cnt_dnssec: 5,
        })),
      })),
    } as unknown as D1Database;

    const stats = await getTelemetryStats(mockDb);
    expect(stats).toEqual({
      enabled: true,
      totalAudits: 20,
      averageScore: 76.5,
      gradeDistribution: {
        "A+": 4,
        A: 6,
        B: 5,
        C: 3,
        D: 1,
        F: 1,
      },
      controlAdoption: {
        httpsRedirect: 90,
        hsts: 75,
        csp: 50,
        spf: 80,
        dmarc: 60,
        caa: 40,
        dnssec: 25,
      },
    });
  });

  it("returns clean disabled fallback when D1 is unbound or throws on unmigrated tables", async () => {
    const disabled = await getTelemetryStats(undefined);
    expect(disabled.enabled).toBe(false);
    expect(disabled.totalAudits).toBe(0);
    expect(disabled.averageScore).toBeNull();

    const failingDb = {
      prepare: vi.fn(() => ({
        bind: vi.fn(() => ({
          run: vi.fn(async () => {
            throw new Error("no such table: audit_telemetry");
          }),
        })),
        first: vi.fn(async () => {
          throw new Error("no such table: audit_telemetry");
        }),
      })),
    } as unknown as D1Database;

    await expect(
      recordAuditTelemetry(failingDb, makeAuditReport("example.com")),
    ).resolves.toBeUndefined();

    const erroredStats = await getTelemetryStats(failingDb);
    expect(erroredStats.enabled).toBe(false);
    expect(erroredStats.totalAudits).toBe(0);
  });
});
