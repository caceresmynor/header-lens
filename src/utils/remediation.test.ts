import { describe, expect, it } from "vitest";
import type { AuditFinding, AuditReport } from "../shared/auditTypes";
import {
  buildConsolidatedCloudflareHeaders,
  getRemediationForFinding,
  getSubdomainDnsNotice,
} from "./remediation";

function makeFinding(
  id: string,
  category: "http" | "dns",
  status: "pass" | "warn" | "fail" | "info",
): AuditFinding {
  return {
    id,
    category,
    title: id,
    status,
    points: status === "pass" ? 10 : 0,
    maxPoints: 10,
    observed: null,
    summary: "test",
  };
}

function makeReport(httpFindings: readonly AuditFinding[]): AuditReport {
  return {
    domain: "app.example.com",
    finalUrl: "https://app.example.com/",
    httpStatus: 200,
    score: 50,
    grade: "D",
    durationMs: 120,
    auditedAt: "2026-12-10T20:00:00.000Z",
    redirectChain: [{ url: "https://app.example.com/", status: 200 }],
    categories: {
      http: { score: 25, maxScore: 65, findings: httpFindings },
      dns: { score: 25, maxScore: 35, findings: [] },
    },
  };
}

describe("remediation engine", () => {
  it("returns null for pass and info findings", () => {
    expect(
      getRemediationForFinding(makeFinding("hsts", "http", "pass"), "example.com"),
    ).toBeNull();
    expect(
      getRemediationForFinding(
        makeFinding("server-exposure", "http", "info"),
        "example.com",
      ),
    ).toBeNull();
  });

  it("provides Cloudflare, Hono, and Nginx snippets for every actionable HTTP finding", () => {
    const httpIds = [
      "http-redirect",
      "hsts",
      "csp",
      "x-content-type-options",
      "x-frame-options",
      "referrer-policy",
      "permissions-policy",
      "set-cookie",
      "server-exposure",
    ];

    for (const id of httpIds) {
      const guide = getRemediationForFinding(
        makeFinding(id, "http", "fail"),
        "example.com",
      );
      expect(guide).not.toBeNull();
      const platforms = guide?.snippets.map((s) => s.platform);
      expect(platforms).toEqual(["cloudflare", "hono", "nginx"]);
      for (const snippet of guide?.snippets ?? []) {
        expect(snippet.code.trim().length).toBeGreaterThan(0);
      }
    }
  });

  it("provides Cloudflare DNS snippets tailored to the domain for actionable DNS findings", () => {
    for (const id of ["dns-spf", "dns-dmarc", "dns-caa", "dns-dnssec"]) {
      const guide = getRemediationForFinding(
        makeFinding(id, "dns", "warn"),
        "secure.example.com",
      );
      expect(guide).not.toBeNull();
      expect(guide?.snippets).toHaveLength(1);
      expect(guide?.snippets[0]?.platform).toBe("cloudflare");
      expect(guide?.snippets[0]?.code).toContain("secure.example.com");
    }
  });

  it("builds a consolidated public/_headers block containing only missing or weak headers", () => {
    const report = makeReport([
      makeFinding("hsts", "http", "fail"),
      makeFinding("csp", "http", "warn"),
      makeFinding("x-content-type-options", "http", "pass"),
      makeFinding("referrer-policy", "http", "fail"),
      makeFinding("server-exposure", "http", "warn"),
    ]);

    const block = buildConsolidatedCloudflareHeaders(report);
    expect(block).not.toBeNull();
    expect(block).toContain("# public/_headers");
    expect(block).toContain("/*");
    expect(block).toContain("Strict-Transport-Security:");
    expect(block).toContain("Content-Security-Policy:");
    expect(block).toContain("Referrer-Policy:");
    expect(block).toContain("! X-Powered-By");
    expect(block).not.toContain("X-Content-Type-Options:");
  });

  it("returns null for consolidated _headers when all static HTTP headers pass", () => {
    const report = makeReport([
      makeFinding("hsts", "http", "pass"),
      makeFinding("csp", "http", "pass"),
      makeFinding("x-content-type-options", "http", "pass"),
    ]);
    expect(buildConsolidatedCloudflareHeaders(report)).toBeNull();
  });

  it("returns contextual DNS notice for subdomains and shared hosting platforms, and null for root domains", () => {
    expect(getSubdomainDnsNotice("example.com")).toBeNull();
    expect(getSubdomainDnsNotice("cloudflare.com")).toBeNull();

    const workersNotice = getSubdomainDnsNotice("header-lens.user.workers.dev");
    expect(workersNotice).not.toBeNull();
    expect(workersNotice).toContain(".workers.dev");

    const pagesNotice = getSubdomainDnsNotice("demo.pages.dev");
    expect(pagesNotice).not.toBeNull();
    expect(pagesNotice).toContain(".pages.dev");

    const vercelNotice = getSubdomainDnsNotice("site.vercel.app");
    expect(vercelNotice).not.toBeNull();
    expect(vercelNotice).toContain(".vercel.app");

    const genericSubdomainNotice = getSubdomainDnsNotice("api.example.com");
    expect(genericSubdomainNotice).not.toBeNull();
    expect(genericSubdomainNotice).toContain("subdominio");
  });
});
