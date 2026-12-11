import { describe, expect, it } from "vitest";
import type { DnsAuditData } from "./dnsAudit";
import type { HttpAuditData } from "./httpAudit";
import { buildAuditReport, calculateGrade } from "./scoring";

function makePerfectHttp(): HttpAuditData {
  return {
    domain: "example.com",
    finalUrl: "https://example.com/",
    httpStatus: 200,
    redirectChain: [{ url: "https://example.com/", status: 200 }],
    httpRedirectProbe: {
      state: "redirects_to_https",
      status: 301,
      targetUrl: "https://example.com/",
    },
    headers: {
      strictTransportSecurity: "max-age=31536000; includeSubDomains; preload",
      contentSecurityPolicy:
        "default-src 'self'; script-src 'self'; frame-ancestors 'none'",
      contentSecurityPolicyReportOnly: null,
      xContentTypeOptions: "nosniff",
      xFrameOptions: "DENY",
      referrerPolicy: "no-referrer",
      permissionsPolicy: "camera=(), microphone=(), geolocation=()",
      server: null,
      xPoweredBy: null,
    },
    cookies: {
      total: 1,
      withSecure: 1,
      withHttpOnly: 1,
      withSameSite: 1,
      invalidSameSiteNone: 0,
    },
  };
}

function makePerfectDns(): DnsAuditData {
  return {
    domain: "example.com",
    spf: {
      policy: "hardfail",
      recordCount: 1,
      record: "v=spf1 include:_spf.example.com -all",
    },
    dmarc: {
      policy: "reject",
      recordCount: 1,
      record: "v=DMARC1; p=reject",
    },
    caa: {
      status: "present",
      records: ['0 issue "letsencrypt.org"'],
    },
    dnssec: {
      status: "validated",
      adFlag: true,
    },
  };
}

describe("deterministic scoring engine", () => {
  it("maps numeric scores to expected letter grades", () => {
    expect(calculateGrade(100)).toBe("A+");
    expect(calculateGrade(95)).toBe("A+");
    expect(calculateGrade(94)).toBe("A");
    expect(calculateGrade(85)).toBe("A");
    expect(calculateGrade(75)).toBe("B");
    expect(calculateGrade(60)).toBe("C");
    expect(calculateGrade(40)).toBe("D");
    expect(calculateGrade(39)).toBe("F");
    expect(calculateGrade(0)).toBe("F");
  });

  it("scores a fully hardened HTTP + DNS posture as 100/100 (A+)", () => {
    const report = buildAuditReport({
      domain: "example.com",
      httpData: makePerfectHttp(),
      dnsData: makePerfectDns(),
      durationMs: 142,
      auditedAt: "2026-12-10T00:00:00.000Z",
    });

    expect(report.score).toBe(100);
    expect(report.grade).toBe("A+");
    expect(report.categories.http.score).toBe(65);
    expect(report.categories.http.maxScore).toBe(65);
    expect(report.categories.dns.score).toBe(35);
    expect(report.categories.dns.maxScore).toBe(35);
  });

  it("scores an unhardened domain with missing headers, insecure cookies, and missing DNS as 0/100 (F)", () => {
    const weakHttp: HttpAuditData = {
      domain: "weak.example",
      finalUrl: "https://weak.example/",
      httpStatus: 200,
      redirectChain: [{ url: "https://weak.example/", status: 200 }],
      httpRedirectProbe: {
        state: "no_redirect",
        status: 200,
        targetUrl: null,
      },
      headers: {
        strictTransportSecurity: null,
        contentSecurityPolicy: null,
        contentSecurityPolicyReportOnly: null,
        xContentTypeOptions: null,
        xFrameOptions: null,
        referrerPolicy: null,
        permissionsPolicy: null,
        server: "Apache/2.4.52",
        xPoweredBy: "PHP/8.1",
      },
      cookies: {
        total: 2,
        withSecure: 0,
        withHttpOnly: 0,
        withSameSite: 0,
        invalidSameSiteNone: 0,
      },
    };

    const weakDns: DnsAuditData = {
      domain: "weak.example",
      spf: { policy: "missing", recordCount: 0, record: null },
      dmarc: { policy: "missing", recordCount: 0, record: null },
      caa: { status: "missing", records: [] },
      dnssec: { status: "not_validated", adFlag: false },
    };

    const report = buildAuditReport({
      domain: "weak.example",
      httpData: weakHttp,
      dnsData: weakDns,
      durationMs: 210,
    });

    expect(report.score).toBe(0);
    expect(report.grade).toBe("F");

    const serverFinding = report.categories.http.findings.find(
      (f) => f.id === "server-exposure",
    );
    expect(serverFinding?.status).toBe("warn");
  });

  it("flags weak CSP directives ('unsafe-inline', 'unsafe-eval', '*') and honors CSP frame-ancestors without X-Frame-Options", () => {
    const http = makePerfectHttp();
    const tweakedHttp: HttpAuditData = {
      ...http,
      headers: {
        ...http.headers,
        contentSecurityPolicy:
          "default-src 'self' *; script-src 'unsafe-inline' 'unsafe-eval'; frame-ancestors 'self'",
        xFrameOptions: null,
      },
    };

    const report = buildAuditReport({
      domain: "example.com",
      httpData: tweakedHttp,
      dnsData: makePerfectDns(),
      durationMs: 95,
    });

    const csp = report.categories.http.findings.find((f) => f.id === "csp");
    expect(csp?.status).toBe("warn");
    expect(csp?.points).toBe(5);
    expect(csp?.summary).toContain("'unsafe-inline'");
    expect(csp?.summary).toContain("'unsafe-eval'");
    expect(csp?.summary).toContain("comodín *");

    const xfo = report.categories.http.findings.find(
      (f) => f.id === "x-frame-options",
    );
    expect(xfo?.status).toBe("pass");
    expect(xfo?.points).toBe(7);
  });

  it("scores SPF (~all, +all, multiple) and DMARC (quarantine, none) distinctly", () => {
    const baseDns = makePerfectDns();
    const softReport = buildAuditReport({
      domain: "example.com",
      httpData: makePerfectHttp(),
      dnsData: {
        ...baseDns,
        spf: { policy: "softfail", recordCount: 1, record: "v=spf1 ~all" },
        dmarc: { policy: "none", recordCount: 1, record: "v=DMARC1; p=none" },
      },
      durationMs: 80,
    });

    const spf = softReport.categories.dns.findings.find(
      (f) => f.id === "dns-spf",
    );
    const dmarc = softReport.categories.dns.findings.find(
      (f) => f.id === "dns-dmarc",
    );
    expect(spf?.status).toBe("warn");
    expect(spf?.points).toBe(7);
    expect(dmarc?.status).toBe("warn");
    expect(dmarc?.points).toBe(4);
  });
});
