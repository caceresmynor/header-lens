import { describe, expect, it } from "vitest";
import type { AuditReport } from "../shared/auditTypes";
import {
  buildExportFilename,
  escapeCsvCell,
  escapeMarkdownCell,
  exportReportToCsv,
  exportReportToJson,
  exportReportToMarkdown,
  neutralizeCsvFormula,
} from "./exporters";

function makeSampleReport(overrides?: Partial<AuditReport>): AuditReport {
  return {
    domain: "example.com",
    finalUrl: "https://example.com/",
    httpStatus: 200,
    score: 62,
    grade: "C",
    durationMs: 145,
    auditedAt: "2026-12-10T20:00:00.000Z",
    redirectChain: [{ url: "https://example.com/", status: 200 }],
    categories: {
      http: {
        score: 40,
        maxScore: 65,
        findings: [
          {
            id: "hsts",
            category: "http",
            title: "Strict-Transport-Security (HSTS)",
            status: "fail",
            points: 0,
            maxPoints: 12,
            observed: null,
            summary: "Falta cabecera HSTS.",
          },
          {
            id: "csp",
            category: "http",
            title: "Content-Security-Policy (CSP)",
            status: "warn",
            points: 7,
            maxPoints: 14,
            observed: "=cmd|' /C calc'!A0 | default-src 'self',\n\"quoted\"",
            summary: "CSP con directiva débil | revisar.",
          },
          {
            id: "x-content-type-options",
            category: "http",
            title: "X-Content-Type-Options",
            status: "pass",
            points: 8,
            maxPoints: 8,
            observed: "nosniff",
            summary: "Configurada en nosniff.",
          },
        ],
      },
      dns: {
        score: 22,
        maxScore: 35,
        findings: [
          {
            id: "dns-spf",
            category: "dns",
            title: "SPF (Sender Policy Framework)",
            status: "pass",
            points: 10,
            maxPoints: 10,
            observed: "v=spf1 -all",
            summary: "Registro SPF estricto.",
          },
          {
            id: "dns-dmarc",
            category: "dns",
            title: "DMARC (_dmarc)",
            status: "fail",
            points: 0,
            maxPoints: 12,
            observed: "+SUM(1,1)",
            summary: "Sin política DMARC válida.",
          },
        ],
      },
    },
    ...overrides,
  };
}

describe("safe exporters (Markdown, JSON, CSV CWE-1236)", () => {
  describe("CSV Formula Injection neutralization (CWE-1236)", () => {
    it("prefixes formula payloads starting with =, +, -, @, tab, CR, or leading spaces before =", () => {
      const payloads: readonly string[] = [
        "=cmd|' /C calc'!A0",
        "+SUM(1,1)",
        "-2+3",
        "@SUM(1+1)",
        "\t=1+1",
        "\r=1+1",
        "   =1+1",
        "  \t+HYPERLINK(\"https://evil.example\")",
        "\u0000=1+1",
      ];

      for (const payload of payloads) {
        const neutralized = neutralizeCsvFormula(payload);
        expect(neutralized.startsWith("'")).toBe(true);
        expect(neutralized).toBe(`'${payload}`);
      }
    });

    it("does not alter benign cell values", () => {
      expect(neutralizeCsvFormula("nosniff")).toBe("nosniff");
      expect(neutralizeCsvFormula("example.com")).toBe("example.com");
      expect(neutralizeCsvFormula("100")).toBe("100");
      expect(neutralizeCsvFormula("A+")).toBe("A+");
      expect(neutralizeCsvFormula("")).toBe("");
    });

    it("applies RFC 4180 quoting for commas, double quotes, and newlines after formula neutralization", () => {
      expect(escapeCsvCell('=cmd|"a,b"\nnext')).toBe(`"'=cmd|""a,b""\nnext"`);
      expect(escapeCsvCell("a,b")).toBe('"a,b"');
      expect(escapeCsvCell('say "hi"')).toBe('"say ""hi"""');
      expect(escapeCsvCell("line1\nline2")).toBe('"line1\nline2"');
    });

    it("exports UTF-8 BOM CSV and neutralizes malicious observed values inside the report", () => {
      const csv = exportReportToCsv(makeSampleReport());

      expect(csv.startsWith("\uFEFF")).toBe(true);
      expect(csv).toContain("Dominio,Puntaje,Calificación,Categoría,ID");
      expect(csv).toContain(`"'=cmd|' /C calc'!A0 | default-src 'self',\n""quoted"""`);
      expect(csv).toContain(`"'+SUM(1,1)"`);
      expect(csv.includes("\r\n")).toBe(true);
    });
  });

  describe("Markdown exporter", () => {
    it("escapes pipes and line breaks so Markdown tables stay valid", () => {
      expect(escapeMarkdownCell("a | b\nc | d")).toBe("a \\| b c \\| d");
    });

    it("generates structured Markdown with escaped cells and consolidated _headers remediation", () => {
      const md = exportReportToMarkdown(makeSampleReport());

      expect(md).toContain("# Auditoría de postura HTTP y DNS: example.com");
      expect(md).toContain("**Puntaje global:** 62/100 (**C**)");
      expect(md).toContain("## Cabeceras HTTP (40/65 pts)");
      expect(md).toContain("## Postura DNS (22/35 pts)");
      // Pipes inside observed values are escaped cleanly
      expect(md).toContain("=cmd\\|' /C calc'!A0 \\| default-src");
      expect(md).toContain("CSP presente pero debilita la mitigación XSS");
      // Consolidated remediation block included
      expect(md).toContain("## Bloque sugerido de remediación (`public/_headers`)");
      expect(md).toContain("Strict-Transport-Security:");
      expect(md).toContain("Content-Security-Policy:");
      // Passing header is omitted from consolidated remediation
      expect(md).not.toContain("  X-Content-Type-Options: nosniff");
    });
  });

  describe("JSON exporter & filenames", () => {
    it("serializes valid pretty-printed JSON round-tripping the AuditReport", () => {
      const report = makeSampleReport();
      const json = exportReportToJson(report);

      expect(json.endsWith("\n")).toBe(true);
      expect(json).toContain('  "domain": "example.com"');
      expect(JSON.parse(json)).toEqual(report);
    });

    it("builds safe export filenames with domain and date", () => {
      expect(
        buildExportFilename(
          "sub.example.com",
          "csv",
          "2026-12-10T20:00:00.000Z",
        ),
      ).toBe("header-lens-sub.example.com-2026-12-10.csv");
    });
  });
});
