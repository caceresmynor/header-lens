import { describe, expect, it } from "vitest";
import type { AuditReport, FindingStatus } from "../shared/auditTypes";
import { exportReportToCsv, exportReportToMarkdown } from "../utils/exporters";
import {
  buildConsolidatedCloudflareHeaders,
  getRemediationForFinding,
  getSubdomainDnsNotice,
} from "../utils/remediation";
import {
  API_ERROR_CODES,
  detectInitialLocale,
  en,
  es,
  FINDING_IDS,
  LOCALE_STORAGE_KEY,
  localizeErrorMessage,
  localizeReport,
  persistLocale,
} from "./index";

function createMemoryStorage(initial?: Record<string, string>) {
  const map = new Map<string, string>(Object.entries(initial ?? {}));
  return {
    getItem(key: string): string | null {
      return map.get(key) ?? null;
    },
    setItem(key: string, value: string): void {
      map.set(key, value);
    },
  };
}

function makeCachedReport(): AuditReport {
  return {
    domain: "app.example.com",
    finalUrl: "https://app.example.com/",
    httpStatus: 200,
    score: 74,
    grade: "C",
    durationMs: 120,
    auditedAt: "2026-12-18T12:00:00.000Z",
    redirectChain: [
      { url: "https://example.com/", status: 301 },
      { url: "https://app.example.com/", status: 200 },
    ],
    cache: {
      hit: true,
      ttlSeconds: 600,
      cachedAt: "2026-12-18T12:00:00.000Z",
    },
    categories: {
      http: {
        score: 48,
        maxScore: 65,
        findings: [
          {
            id: "http-redirect",
            category: "http",
            title: "Redirección HTTP → HTTPS",
            status: "pass",
            points: 8,
            maxPoints: 8,
            observed: "301 → https://app.example.com/",
            summary:
              "El tráfico HTTP sin cifrar redirige correctamente a una ubicación HTTPS pública.",
          },
          {
            id: "hsts",
            category: "http",
            title: "Strict-Transport-Security (HSTS)",
            status: "pass",
            points: 12,
            maxPoints: 12,
            observed: "max-age=31536000; includeSubDomains; preload",
            summary:
              "HSTS sólido con max-age >= 180 días, includeSubDomains y directiva preload.",
          },
          {
            id: "csp",
            category: "http",
            title: "Content-Security-Policy (CSP)",
            status: "warn",
            points: 7,
            maxPoints: 14,
            observed: "=cmd|' /C calc'!A0; default-src 'self' 'unsafe-inline'",
            summary:
              "CSP presente pero debilita la mitigación XSS al permitir: 'unsafe-inline'.",
          },
          {
            id: "set-cookie",
            category: "http",
            title: "Banderas de Set-Cookie",
            status: "pass",
            points: 4,
            maxPoints: 4,
            observed: "Sin cookies en la respuesta inicial",
            summary:
              "La respuesta inicial no establece cookies (menor superficie de exposición).",
          },
        ],
      },
      dns: {
        score: 26,
        maxScore: 35,
        findings: [
          {
            id: "dns-spf",
            category: "dns",
            title: "SPF (Sender Policy Framework)",
            status: "pass",
            points: 10,
            maxPoints: 10,
            observed: "v=spf1 include:_spf.example.com -all",
            summary:
              "Registro SPF único con política estricta -all (HardFail) contra remitentes no autorizados.",
          },
          {
            id: "dns-dmarc",
            category: "dns",
            title: "DMARC (_dmarc)",
            status: "warn",
            points: 4,
            maxPoints: 12,
            observed: "v=DMARC1; p=none",
            summary:
              "DMARC está en modo monitoreo (p=none) sin aplicar bloqueo contra suplantación.",
          },
          {
            id: "dns-caa",
            category: "dns",
            title: "CAA (Certification Authority Authorization)",
            status: "pass",
            points: 7,
            maxPoints: 7,
            observed: '0 issue "letsencrypt.org"',
            summary:
              "Registros CAA presentes para restringir qué autoridades pueden emitir certificados TLS.",
          },
          {
            id: "dns-dnssec",
            category: "dns",
            title: "DNSSEC (Bandera AD)",
            status: "warn",
            points: 0,
            maxPoints: 6,
            observed: "AD=false",
            summary:
              "DNSSEC no validado (AD=false); el dominio no cuenta con firma DNSSEC verificada en la cadena.",
          },
        ],
      },
    },
  };
}

describe("i18n (ES / EN)", () => {
  describe("auto-detection & localStorage persistence", () => {
    it("detects es for es-GT / es and en for en-US / fr-FR when no saved preference exists", () => {
      const emptyStorage = createMemoryStorage();
      expect(detectInitialLocale(emptyStorage, "es-GT")).toBe("es");
      expect(detectInitialLocale(emptyStorage, "es")).toBe("es");
      expect(detectInitialLocale(emptyStorage, "ES-MX")).toBe("es");
      expect(detectInitialLocale(emptyStorage, "en-US")).toBe("en");
      expect(detectInitialLocale(emptyStorage, "fr-FR")).toBe("en");
      expect(detectInitialLocale(emptyStorage, "")).toBe("en");
    });

    it("prioritizes persisted preference in localStorage and ignores invalid values", () => {
      const storage = createMemoryStorage();
      persistLocale("en", storage);
      expect(storage.getItem(LOCALE_STORAGE_KEY)).toBe("en");
      expect(detectInitialLocale(storage, "es-GT")).toBe("en");

      persistLocale("es", storage);
      expect(detectInitialLocale(storage, "en-US")).toBe("es");

      const invalidStorage = createMemoryStorage({
        [LOCALE_STORAGE_KEY]: "de",
      });
      expect(detectInitialLocale(invalidStorage, "es-GT")).toBe("es");
      expect(detectInitialLocale(invalidStorage, "fr-FR")).toBe("en");
    });

    it("falls back cleanly to navigator.language when storage throws", () => {
      const throwingStorage = {
        getItem(): string | null {
          throw new Error("SecurityError");
        },
        setItem(): void {
          throw new Error("QuotaExceededError");
        },
      };

      expect(detectInitialLocale(throwingStorage, "es-GT")).toBe("es");
      expect(detectInitialLocale(throwingStorage, "en-GB")).toBe("en");
      expect(() => persistLocale("en", throwingStorage)).not.toThrow();
    });
  });

  describe("100% dictionary parity between es and en", () => {
    it("has non-empty titles, summaries for all statuses, and remediation summaries for every HTTP/DNS finding", () => {
      const statuses: readonly FindingStatus[] = ["pass", "warn", "fail", "info"];

      for (const id of FINDING_IDS) {
        const esEntry = es.findings[id];
        const enEntry = en.findings[id];

        expect(esEntry.title.trim().length).toBeGreaterThan(0);
        expect(enEntry.title.trim().length).toBeGreaterThan(0);
        expect(esEntry.remediationSummary.trim().length).toBeGreaterThan(0);
        expect(enEntry.remediationSummary.trim().length).toBeGreaterThan(0);

        for (const status of statuses) {
          expect(esEntry.summaries[status].trim().length).toBeGreaterThan(0);
          expect(enEntry.summaries[status].trim().length).toBeGreaterThan(0);
        }
      }
    });

    it("has non-empty localized messages for every backend API error code", () => {
      for (const code of API_ERROR_CODES) {
        const esMsg = localizeErrorMessage(code, "fallback", "es");
        const enMsg = localizeErrorMessage(code, "fallback", "en");

        expect(esMsg.trim().length).toBeGreaterThan(0);
        expect(enMsg.trim().length).toBeGreaterThan(0);
        expect(esMsg).not.toBe("fallback");
        expect(enMsg).not.toBe("fallback");
      }

      expect(localizeErrorMessage("UNKNOWN_CODE", "raw error", "en")).toBe(
        "raw error",
      );
    });
  });

  describe("instant translation over cached KV reports without mutation", () => {
    it("translates cached reports to en and es instantaneously without mutating the source object or raw technical values", () => {
      const original = makeCachedReport();
      const snapshotBefore = JSON.stringify(original);

      const enReport = localizeReport(original, "en");
      const esReport = localizeReport(original, "es");

      // Source report (e.g. from KV cache) is never mutated
      expect(JSON.stringify(original)).toBe(snapshotBefore);

      // Cache metadata, scores, redirect chain, and raw technical values stay intact
      expect(enReport.cache).toEqual(original.cache);
      expect(enReport.score).toBe(74);
      expect(enReport.redirectChain).toEqual(original.redirectChain);

      const enRedirect = enReport.categories.http.findings[0];
      expect(enRedirect?.title).toBe("HTTP → HTTPS Redirect");
      expect(enRedirect?.observed).toBe("301 → https://app.example.com/");

      const enHsts = enReport.categories.http.findings[1];
      expect(enHsts?.observed).toBe(
        "max-age=31536000; includeSubDomains; preload",
      );
      expect(enHsts?.summary).toContain("preload");

      const enCookies = enReport.categories.http.findings[3];
      expect(enCookies?.title).toBe("Set-Cookie Flags");
      expect(enCookies?.observed).toBe("No cookies in initial response");

      const enSpf = enReport.categories.dns.findings[0];
      expect(enSpf?.observed).toBe("v=spf1 include:_spf.example.com -all");

      const enDnssec = enReport.categories.dns.findings[3];
      expect(enDnssec?.title).toBe("DNSSEC (AD Flag)");
      expect(enDnssec?.observed).toBe("AD=false");

      const esDnssec = esReport.categories.dns.findings[3];
      expect(esDnssec?.title).toBe("DNSSEC (Bandera AD)");
      expect(esDnssec?.observed).toBe("AD=false");
    });

    it("localizes remediation guides, consolidated headers comment, and subdomain DNS notices in en", () => {
      const report = makeCachedReport();
      const cspFinding = report.categories.http.findings[2]!;
      const guide = getRemediationForFinding(cspFinding, report.domain, "en");
      expect(guide?.summary).toContain("Content-Security-Policy");

      const consolidated = buildConsolidatedCloudflareHeaders(report, "en");
      expect(consolidated).toContain("Suggested HTTP remediation");

      const notice = getSubdomainDnsNotice("demo.workers.dev", "en");
      expect(notice).toContain("shared-platform subdomain");
      expect(notice).toContain(".workers.dev");
    });
  });

  describe("localized exporters preserving CWE-1236 protection", () => {
    it("exports Markdown and CSV in both es and en while neutralizing CSV Formula Injection", () => {
      const report = makeCachedReport();

      const mdEs = exportReportToMarkdown(report, "es");
      expect(mdEs).toContain("# Auditoría de postura HTTP y DNS: app.example.com");
      expect(mdEs).toContain("| Estado | Control | Puntos | Valor observado | Resumen |");

      const mdEn = exportReportToMarkdown(report, "en");
      expect(mdEn).toContain("# HTTP & DNS Security Posture Audit: app.example.com");
      expect(mdEn).toContain("| Status | Control | Points | Observed value | Summary |");
      expect(mdEn).toContain("HTTP → HTTPS Redirect");

      const csvEs = exportReportToCsv(report, "es");
      expect(csvEs.startsWith("\uFEFF")).toBe(true);
      expect(csvEs).toContain("Dominio,Puntaje,Calificación,Categoría");
      expect(csvEs).toContain(
        ", '=cmd|' /C calc'!A0; default-src 'self' 'unsafe-inline',".replace(
          ", ",
          ",",
        ),
      );

      const csvEn = exportReportToCsv(report, "en");
      expect(csvEn.startsWith("\uFEFF")).toBe(true);
      expect(csvEn).toContain("Domain,Score,Grade,Category,ID,Control,Status");
      expect(csvEn).toContain(
        ",'=cmd|' /C calc'!A0; default-src 'self' 'unsafe-inline',",
      );
      expect(csvEn).toContain("HTTP → HTTPS Redirect");
    });
  });
});
