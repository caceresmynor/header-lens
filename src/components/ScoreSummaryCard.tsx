import {
  ArrowRight,
  Clock,
  Database,
  Download,
  FileCode2,
  FileSpreadsheet,
  FileText,
  Globe,
  Printer,
  Radio,
  Route,
} from "lucide-react";
import { getMessages, type Locale } from "../i18n";
import type { AuditGrade, AuditReport } from "../shared/auditTypes";
import {
  buildExportFilename,
  downloadTextFile,
  exportReportToCsv,
  exportReportToJson,
  exportReportToMarkdown,
} from "../utils/exporters";

interface ScoreSummaryCardProps {
  readonly report: AuditReport;
  readonly locale: Locale;
}

function getGradeStyles(grade: AuditGrade): string {
  switch (grade) {
    case "A+":
    case "A":
      return "border-[#10b981]/30 bg-emerald-950/40 text-emerald-300 print-badge-pass";
    case "B":
      return "border-[#38bdf8]/30 bg-sky-950/40 text-sky-300 print-badge-pass";
    case "C":
      return "border-[#f59e0b]/30 bg-amber-950/40 text-amber-300 print-badge-warn";
    case "D":
      return "border-orange-500/30 bg-orange-950/40 text-orange-300 print-badge-warn";
    case "F":
      return "border-[#f43f5e]/30 bg-rose-950/40 text-rose-300 print-badge-fail";
  }
}

function getBarColor(ratio: number): string {
  if (ratio >= 0.85) return "bg-[#10b981]";
  if (ratio >= 0.65) return "bg-[#38bdf8]";
  if (ratio >= 0.45) return "bg-[#f59e0b]";
  return "bg-[#f43f5e]";
}

function formatCacheTimestamp(iso: string | null, locale: Locale): string | null {
  if (iso === null) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleTimeString(locale === "es" ? "es" : "en", {
    hour: "2-digit",
    minute: "2-digit",
  });
}

export function ScoreSummaryCard({ report, locale }: ScoreSummaryCardProps) {
  const t = getMessages(locale).summary;

  const httpRatio =
    report.categories.http.maxScore > 0
      ? report.categories.http.score / report.categories.http.maxScore
      : 0;
  const dnsRatio =
    report.categories.dns.maxScore > 0
      ? report.categories.dns.score / report.categories.dns.maxScore
      : 0;

  const isCacheHit = report.cache?.hit === true;
  const cachedTimeLabel = formatCacheTimestamp(
    report.cache?.cachedAt ?? null,
    locale,
  );

  function handleExportMarkdown(): void {
    const content = exportReportToMarkdown(report, locale);
    const filename = buildExportFilename(report.domain, "md", report.auditedAt);
    downloadTextFile(filename, content, "text/markdown;charset=utf-8");
  }

  function handleExportJson(): void {
    const content = exportReportToJson(report);
    const filename = buildExportFilename(
      report.domain,
      "json",
      report.auditedAt,
    );
    downloadTextFile(filename, content, "application/json;charset=utf-8");
  }

  function handleExportCsv(): void {
    const content = exportReportToCsv(report, locale);
    const filename = buildExportFilename(
      report.domain,
      "csv",
      report.auditedAt,
    );
    downloadTextFile(filename, content, "text/csv;charset=utf-8");
  }

  function handleExportPdf(): void {
    window.print();
  }

  return (
    <section
      id="audit-summary"
      aria-label={t.sectionAriaLabel}
      className="print-surface print-avoid-break rounded-lg border border-[#1e2930] bg-[#0f1519] p-5 shadow-xl shadow-black/25 sm:p-6"
    >
      <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Globe
              className="h-4 w-4 shrink-0 text-[#94a3b8] print-text-muted"
              aria-hidden="true"
            />
            <h2 className="print-text-primary break-all font-mono text-lg font-semibold tracking-tight text-[#f1f5f9] sm:text-xl">
              {report.domain}
            </h2>
            <span className="print-badge-info rounded border border-[#1e2930] bg-[#0b1013] px-2 py-0.5 font-mono text-[11px] text-[#94a3b8]">
              HTTP {report.httpStatus}
            </span>
          </div>

          <div className="print-text-muted flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-[#94a3b8]">
            <span className="inline-flex items-center gap-1.5 font-mono">
              <Clock className="h-3.5 w-3.5 text-[#64748b]" aria-hidden="true" />
              {report.durationMs} ms
            </span>

            {isCacheHit ? (
              <span
                id="audit-cache-badge"
                className="print-badge-pass inline-flex items-center gap-1 rounded border border-[#38bdf8]/30 bg-sky-950/35 px-2 py-0.5 font-mono text-[11px] text-sky-300"
              >
                <Database className="h-3 w-3" aria-hidden="true" />
                <span>
                  {t.edgeCacheHit}
                  {cachedTimeLabel !== null ? ` · ${cachedTimeLabel}` : ""}
                </span>
              </span>
            ) : (
              <span
                id="audit-cache-badge"
                className="print-badge-info inline-flex items-center gap-1 rounded border border-[#1e2930] bg-[#0b1013] px-2 py-0.5 font-mono text-[11px] text-[#94a3b8]"
              >
                <Radio className="h-3 w-3 text-[#10b981]" aria-hidden="true" />
                <span>{t.liveScan}</span>
              </span>
            )}

            <span className="break-all font-mono text-[#64748b] print-text-muted">
              {report.finalUrl}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-4 self-start sm:self-center">
          <div className="text-left sm:text-right">
            <p className="print-text-muted text-[11px] font-medium uppercase tracking-wider text-[#64748b]">
              {t.globalScore}
            </p>
            <p className="print-text-primary font-mono text-2xl font-semibold tracking-tight text-[#f1f5f9]">
              {report.score}
              <span className="print-text-muted text-sm font-normal text-[#64748b]">
                {" "}
                / 100
              </span>
            </p>
          </div>
          <div
            aria-label={`${t.gradeAriaPrefix} ${report.grade}`}
            className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-lg border font-mono text-2xl font-bold tracking-tight ${getGradeStyles(report.grade)}`}
          >
            {report.grade}
          </div>
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-4 border-t border-[#1e2930] pt-5 sm:grid-cols-2">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="print-text-primary font-medium text-[#f1f5f9]">
              {t.httpCategory}
            </span>
            <span className="print-text-muted font-mono text-[#94a3b8]">
              {report.categories.http.score} / {report.categories.http.maxScore}{" "}
              {t.pts}
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#1e2930] print:bg-gray-200">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getBarColor(httpRatio)}`}
              style={{ width: `${Math.round(httpRatio * 100)}%` }}
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="print-text-primary font-medium text-[#f1f5f9]">
              {t.dnsCategory}
            </span>
            <span className="print-text-muted font-mono text-[#94a3b8]">
              {report.categories.dns.score} / {report.categories.dns.maxScore}{" "}
              {t.pts}
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-[#1e2930] print:bg-gray-200">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getBarColor(dnsRatio)}`}
              style={{ width: `${Math.round(dnsRatio * 100)}%` }}
            />
          </div>
        </div>
      </div>

      {report.redirectChain.length > 0 && (
        <div className="mt-5 border-t border-[#1e2930] pt-4">
          <div className="print-text-muted mb-2 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#64748b]">
            <Route className="h-3.5 w-3.5 text-[#64748b]" aria-hidden="true" />
            <span>
              {t.redirectChain} ({report.redirectChain.length}{" "}
              {report.redirectChain.length === 1 ? t.hopSingular : t.hopPlural})
            </span>
          </div>
          <ol className="flex flex-wrap items-center gap-2 font-mono text-xs">
            {report.redirectChain.map((hop, index) => (
              <li
                key={`${hop.url}-${index}`}
                className="flex min-w-0 items-center gap-2"
              >
                {index > 0 && (
                  <ArrowRight
                    className="h-3.5 w-3.5 shrink-0 text-[#64748b]"
                    aria-hidden="true"
                  />
                )}
                <span className="print-code-box inline-flex max-w-full items-center gap-1.5 rounded border border-[#1e2930] bg-[#0b1013] px-2 py-1 text-[#f1f5f9]">
                  <span className="shrink-0 text-[#10b981] print:text-emerald-700">
                    {hop.status}
                  </span>
                  <span className="truncate print:whitespace-normal print:break-all">
                    {hop.url}
                  </span>
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}

      <div className="no-print mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-[#1e2930] pt-4">
        <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#64748b]">
          <Download className="h-3.5 w-3.5 text-[#64748b]" aria-hidden="true" />
          <span>{t.exportLabel}</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            id="export-markdown"
            type="button"
            onClick={handleExportMarkdown}
            className="inline-flex items-center gap-1.5 rounded border border-[#1e2930] bg-[#0b1013] px-2.5 py-1.5 font-mono text-xs text-[#94a3b8] transition-colors hover:border-[#2d3d47] hover:text-[#f1f5f9]"
          >
            <FileText className="h-3.5 w-3.5 text-[#64748b]" aria-hidden="true" />
            <span>Markdown</span>
          </button>

          <button
            id="export-json"
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded border border-[#1e2930] bg-[#0b1013] px-2.5 py-1.5 font-mono text-xs text-[#94a3b8] transition-colors hover:border-[#2d3d47] hover:text-[#f1f5f9]"
          >
            <FileCode2 className="h-3.5 w-3.5 text-[#64748b]" aria-hidden="true" />
            <span>JSON</span>
          </button>

          <button
            id="export-csv"
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 rounded border border-[#1e2930] bg-[#0b1013] px-2.5 py-1.5 font-mono text-xs text-[#94a3b8] transition-colors hover:border-[#2d3d47] hover:text-[#f1f5f9]"
          >
            <FileSpreadsheet
              className="h-3.5 w-3.5 text-[#64748b]"
              aria-hidden="true"
            />
            <span>CSV</span>
          </button>

          <button
            id="export-pdf"
            type="button"
            onClick={handleExportPdf}
            className="inline-flex items-center gap-1.5 rounded border border-[#1e2930] bg-[#0b1013] px-2.5 py-1.5 font-mono text-xs text-[#94a3b8] transition-colors hover:border-[#2d3d47] hover:text-[#f1f5f9]"
          >
            <Printer className="h-3.5 w-3.5 text-[#64748b]" aria-hidden="true" />
            <span>PDF</span>
          </button>
        </div>
      </div>
    </section>
  );
}
