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
}

function getGradeStyles(grade: AuditGrade): string {
  switch (grade) {
    case "A+":
    case "A":
      return "border-emerald-500/30 bg-emerald-950/40 text-emerald-300 print-badge-pass";
    case "B":
      return "border-teal-500/30 bg-teal-950/40 text-teal-300 print-badge-pass";
    case "C":
      return "border-amber-500/30 bg-amber-950/40 text-amber-300 print-badge-warn";
    case "D":
      return "border-orange-500/30 bg-orange-950/40 text-orange-300 print-badge-warn";
    case "F":
      return "border-rose-500/30 bg-rose-950/40 text-rose-300 print-badge-fail";
  }
}

function getBarColor(ratio: number): string {
  if (ratio >= 0.85) return "bg-emerald-400";
  if (ratio >= 0.65) return "bg-teal-400";
  if (ratio >= 0.45) return "bg-amber-400";
  return "bg-rose-400";
}

function formatCacheTimestamp(iso: string | null): string | null {
  if (iso === null) return null;
  const date = new Date(iso);
  if (Number.isNaN(date.getTime())) return null;
  return date.toLocaleTimeString([], { hour: "2-digit", minute: "2-digit" });
}

export function ScoreSummaryCard({ report }: ScoreSummaryCardProps) {
  const httpRatio =
    report.categories.http.maxScore > 0
      ? report.categories.http.score / report.categories.http.maxScore
      : 0;
  const dnsRatio =
    report.categories.dns.maxScore > 0
      ? report.categories.dns.score / report.categories.dns.maxScore
      : 0;

  const isCacheHit = report.cache?.hit === true;
  const cachedTimeLabel = formatCacheTimestamp(report.cache?.cachedAt ?? null);

  function handleExportMarkdown(): void {
    const content = exportReportToMarkdown(report);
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
    const content = exportReportToCsv(report);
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
      aria-label="Resumen de auditoría"
      className="print-surface print-avoid-break rounded-lg border border-white/[0.09] bg-[#13161b] p-5 shadow-xl shadow-black/25 sm:p-6"
    >
      <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Globe
              className="h-4 w-4 shrink-0 text-[#8b94a3] print-text-muted"
              aria-hidden="true"
            />
            <h2 className="print-text-primary break-all font-mono text-lg font-semibold tracking-tight text-[#f3f6fa] sm:text-xl">
              {report.domain}
            </h2>
            <span className="print-badge-info rounded border border-white/10 bg-[#1a1f27] px-2 py-0.5 font-mono text-[11px] text-[#b5becd]">
              HTTP {report.httpStatus}
            </span>
          </div>

          <div className="print-text-muted flex flex-wrap items-center gap-x-3 gap-y-1.5 text-xs text-[#8b94a3]">
            <span className="inline-flex items-center gap-1.5 font-mono">
              <Clock className="h-3.5 w-3.5 text-[#6e7787]" aria-hidden="true" />
              {report.durationMs} ms
            </span>

            {isCacheHit ? (
              <span
                id="audit-cache-badge"
                className="print-badge-pass inline-flex items-center gap-1 rounded border border-teal-500/25 bg-teal-950/35 px-2 py-0.5 font-mono text-[11px] text-teal-300"
              >
                <Database className="h-3 w-3" aria-hidden="true" />
                <span>
                  Edge Cache · HIT
                  {cachedTimeLabel !== null ? ` · ${cachedTimeLabel}` : ""}
                </span>
              </span>
            ) : (
              <span
                id="audit-cache-badge"
                className="print-badge-info inline-flex items-center gap-1 rounded border border-white/10 bg-[#181c23] px-2 py-0.5 font-mono text-[11px] text-[#9aa3b2]"
              >
                <Radio className="h-3 w-3 text-emerald-400" aria-hidden="true" />
                <span>Live Scan</span>
              </span>
            )}

            <span className="break-all font-mono text-[#7c8594] print-text-muted">
              {report.finalUrl}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-4 self-start sm:self-center">
          <div className="text-left sm:text-right">
            <p className="print-text-muted text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
              Puntaje global
            </p>
            <p className="print-text-primary font-mono text-2xl font-semibold tracking-tight text-[#f3f6fa]">
              {report.score}
              <span className="print-text-muted text-sm font-normal text-[#6e7787]">
                {" "}
                / 100
              </span>
            </p>
          </div>
          <div
            aria-label={`Calificación ${report.grade}`}
            className={`flex h-14 w-14 shrink-0 items-center justify-center rounded-lg border font-mono text-2xl font-bold tracking-tight ${getGradeStyles(report.grade)}`}
          >
            {report.grade}
          </div>
        </div>
      </div>

      <div className="mt-5 grid grid-cols-1 gap-4 border-t border-white/[0.07] pt-5 sm:grid-cols-2">
        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="print-text-primary font-medium text-[#c8d0dc]">
              Cabeceras HTTP
            </span>
            <span className="print-text-muted font-mono text-[#9aa3b2]">
              {report.categories.http.score} / {report.categories.http.maxScore}{" "}
              pts
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07] print:bg-gray-200">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getBarColor(httpRatio)}`}
              style={{ width: `${Math.round(httpRatio * 100)}%` }}
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="print-text-primary font-medium text-[#c8d0dc]">
              Postura DNS
            </span>
            <span className="print-text-muted font-mono text-[#9aa3b2]">
              {report.categories.dns.score} / {report.categories.dns.maxScore}{" "}
              pts
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07] print:bg-gray-200">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getBarColor(dnsRatio)}`}
              style={{ width: `${Math.round(dnsRatio * 100)}%` }}
            />
          </div>
        </div>
      </div>

      {report.redirectChain.length > 0 && (
        <div className="mt-5 border-t border-white/[0.07] pt-4">
          <div className="print-text-muted mb-2 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
            <Route className="h-3.5 w-3.5 text-[#6e7787]" aria-hidden="true" />
            <span>
              Cadena de redirecciones ({report.redirectChain.length}{" "}
              {report.redirectChain.length === 1 ? "salto" : "saltos"})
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
                    className="h-3.5 w-3.5 shrink-0 text-[#5b6474]"
                    aria-hidden="true"
                  />
                )}
                <span className="print-code-box inline-flex max-w-full items-center gap-1.5 rounded border border-white/[0.08] bg-[#0c0e11] px-2 py-1 text-[#c8d0dc]">
                  <span className="shrink-0 text-emerald-400 print:text-emerald-700">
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

      <div className="no-print mt-5 flex flex-wrap items-center justify-between gap-3 border-t border-white/[0.07] pt-4">
        <div className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
          <Download className="h-3.5 w-3.5 text-[#6e7787]" aria-hidden="true" />
          <span>Exportar reporte</span>
        </div>

        <div className="flex flex-wrap items-center gap-2">
          <button
            id="export-markdown"
            type="button"
            onClick={handleExportMarkdown}
            className="inline-flex items-center gap-1.5 rounded border border-white/[0.09] bg-[#191d24] px-2.5 py-1.5 font-mono text-xs text-[#c8d0dc] transition-colors hover:border-white/20 hover:text-white"
          >
            <FileText className="h-3.5 w-3.5 text-[#8b94a3]" aria-hidden="true" />
            <span>Markdown</span>
          </button>

          <button
            id="export-json"
            type="button"
            onClick={handleExportJson}
            className="inline-flex items-center gap-1.5 rounded border border-white/[0.09] bg-[#191d24] px-2.5 py-1.5 font-mono text-xs text-[#c8d0dc] transition-colors hover:border-white/20 hover:text-white"
          >
            <FileCode2 className="h-3.5 w-3.5 text-[#8b94a3]" aria-hidden="true" />
            <span>JSON</span>
          </button>

          <button
            id="export-csv"
            type="button"
            onClick={handleExportCsv}
            className="inline-flex items-center gap-1.5 rounded border border-white/[0.09] bg-[#191d24] px-2.5 py-1.5 font-mono text-xs text-[#c8d0dc] transition-colors hover:border-white/20 hover:text-white"
          >
            <FileSpreadsheet
              className="h-3.5 w-3.5 text-[#8b94a3]"
              aria-hidden="true"
            />
            <span>CSV</span>
          </button>

          <button
            id="export-pdf"
            type="button"
            onClick={handleExportPdf}
            className="inline-flex items-center gap-1.5 rounded border border-white/[0.09] bg-[#191d24] px-2.5 py-1.5 font-mono text-xs text-[#c8d0dc] transition-colors hover:border-white/20 hover:text-white"
          >
            <Printer className="h-3.5 w-3.5 text-[#8b94a3]" aria-hidden="true" />
            <span>PDF</span>
          </button>
        </div>
      </div>
    </section>
  );
}
