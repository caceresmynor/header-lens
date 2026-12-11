import { ArrowRight, Clock, Globe, Route } from "lucide-react";
import type { AuditGrade, AuditReport } from "../shared/auditTypes";

interface ScoreSummaryCardProps {
  readonly report: AuditReport;
}

function getGradeStyles(grade: AuditGrade): string {
  switch (grade) {
    case "A+":
    case "A":
      return "border-emerald-500/30 bg-emerald-950/40 text-emerald-300";
    case "B":
      return "border-teal-500/30 bg-teal-950/40 text-teal-300";
    case "C":
      return "border-amber-500/30 bg-amber-950/40 text-amber-300";
    case "D":
      return "border-orange-500/30 bg-orange-950/40 text-orange-300";
    case "F":
      return "border-rose-500/30 bg-rose-950/40 text-rose-300";
  }
}

function getBarColor(ratio: number): string {
  if (ratio >= 0.85) return "bg-emerald-400";
  if (ratio >= 0.65) return "bg-teal-400";
  if (ratio >= 0.45) return "bg-amber-400";
  return "bg-rose-400";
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

  return (
    <section
      id="audit-summary"
      aria-label="Resumen de auditoría"
      className="rounded-lg border border-white/[0.09] bg-[#13161b] p-5 shadow-xl shadow-black/25 sm:p-6"
    >
      <div className="flex flex-col gap-5 sm:flex-row sm:items-center sm:justify-between">
        <div className="min-w-0 space-y-2">
          <div className="flex flex-wrap items-center gap-2">
            <Globe className="h-4 w-4 shrink-0 text-[#8b94a3]" aria-hidden="true" />
            <h2 className="break-all font-mono text-lg font-semibold tracking-tight text-[#f3f6fa] sm:text-xl">
              {report.domain}
            </h2>
            <span className="rounded border border-white/10 bg-[#1a1f27] px-2 py-0.5 font-mono text-[11px] text-[#b5becd]">
              HTTP {report.httpStatus}
            </span>
          </div>

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-xs text-[#8b94a3]">
            <span className="inline-flex items-center gap-1.5 font-mono">
              <Clock className="h-3.5 w-3.5 text-[#6e7787]" aria-hidden="true" />
              {report.durationMs} ms
            </span>
            <span className="break-all font-mono text-[#7c8594]">
              {report.finalUrl}
            </span>
          </div>
        </div>

        <div className="flex items-center gap-4 self-start sm:self-center">
          <div className="text-left sm:text-right">
            <p className="text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
              Puntaje global
            </p>
            <p className="font-mono text-2xl font-semibold tracking-tight text-[#f3f6fa]">
              {report.score}
              <span className="text-sm font-normal text-[#6e7787]"> / 100</span>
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
            <span className="font-medium text-[#c8d0dc]">Cabeceras HTTP</span>
            <span className="font-mono text-[#9aa3b2]">
              {report.categories.http.score} / {report.categories.http.maxScore} pts
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getBarColor(httpRatio)}`}
              style={{ width: `${Math.round(httpRatio * 100)}%` }}
            />
          </div>
        </div>

        <div className="space-y-1.5">
          <div className="flex items-center justify-between text-xs">
            <span className="font-medium text-[#c8d0dc]">Postura DNS</span>
            <span className="font-mono text-[#9aa3b2]">
              {report.categories.dns.score} / {report.categories.dns.maxScore} pts
            </span>
          </div>
          <div className="h-1.5 w-full overflow-hidden rounded-full bg-white/[0.07]">
            <div
              className={`h-full rounded-full transition-all duration-300 ${getBarColor(dnsRatio)}`}
              style={{ width: `${Math.round(dnsRatio * 100)}%` }}
            />
          </div>
        </div>
      </div>

      {report.redirectChain.length > 0 && (
        <div className="mt-5 border-t border-white/[0.07] pt-4">
          <div className="mb-2 flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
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
                <span className="inline-flex max-w-full items-center gap-1.5 rounded border border-white/[0.08] bg-[#0c0e11] px-2 py-1 text-[#c8d0dc]">
                  <span className="shrink-0 text-emerald-400">{hop.status}</span>
                  <span className="truncate">{hop.url}</span>
                </span>
              </li>
            ))}
          </ol>
        </div>
      )}
    </section>
  );
}
