import { Activity, ShieldCheck } from "lucide-react";
import type {
  AuditGrade,
  TelemetryStatsResponse,
} from "../shared/auditTypes";

interface TelemetryCardProps {
  readonly stats: TelemetryStatsResponse | null;
}

const GRADE_ORDER: readonly AuditGrade[] = ["A+", "A", "B", "C", "D", "F"];

export function TelemetryCard({ stats }: TelemetryCardProps) {
  if (stats === null || !stats.enabled || stats.totalAudits <= 0) {
    return null;
  }

  const adoptionItems: readonly { readonly label: string; readonly pct: number }[] = [
    { label: "HSTS", pct: stats.controlAdoption.hsts },
    { label: "CSP", pct: stats.controlAdoption.csp },
    { label: "SPF", pct: stats.controlAdoption.spf },
    { label: "DMARC", pct: stats.controlAdoption.dmarc },
    { label: "CAA", pct: stats.controlAdoption.caa },
    { label: "DNSSEC", pct: stats.controlAdoption.dnssec },
  ];

  return (
    <section
      id="community-telemetry"
      aria-labelledby="telemetry-heading"
      className="no-print rounded-lg border border-white/[0.08] bg-[#12151a] p-5 sm:p-6"
    >
      <div className="flex flex-wrap items-center justify-between gap-3 border-b border-white/[0.06] pb-4">
        <div className="flex items-center gap-2">
          <Activity
            className="h-4 w-4 text-emerald-400"
            aria-hidden="true"
          />
          <div>
            <h2
              id="telemetry-heading"
              className="text-sm font-semibold tracking-tight text-[#f3f6fa]"
            >
              Pulso comunitario
            </h2>
            <p className="text-xs text-[#7c8594]">
              Métricas agregadas anónimas en Cloudflare D1 · Sin dominios ni IPs
            </p>
          </div>
        </div>

        <div className="flex items-center gap-4 font-mono text-xs">
          <div>
            <span className="text-[#7c8594]">Auditorías: </span>
            <span className="font-semibold text-[#edf0f5]">
              {stats.totalAudits}
            </span>
          </div>
          {stats.averageScore !== null && (
            <div>
              <span className="text-[#7c8594]">Promedio: </span>
              <span className="font-semibold text-emerald-300">
                {stats.averageScore}/100
              </span>
            </div>
          )}
        </div>
      </div>

      <div className="mt-4 grid grid-cols-1 gap-5 sm:grid-cols-2">
        <div className="space-y-2.5">
          <p className="text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
            Distribución de calificaciones
          </p>
          <div className="grid grid-cols-6 gap-1.5">
            {GRADE_ORDER.map((grade) => {
              const count = stats.gradeDistribution[grade];
              const pct =
                stats.totalAudits > 0
                  ? Math.round((count / stats.totalAudits) * 100)
                  : 0;
              return (
                <div
                  key={grade}
                  className="rounded border border-white/[0.07] bg-[#0c0e11] px-2 py-2 text-center font-mono"
                >
                  <div className="text-xs font-semibold text-[#edf0f5]">
                    {grade}
                  </div>
                  <div className="mt-0.5 text-[11px] text-[#8b94a3]">
                    {pct}%
                  </div>
                </div>
              );
            })}
          </div>
        </div>

        <div className="space-y-2.5">
          <p className="flex items-center gap-1.5 text-[11px] font-medium uppercase tracking-wider text-[#7c8594]">
            <ShieldCheck className="h-3.5 w-3.5 text-[#6e7787]" aria-hidden="true" />
            <span>Adopción de controles clave</span>
          </p>
          <div className="grid grid-cols-2 gap-x-4 gap-y-2 sm:grid-cols-3">
            {adoptionItems.map((item) => (
              <div key={item.label} className="space-y-1">
                <div className="flex items-center justify-between font-mono text-[11px]">
                  <span className="text-[#b5becd]">{item.label}</span>
                  <span className="text-[#8b94a3]">{item.pct}%</span>
                </div>
                <div className="h-1 w-full overflow-hidden rounded-full bg-white/[0.07]">
                  <div
                    className="h-full rounded-full bg-emerald-400/80"
                    style={{ width: `${item.pct}%` }}
                  />
                </div>
              </div>
            ))}
          </div>
        </div>
      </div>
    </section>
  );
}
