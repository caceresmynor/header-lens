import {
  AlertTriangle,
  ArrowRight,
  Loader2,
  Lock,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { useCallback, useEffect, useState, type FormEvent } from "react";
import { FindingsSection } from "./components/FindingsSection";
import { ScoreSummaryCard } from "./components/ScoreSummaryCard";
import { TelemetryCard } from "./components/TelemetryCard";
import { TurnstileWidget } from "./components/TurnstileWidget";
import type {
  AuditCacheMetadata,
  AuditErrorPayload,
  AuditFinding,
  AuditGrade,
  AuditReport,
  CategoryAuditResult,
  FindingStatus,
  HealthResponse,
  RedirectHop,
  TelemetryStatsResponse,
} from "./shared/auditTypes";
import {
  buildConsolidatedCloudflareHeaders,
  getSubdomainDnsNotice,
} from "./utils/remediation";

type AuditUiState =
  | { readonly kind: "idle" }
  | { readonly kind: "loading"; readonly target: string }
  | { readonly kind: "report"; readonly report: AuditReport }
  | {
      readonly kind: "blocked";
      readonly code: string;
      readonly message: string;
    }
  | {
      readonly kind: "upstream_error";
      readonly code: string;
      readonly message: string;
    };

type MobileTab = "all" | "http" | "dns";

interface SampleTarget {
  readonly label: string;
  readonly value: string;
}

const SAMPLE_TARGETS: readonly SampleTarget[] = [
  { label: "cloudflare.com", value: "cloudflare.com" },
  { label: "github.com", value: "https://github.com/" },
  { label: "127.0.0.1", value: "http://127.0.0.1" },
  { label: "metadata.google.internal", value: "metadata.google.internal" },
  { label: "example.com:8080", value: "example.com:8080" },
];

const VALID_GRADES = new Set<string>(["A+", "A", "B", "C", "D", "F"]);
const VALID_STATUSES = new Set<string>(["pass", "warn", "fail", "info"]);

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null;
}

function isHealthResponse(value: unknown): value is HealthResponse {
  if (!isRecord(value)) return false;
  if (!isRecord(value.capabilities)) return false;
  return (
    value.status === "ok" &&
    typeof value.service === "string" &&
    typeof value.version === "string" &&
    typeof value.capabilities.cache === "boolean" &&
    typeof value.capabilities.telemetry === "boolean" &&
    typeof value.capabilities.turnstile === "boolean" &&
    (value.turnstileSiteKey === null ||
      typeof value.turnstileSiteKey === "string")
  );
}

function isTelemetryStatsResponse(
  value: unknown,
): value is TelemetryStatsResponse {
  if (!isRecord(value)) return false;
  if (!isRecord(value.gradeDistribution) || !isRecord(value.controlAdoption)) {
    return false;
  }
  return (
    typeof value.enabled === "boolean" &&
    typeof value.totalAudits === "number" &&
    (value.averageScore === null || typeof value.averageScore === "number") &&
    typeof value.gradeDistribution["A+"] === "number" &&
    typeof value.gradeDistribution.A === "number" &&
    typeof value.gradeDistribution.B === "number" &&
    typeof value.gradeDistribution.C === "number" &&
    typeof value.gradeDistribution.D === "number" &&
    typeof value.gradeDistribution.F === "number" &&
    typeof value.controlAdoption.httpsRedirect === "number" &&
    typeof value.controlAdoption.hsts === "number" &&
    typeof value.controlAdoption.csp === "number" &&
    typeof value.controlAdoption.spf === "number" &&
    typeof value.controlAdoption.dmarc === "number" &&
    typeof value.controlAdoption.caa === "number" &&
    typeof value.controlAdoption.dnssec === "number"
  );
}

function isAuditErrorPayload(value: unknown): value is AuditErrorPayload {
  if (!isRecord(value)) return false;
  return typeof value.code === "string" && typeof value.error === "string";
}

function isRedirectHop(value: unknown): value is RedirectHop {
  if (!isRecord(value)) return false;
  return typeof value.url === "string" && typeof value.status === "number";
}

function isAuditCacheMetadata(value: unknown): value is AuditCacheMetadata {
  if (!isRecord(value)) return false;
  return (
    typeof value.hit === "boolean" &&
    typeof value.ttlSeconds === "number" &&
    (value.cachedAt === null || typeof value.cachedAt === "string")
  );
}

function isAuditFinding(value: unknown): value is AuditFinding {
  if (!isRecord(value)) return false;
  return (
    typeof value.id === "string" &&
    (value.category === "http" || value.category === "dns") &&
    typeof value.title === "string" &&
    typeof value.status === "string" &&
    VALID_STATUSES.has(value.status as FindingStatus) &&
    typeof value.points === "number" &&
    typeof value.maxPoints === "number" &&
    (value.observed === null || typeof value.observed === "string") &&
    typeof value.summary === "string"
  );
}

function isCategoryResult(value: unknown): value is CategoryAuditResult {
  if (!isRecord(value)) return false;
  return (
    typeof value.score === "number" &&
    typeof value.maxScore === "number" &&
    Array.isArray(value.findings) &&
    value.findings.every(isAuditFinding)
  );
}

function isAuditReport(value: unknown): value is AuditReport {
  if (!isRecord(value)) return false;
  if (!isRecord(value.categories)) return false;
  if (value.cache !== undefined && !isAuditCacheMetadata(value.cache)) {
    return false;
  }
  return (
    typeof value.domain === "string" &&
    typeof value.finalUrl === "string" &&
    typeof value.httpStatus === "number" &&
    typeof value.score === "number" &&
    typeof value.grade === "string" &&
    VALID_GRADES.has(value.grade as AuditGrade) &&
    typeof value.durationMs === "number" &&
    typeof value.auditedAt === "string" &&
    Array.isArray(value.redirectChain) &&
    value.redirectChain.every(isRedirectHop) &&
    isCategoryResult(value.categories.http) &&
    isCategoryResult(value.categories.dns)
  );
}

function formatCapabilitiesTooltip(health: HealthResponse | null): string {
  if (health === null) {
    return "Edge API standby";
  }
  const { cache, telemetry, turnstile } = health.capabilities;
  return [
    `KV Cache: ${cache ? "ON" : "OFF"}`,
    `D1 Telemetry: ${telemetry ? "ON" : "OFF"}`,
    `Turnstile: ${turnstile ? "ON" : "OFF"}`,
  ].join(" · ");
}

export default function App() {
  const [targetInput, setTargetInput] = useState("");
  const [auditState, setAuditState] = useState<AuditUiState>({ kind: "idle" });
  const [activeTab, setActiveTab] = useState<MobileTab>("all");
  const [apiHealth, setApiHealth] = useState<HealthResponse | null>(null);
  const [telemetryStats, setTelemetryStats] =
    useState<TelemetryStatsResponse | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetSignal, setTurnstileResetSignal] = useState(0);

  const fetchStats = useCallback(async (signal?: AbortSignal): Promise<void> => {
    try {
      const response = await fetch("/api/stats", {
        method: "GET",
        signal,
      });
      if (!response.ok) return;
      const data: unknown = await response.json();
      if (isTelemetryStatsResponse(data)) {
        setTelemetryStats(data);
      }
    } catch {
      // Silent fallback when stats endpoint is unavailable
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();

    async function bootstrap(): Promise<void> {
      try {
        const response = await fetch("/api/health", {
          method: "GET",
          signal: controller.signal,
        });
        if (response.ok) {
          const data: unknown = await response.json();
          if (isHealthResponse(data)) {
            setApiHealth(data);
          }
        }
      } catch {
        // Silent fallback when static frontend runs without worker proxy
      }

      await fetchStats(controller.signal);
    }

    void bootstrap();
    return () => controller.abort();
  }, [fetchStats]);

  const turnstileActive =
    apiHealth?.capabilities.turnstile === true &&
    apiHealth.turnstileSiteKey !== null;

  async function runAudit(rawTarget: string): Promise<void> {
    if (turnstileActive && turnstileToken === null) {
      setAuditState({
        kind: "blocked",
        code: "TURNSTILE_REQUIRED",
        message:
          "Completa la verificación anti-bots (Turnstile) antes de iniciar la auditoría.",
      });
      return;
    }

    setAuditState({ kind: "loading", target: rawTarget.trim() });

    const requestBody: {
      readonly target: string;
      readonly turnstileToken?: string;
    } =
      turnstileActive && turnstileToken !== null
        ? { target: rawTarget, turnstileToken }
        : { target: rawTarget };

    try {
      const response = await fetch("/api/audit", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify(requestBody),
      });

      const payload: unknown = await response.json();

      if (response.ok && isAuditReport(payload)) {
        setActiveTab("all");
        setAuditState({ kind: "report", report: payload });
        if (payload.cache?.hit !== true) {
          void fetchStats();
        }
        return;
      }

      if (isAuditErrorPayload(payload)) {
        if (response.status === 400 || response.status === 403) {
          setAuditState({
            kind: "blocked",
            code: payload.code,
            message: payload.error,
          });
          return;
        }
        setAuditState({
          kind: "upstream_error",
          code: payload.code,
          message: payload.error,
        });
        return;
      }

      setAuditState({
        kind: "upstream_error",
        code: "UNEXPECTED_RESPONSE",
        message: "Respuesta inesperada del Worker al ejecutar la auditoría.",
      });
    } catch {
      setAuditState({
        kind: "upstream_error",
        code: "NETWORK_ERROR",
        message:
          "No se pudo conectar con /api/audit. Verifica tu conexión o que el Worker esté activo.",
      });
    } finally {
      if (turnstileActive) {
        setTurnstileResetSignal((count) => count + 1);
      }
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void runAudit(targetInput);
  }

  function handleSelectSample(value: string): void {
    setTargetInput(value);
    if (turnstileActive && turnstileToken === null) {
      return;
    }
    void runAudit(value);
  }

  const isLoading = auditState.kind === "loading";
  const capabilitiesTooltip = formatCapabilitiesTooltip(apiHealth);

  return (
    <div className="min-h-screen flex flex-col bg-[#0c0e11] text-[#edf0f5] print:bg-white print:text-gray-900">
      <header className="print-surface border-b border-white/[0.08] bg-[#0f1216]/90">
        <div className="mx-auto flex w-full max-w-4xl items-center justify-between px-4 py-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="print-surface flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-[#161a21]">
              <Shield
                className="h-4 w-4 text-emerald-400 print:text-emerald-700"
                aria-hidden="true"
              />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="print-text-primary font-mono text-sm font-semibold tracking-tight text-[#edf0f5]">
                header-lens
              </span>
              <span className="print-text-muted font-mono text-xs text-[#7c8594]">
                v{apiHealth?.version ?? "1.0.0"}
              </span>
            </div>
          </div>

          <div
            title={capabilitiesTooltip}
            className="no-print flex items-center gap-2 font-mono text-xs text-[#8b94a3]"
          >
            <span
              className={`h-2 w-2 rounded-full ${
                apiHealth?.status === "ok" ? "bg-emerald-400" : "bg-[#555e6d]"
              }`}
              aria-hidden="true"
            />
            <span>
              {apiHealth?.status === "ok" ? "edge api ok" : "edge api standby"}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-4xl flex-1 flex-col px-4 py-8 sm:px-6 sm:py-12 print:py-4">
        <div className="space-y-6">
          <section
            aria-labelledby="console-heading"
            className="no-print space-y-3"
          >
            <h1
              id="console-heading"
              className="text-2xl font-semibold tracking-tight text-[#f3f6fa] sm:text-3xl"
            >
              Auditor de postura HTTP y DNS en el edge
            </h1>
            <p className="max-w-2xl text-sm leading-relaxed text-[#9aa3b2]">
              Inspecciona cabeceras de seguridad HTTP, cadena de redirecciones y
              postura DNS (SPF, DMARC, CAA, DNSSEC) desde Cloudflare Workers con
              protección anti-SSRF en cada salto.
            </p>
          </section>

          <section
            aria-label="Formulario de auditoría"
            className="no-print rounded-lg border border-white/[0.09] bg-[#13161b] p-4 shadow-xl shadow-black/25 sm:p-6"
          >
            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              <label
                htmlFor="domain-input"
                className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-[#8b94a3]"
              >
                <span>Dominio o URL objetivo</span>
                <span className="font-mono text-[11px] normal-case text-[#6e7787]">
                  POST /api/audit
                </span>
              </label>

              <div className="flex flex-col gap-3 sm:flex-row">
                <div className="relative flex-1">
                  <Terminal
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#6e7787]"
                    aria-hidden="true"
                  />
                  <input
                    id="domain-input"
                    name="target"
                    type="text"
                    inputMode="url"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    value={targetInput}
                    onChange={(event) => setTargetInput(event.target.value)}
                    placeholder="example.com o https://example.com"
                    className="w-full rounded-md border border-white/[0.11] bg-[#0c0e11] py-2.5 pl-10 pr-3.5 font-mono text-sm text-[#f3f6fa] placeholder:text-[#5b6474] transition-colors focus:border-emerald-400/70 focus:outline-none focus:ring-2 focus:ring-emerald-400/20"
                  />
                </div>

                <button
                  id="audit-submit"
                  type="submit"
                  disabled={
                    isLoading || (turnstileActive && turnstileToken === null)
                  }
                  className="inline-flex items-center justify-center gap-2 rounded-md bg-emerald-500 px-5 py-2.5 text-sm font-medium text-[#08120e] transition-colors hover:bg-emerald-400 focus:outline-none focus:ring-2 focus:ring-emerald-400/40 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {isLoading ? (
                    <>
                      <Loader2
                        className="h-4 w-4 animate-spin"
                        aria-hidden="true"
                      />
                      <span>Analizando</span>
                    </>
                  ) : (
                    <>
                      <span>Auditar</span>
                      <ArrowRight className="h-4 w-4" aria-hidden="true" />
                    </>
                  )}
                </button>
              </div>

              {turnstileActive && apiHealth.turnstileSiteKey !== null && (
                <TurnstileWidget
                  siteKey={apiHealth.turnstileSiteKey}
                  resetSignal={turnstileResetSignal}
                  onTokenChange={setTurnstileToken}
                />
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-xs text-[#6e7787]">Pruebas rápidas:</span>
                {SAMPLE_TARGETS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => handleSelectSample(sample.value)}
                    disabled={isLoading}
                    className="rounded border border-white/[0.08] bg-[#191d24] px-2.5 py-1 font-mono text-xs text-[#b5becd] transition-colors hover:border-white/20 hover:text-white disabled:opacity-50"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </form>

            {auditState.kind === "idle" && (
              <div className="mt-5 flex items-start gap-3 border-t border-white/[0.07] pt-5 text-xs leading-relaxed text-[#7c8594]">
                <Lock
                  className="mt-0.5 h-4 w-4 shrink-0 text-[#6e7787]"
                  aria-hidden="true"
                />
                <p>
                  Introduce un dominio público para evaluar 9 controles HTTP (65
                  pts) y 4 controles DNS vía DoH (35 pts). Se bloquean IPs
                  literales,{" "}
                  <code className="font-mono text-[#b5becd]">localhost</code>,
                  sufijos internos, puertos no estándar y redirecciones
                  inseguras.
                </p>
              </div>
            )}

            {auditState.kind === "loading" && (
              <div
                aria-live="polite"
                className="mt-5 flex items-center gap-3 border-t border-white/[0.07] pt-5 font-mono text-xs text-[#9aa3b2]"
              >
                <Loader2
                  className="h-4 w-4 shrink-0 animate-spin text-emerald-400"
                  aria-hidden="true"
                />
                <span>
                  Inspeccionando cabeceras HTTP y registros DNS para{" "}
                  <strong className="text-[#edf0f5]">
                    {auditState.target || "objetivo"}
                  </strong>
                  …
                </span>
              </div>
            )}

            {auditState.kind === "blocked" && (
              <div
                id="audit-error-blocked"
                role="alert"
                className="mt-5 rounded-md border border-rose-500/25 bg-rose-950/25 p-4"
              >
                <div className="flex items-start gap-3">
                  <ShieldAlert
                    className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-medium text-rose-200">
                        {auditState.code.startsWith("TURNSTILE_")
                          ? "Verificación anti-bots requerida"
                          : "Objetivo bloqueado por la política anti-SSRF"}
                      </p>
                      <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                        {auditState.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-[#d7dce5]">
                      {auditState.message}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {auditState.kind === "upstream_error" && (
              <div
                id="audit-error-upstream"
                role="alert"
                className="mt-5 rounded-md border border-amber-500/25 bg-amber-950/25 p-4"
              >
                <div className="flex items-start gap-3">
                  <AlertTriangle
                    className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-medium text-amber-200">
                        No se pudo completar la inspección remota
                      </p>
                      <span className="rounded bg-amber-500/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                        {auditState.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-[#e5dcc9]">
                      {auditState.message}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </section>

          {auditState.kind === "report" && (
            <div className="space-y-6">
              <ScoreSummaryCard report={auditState.report} />

              <div
                role="tablist"
                aria-label="Filtrar categoría de hallazgos"
                className="no-print grid grid-cols-3 gap-1 rounded-lg border border-white/[0.08] bg-[#13161b] p-1 sm:hidden"
              >
                {(
                  [
                    { id: "all", label: "Todo" },
                    {
                      id: "http",
                      label: `HTTP (${auditState.report.categories.http.score}/${auditState.report.categories.http.maxScore})`,
                    },
                    {
                      id: "dns",
                      label: `DNS (${auditState.report.categories.dns.score}/${auditState.report.categories.dns.maxScore})`,
                    },
                  ] as const
                ).map((tab) => (
                  <button
                    key={tab.id}
                    type="button"
                    role="tab"
                    aria-selected={activeTab === tab.id}
                    onClick={() => setActiveTab(tab.id)}
                    className={`rounded-md px-2 py-1.5 font-mono text-xs transition-colors ${
                      activeTab === tab.id
                        ? "bg-[#222833] text-[#f3f6fa]"
                        : "text-[#8b94a3] hover:text-[#d7dce5]"
                    }`}
                  >
                    {tab.label}
                  </button>
                ))}
              </div>

              <div className="space-y-6">
                <div
                  className={
                    activeTab === "dns"
                      ? "hidden sm:block print-show"
                      : "block"
                  }
                >
                  <FindingsSection
                    id="http-findings"
                    title="Cabeceras HTTP"
                    subtitle="Redirección HTTPS, HSTS, CSP, cabeceras defensivas y banderas de cookies (sin valores)"
                    domain={auditState.report.domain}
                    category={auditState.report.categories.http}
                    consolidatedHeaders={buildConsolidatedCloudflareHeaders(
                      auditState.report,
                    )}
                  />
                </div>

                <div
                  className={
                    activeTab === "http"
                      ? "hidden sm:block print-show"
                      : "block"
                  }
                >
                  <FindingsSection
                    id="dns-findings"
                    title="Postura DNS"
                    subtitle="Consultas DNS-over-HTTPS para SPF, DMARC, CAA y validación DNSSEC"
                    domain={auditState.report.domain}
                    category={auditState.report.categories.dns}
                    notice={getSubdomainDnsNotice(auditState.report.domain)}
                  />
                </div>
              </div>
            </div>
          )}

          <TelemetryCard stats={telemetryStats} />
        </div>
      </main>

      <footer className="print-surface border-t border-white/[0.06]">
        <div className="mx-auto flex w-full max-w-4xl flex-col gap-2 px-4 py-5 text-xs text-[#6e7787] sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span className="print-text-muted">
            header-lens v{apiHealth?.version ?? "1.0.0"} · Zero PII · Sin
            almacenamiento de dominios ni cookies
          </span>
          <span
            title={capabilitiesTooltip}
            className="print-text-muted font-mono"
          >
            Cloudflare Workers · Hono · DoH
          </span>
        </div>
      </footer>
    </div>
  );
}
