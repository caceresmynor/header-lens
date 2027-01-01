import {
  AlertTriangle,
  ArrowRight,
  ExternalLink,
  Loader2,
  Lock,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { useCallback, useEffect, useMemo, useState, type FormEvent } from "react";
import { FindingsSection } from "./components/FindingsSection";
import { ScoreSummaryCard } from "./components/ScoreSummaryCard";
import { TelemetryCard } from "./components/TelemetryCard";
import { TurnstileWidget } from "./components/TurnstileWidget";
import { SUITE_LINKS } from "./config/suiteLinks";
import {
  detectInitialLocale,
  getMessages,
  localizeErrorMessage,
  localizeReport,
  persistLocale,
  syncDocumentLocale,
  type Locale,
} from "./i18n";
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
      readonly fallbackMessage: string;
    }
  | {
      readonly kind: "upstream_error";
      readonly code: string;
      readonly fallbackMessage: string;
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

function formatCapabilitiesTooltip(
  health: HealthResponse | null,
  locale: Locale,
): string {
  if (health === null) {
    return getMessages(locale).header.apiStandbyTooltip;
  }
  const { cache, telemetry, turnstile } = health.capabilities;
  return [
    `KV Cache: ${cache ? "ON" : "OFF"}`,
    `D1 Telemetry: ${telemetry ? "ON" : "OFF"}`,
    `Turnstile: ${turnstile ? "ON" : "OFF"}`,
  ].join(" · ");
}

export default function App() {
  const [locale, setLocale] = useState<Locale>(() => detectInitialLocale());
  const [targetInput, setTargetInput] = useState("");
  const [auditState, setAuditState] = useState<AuditUiState>({ kind: "idle" });
  const [activeTab, setActiveTab] = useState<MobileTab>("all");
  const [apiHealth, setApiHealth] = useState<HealthResponse | null>(null);
  const [telemetryStats, setTelemetryStats] =
    useState<TelemetryStatsResponse | null>(null);
  const [turnstileToken, setTurnstileToken] = useState<string | null>(null);
  const [turnstileResetSignal, setTurnstileResetSignal] = useState(0);

  const messages = useMemo(() => getMessages(locale), [locale]);

  useEffect(() => {
    syncDocumentLocale(locale);
  }, [locale]);

  function handleLocaleChange(nextLocale: Locale): void {
    setLocale(nextLocale);
    persistLocale(nextLocale);
  }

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
        fallbackMessage: messages.errors.TURNSTILE_REQUIRED,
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
            fallbackMessage: payload.error,
          });
          return;
        }
        setAuditState({
          kind: "upstream_error",
          code: payload.code,
          fallbackMessage: payload.error,
        });
        return;
      }

      setAuditState({
        kind: "upstream_error",
        code: "UNEXPECTED_RESPONSE",
        fallbackMessage: messages.errors.UNEXPECTED_RESPONSE,
      });
    } catch {
      setAuditState({
        kind: "upstream_error",
        code: "NETWORK_ERROR",
        fallbackMessage: messages.errors.NETWORK_ERROR,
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

  const localizedReport = useMemo(() => {
    if (auditState.kind !== "report") {
      return null;
    }
    return localizeReport(auditState.report, locale);
  }, [auditState, locale]);

  const isLoading = auditState.kind === "loading";
  const capabilitiesTooltip = formatCapabilitiesTooltip(apiHealth, locale);
  const displayVersion = apiHealth?.version ?? "1.1.0";

  return (
    <div className="min-h-screen flex flex-col bg-[#090d0f] text-[#f1f5f9] print:bg-white print:text-gray-900">
      <header className="print-surface border-b border-[#1e2930] bg-[#0f1519]/95">
        <div className="mx-auto flex w-full max-w-4xl items-center justify-between gap-2 px-3 py-3.5 sm:px-6 sm:py-4">
          <div className="flex min-w-0 items-center gap-2 sm:gap-2.5">
            <div className="print-surface flex h-7 w-7 shrink-0 items-center justify-center rounded-md border border-[#1e2930] bg-[#0b1013] sm:h-8 sm:w-8">
              <Shield
                className="h-4 w-4 text-[#10b981] print:text-emerald-700"
                aria-hidden="true"
              />
            </div>
            <div className="flex min-w-0 items-baseline gap-1.5 sm:gap-2">
              <span className="print-text-primary truncate font-mono text-sm font-semibold tracking-tight text-[#f1f5f9]">
                header-lens
              </span>
              <span className="print-text-muted shrink-0 font-mono text-[11px] text-[#64748b] sm:text-xs">
                v{displayVersion}
              </span>
            </div>
          </div>

          <div className="no-print flex shrink-0 items-center gap-2 sm:gap-3">
            <div
              role="group"
              aria-label={messages.header.languageSwitcherLabel}
              className="inline-flex items-center rounded border border-[#1e2930] bg-[#0b1013] p-0.5 font-mono text-[11px]"
            >
              <button
                id="lang-es"
                type="button"
                aria-pressed={locale === "es"}
                onClick={() => handleLocaleChange("es")}
                className={`rounded px-1.5 py-0.5 transition-colors ${
                  locale === "es"
                    ? "bg-[#1e2930] font-semibold text-[#f1f5f9]"
                    : "text-[#64748b] hover:text-[#94a3b8]"
                }`}
              >
                ES
              </button>
              <span className="px-0.5 text-[#2d3d47]" aria-hidden="true">
                |
              </span>
              <button
                id="lang-en"
                type="button"
                aria-pressed={locale === "en"}
                onClick={() => handleLocaleChange("en")}
                className={`rounded px-1.5 py-0.5 transition-colors ${
                  locale === "en"
                    ? "bg-[#1e2930] font-semibold text-[#f1f5f9]"
                    : "text-[#64748b] hover:text-[#94a3b8]"
                }`}
              >
                EN
              </button>
            </div>

            <div
              title={capabilitiesTooltip}
              className="flex items-center gap-1.5 whitespace-nowrap font-mono text-[11px] text-[#94a3b8] sm:text-xs"
            >
              <span
                className={`h-2 w-2 shrink-0 rounded-full ${
                  apiHealth?.status === "ok" ? "bg-[#10b981]" : "bg-[#64748b]"
                }`}
                aria-hidden="true"
              />
              <span>
                {apiHealth?.status === "ok"
                  ? messages.header.apiOk
                  : messages.header.apiStandby}
              </span>
            </div>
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
              className="text-2xl font-semibold tracking-tight text-[#f1f5f9] sm:text-3xl"
            >
              {messages.hero.heading}
            </h1>
            <p className="max-w-2xl text-sm leading-relaxed text-[#94a3b8]">
              {messages.hero.subtitle}
            </p>
          </section>

          <section
            aria-label={messages.form.sectionAriaLabel}
            className="no-print rounded-lg border border-[#1e2930] bg-[#0f1519] p-4 shadow-xl shadow-black/25 sm:p-6"
          >
            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              <label
                htmlFor="domain-input"
                className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-[#94a3b8]"
              >
                <span>{messages.form.label}</span>
                <span className="font-mono text-[11px] normal-case text-[#64748b]">
                  POST /api/audit
                </span>
              </label>

              <div className="flex flex-col gap-3 sm:flex-row">
                <div className="relative flex-1">
                  <Terminal
                    className="pointer-events-none absolute left-3.5 top-1/2 h-4 w-4 -translate-y-1/2 text-[#64748b]"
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
                    placeholder={messages.form.placeholder}
                    className="w-full rounded-md border border-[#1e2930] bg-[#0b1013] py-2.5 pl-10 pr-3.5 font-mono text-sm text-[#f1f5f9] placeholder:text-[#64748b] transition-colors focus:border-[#10b981] focus:outline-none focus:ring-2 focus:ring-[#10b981]/20"
                  />
                </div>

                <button
                  id="audit-submit"
                  type="submit"
                  disabled={
                    isLoading || (turnstileActive && turnstileToken === null)
                  }
                  className="inline-flex items-center justify-center gap-2 rounded-md bg-[#10b981] px-5 py-2.5 text-sm font-medium text-[#06130e] transition-colors hover:bg-[#059669] focus:outline-none focus:ring-2 focus:ring-[#10b981]/40 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {isLoading ? (
                    <>
                      <Loader2
                        className="h-4 w-4 animate-spin"
                        aria-hidden="true"
                      />
                      <span>{messages.form.submitting}</span>
                    </>
                  ) : (
                    <>
                      <span>{messages.form.submit}</span>
                      <ArrowRight className="h-4 w-4" aria-hidden="true" />
                    </>
                  )}
                </button>
              </div>

              {turnstileActive && apiHealth.turnstileSiteKey !== null && (
                <TurnstileWidget
                  siteKey={apiHealth.turnstileSiteKey}
                  resetSignal={turnstileResetSignal}
                  ariaLabel={messages.form.turnstileAriaLabel}
                  onTokenChange={setTurnstileToken}
                />
              )}

              <div className="flex flex-wrap items-center gap-2 pt-1">
                <span className="text-xs text-[#64748b]">
                  {messages.form.quickTests}
                </span>
                {SAMPLE_TARGETS.map((sample) => (
                  <button
                    key={sample.label}
                    type="button"
                    onClick={() => handleSelectSample(sample.value)}
                    disabled={isLoading}
                    className="rounded border border-[#1e2930] bg-[#0b1013] px-2.5 py-1 font-mono text-xs text-[#94a3b8] transition-colors hover:border-[#2d3d47] hover:text-[#f1f5f9] disabled:opacity-50"
                  >
                    {sample.label}
                  </button>
                ))}
              </div>
            </form>

            {auditState.kind === "idle" && (
              <div className="mt-5 flex items-start gap-3 border-t border-[#1e2930] pt-5 text-xs leading-relaxed text-[#64748b]">
                <Lock
                  className="mt-0.5 h-4 w-4 shrink-0 text-[#64748b]"
                  aria-hidden="true"
                />
                <p>
                  {messages.form.idleHelpPrefix}{" "}
                  <code className="font-mono text-[#94a3b8]">localhost</code>
                  {messages.form.idleHelpSuffix}
                </p>
              </div>
            )}

            {auditState.kind === "loading" && (
              <div
                aria-live="polite"
                className="mt-5 flex items-center gap-3 border-t border-[#1e2930] pt-5 font-mono text-xs text-[#94a3b8]"
              >
                <Loader2
                  className="h-4 w-4 shrink-0 animate-spin text-[#10b981]"
                  aria-hidden="true"
                />
                <span>
                  {messages.form.loadingPrefix}{" "}
                  <strong className="text-[#f1f5f9]">
                    {auditState.target || messages.form.loadingFallbackTarget}
                  </strong>
                  …
                </span>
              </div>
            )}

            {auditState.kind === "blocked" && (
              <div
                id="audit-error-blocked"
                role="alert"
                className="mt-5 rounded-md border border-[#f43f5e]/30 bg-rose-950/25 p-4"
              >
                <div className="flex items-start gap-3">
                  <ShieldAlert
                    className="mt-0.5 h-4 w-4 shrink-0 text-[#f43f5e]"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-medium text-rose-200">
                        {auditState.code.startsWith("TURNSTILE_")
                          ? messages.form.blockedTurnstileTitle
                          : messages.form.blockedAntiSsrfTitle}
                      </p>
                      <span className="rounded bg-[#f43f5e]/15 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                        {auditState.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-[#f1f5f9]/90">
                      {localizeErrorMessage(
                        auditState.code,
                        auditState.fallbackMessage,
                        locale,
                      )}
                    </p>
                  </div>
                </div>
              </div>
            )}

            {auditState.kind === "upstream_error" && (
              <div
                id="audit-error-upstream"
                role="alert"
                className="mt-5 rounded-md border border-[#f59e0b]/30 bg-amber-950/25 p-4"
              >
                <div className="flex items-start gap-3">
                  <AlertTriangle
                    className="mt-0.5 h-4 w-4 shrink-0 text-[#f59e0b]"
                    aria-hidden="true"
                  />
                  <div className="min-w-0 flex-1 space-y-1.5">
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <p className="text-sm font-medium text-amber-200">
                        {messages.form.upstreamErrorTitle}
                      </p>
                      <span className="rounded bg-[#f59e0b]/15 px-2 py-0.5 font-mono text-[11px] text-amber-300">
                        {auditState.code}
                      </span>
                    </div>
                    <p className="text-xs leading-relaxed text-[#f1f5f9]/90">
                      {localizeErrorMessage(
                        auditState.code,
                        auditState.fallbackMessage,
                        locale,
                      )}
                    </p>
                  </div>
                </div>
              </div>
            )}
          </section>

          {auditState.kind === "report" && localizedReport !== null && (
            <div className="space-y-6">
              <ScoreSummaryCard report={auditState.report} locale={locale} />

              <div
                role="tablist"
                aria-label={messages.tabs.ariaLabel}
                className="no-print grid grid-cols-3 gap-1 rounded-lg border border-[#1e2930] bg-[#0f1519] p-1 sm:hidden"
              >
                {(
                  [
                    { id: "all", label: messages.tabs.all },
                    {
                      id: "http",
                      label: `HTTP (${localizedReport.categories.http.score}/${localizedReport.categories.http.maxScore})`,
                    },
                    {
                      id: "dns",
                      label: `DNS (${localizedReport.categories.dns.score}/${localizedReport.categories.dns.maxScore})`,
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
                        ? "bg-[#1e2930] text-[#f1f5f9]"
                        : "text-[#94a3b8] hover:text-[#f1f5f9]"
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
                    title={messages.sections.httpTitle}
                    subtitle={messages.sections.httpSubtitle}
                    domain={localizedReport.domain}
                    locale={locale}
                    category={localizedReport.categories.http}
                    consolidatedHeaders={buildConsolidatedCloudflareHeaders(
                      localizedReport,
                      locale,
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
                    title={messages.sections.dnsTitle}
                    subtitle={messages.sections.dnsSubtitle}
                    domain={localizedReport.domain}
                    locale={locale}
                    category={localizedReport.categories.dns}
                    notice={getSubdomainDnsNotice(
                      localizedReport.domain,
                      locale,
                    )}
                  />
                </div>
              </div>
            </div>
          )}

          <TelemetryCard stats={telemetryStats} locale={locale} />
        </div>
      </main>

      <footer className="print-surface border-t border-[#1e2930] bg-[#0b1013]/60">
        <div className="mx-auto flex w-full max-w-4xl flex-col gap-2.5 px-4 py-5 text-xs text-[#64748b] sm:px-6">
          <div className="flex flex-col gap-1.5 sm:flex-row sm:items-center sm:justify-between">
            <span className="print-text-muted">
              <span className="font-mono text-[#94a3b8] print-text-primary">
                header-lens v{displayVersion}
              </span>{" "}
              · {messages.footer.zeroPiiNotice}
            </span>
            <span
              title={capabilitiesTooltip}
              className="print-text-muted font-mono"
            >
              Cloudflare Workers · Hono · DoH
            </span>
          </div>

          <div className="no-print flex flex-wrap items-center gap-x-3 gap-y-1 border-t border-[#1e2930]/80 pt-2.5 text-[11px] text-[#64748b]">
            <span>{messages.footer.ecosystemPrefix}</span>
            <a
              href={SUITE_LINKS.hub}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-mono text-[#94a3b8] transition-colors hover:text-[#10b981]"
            >
              <span>{messages.footer.hubLabel}</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
            <span aria-hidden="true" className="text-[#2d3d47]">
              ·
            </span>
            <a
              href={SUITE_LINKS.githubRepo}
              target="_blank"
              rel="noopener noreferrer"
              className="inline-flex items-center gap-1 font-mono text-[#94a3b8] transition-colors hover:text-[#f1f5f9]"
            >
              <span>{messages.footer.githubLabel}</span>
              <ExternalLink className="h-3 w-3" aria-hidden="true" />
            </a>
            <span aria-hidden="true" className="text-[#2d3d47]">
              ·
            </span>
            <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-1">
              <span>{messages.footer.sisterToolsPrefix}</span>
              <a
                href={SUITE_LINKS.ciLens}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-mono text-[#94a3b8] transition-colors hover:text-[#10b981]"
              >
                <span>ci-lens</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
              <span aria-hidden="true" className="text-[#2d3d47]">
                ·
              </span>
              <a
                href={SUITE_LINKS.certSim}
                target="_blank"
                rel="noopener noreferrer"
                className="inline-flex items-center gap-1 font-mono text-[#94a3b8] transition-colors hover:text-[#10b981]"
              >
                <span>cert-sim</span>
                <ExternalLink className="h-3 w-3" aria-hidden="true" />
              </a>
            </span>
          </div>
        </div>
      </footer>
    </div>
  );
}
