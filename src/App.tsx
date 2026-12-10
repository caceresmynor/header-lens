import {
  AlertTriangle,
  ArrowRight,
  CheckCircle2,
  Loader2,
  Lock,
  Shield,
  ShieldAlert,
  Terminal,
} from "lucide-react";
import { useEffect, useState, type FormEvent } from "react";

interface HealthResponse {
  readonly status: string;
  readonly service: string;
  readonly version: string;
}

interface ValidateSuccessResponse {
  readonly valid: true;
  readonly domain: string;
}

interface ValidateErrorResponse {
  readonly valid: false;
  readonly code: string;
  readonly error: string;
}

type ValidationState =
  | { readonly kind: "idle" }
  | { readonly kind: "loading" }
  | { readonly kind: "valid"; readonly domain: string; readonly input: string }
  | {
      readonly kind: "invalid";
      readonly code: string;
      readonly message: string;
      readonly input: string;
    }
  | { readonly kind: "network_error"; readonly message: string };

interface SampleTarget {
  readonly label: string;
  readonly value: string;
  readonly kind: "valid" | "blocked";
}

const SAMPLE_TARGETS: readonly SampleTarget[] = [
  { label: "cloudflare.com", value: "https://Cloudflare.COM/", kind: "valid" },
  { label: "github.com", value: "github.com", kind: "valid" },
  { label: "127.0.0.1", value: "http://127.0.0.1", kind: "blocked" },
  {
    label: "metadata.google.internal",
    value: "metadata.google.internal",
    kind: "blocked",
  },
  { label: "example.com:8080", value: "example.com:8080", kind: "blocked" },
];

function isHealthResponse(value: unknown): value is HealthResponse {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return (
    typeof record.status === "string" &&
    typeof record.service === "string" &&
    typeof record.version === "string"
  );
}

function isValidateSuccess(value: unknown): value is ValidateSuccessResponse {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return record.valid === true && typeof record.domain === "string";
}

function isValidateError(value: unknown): value is ValidateErrorResponse {
  if (typeof value !== "object" || value === null) {
    return false;
  }
  const record = value as Record<string, unknown>;
  return (
    record.valid === false &&
    typeof record.code === "string" &&
    typeof record.error === "string"
  );
}

export default function App() {
  const [domainInput, setDomainInput] = useState("");
  const [validationState, setValidationState] = useState<ValidationState>({
    kind: "idle",
  });
  const [apiHealth, setApiHealth] = useState<HealthResponse | null>(null);

  useEffect(() => {
    const controller = new AbortController();

    async function checkHealth(): Promise<void> {
      try {
        const response = await fetch("/api/health", {
          method: "GET",
          signal: controller.signal,
        });
        if (!response.ok) {
          return;
        }
        const data: unknown = await response.json();
        if (isHealthResponse(data)) {
          setApiHealth(data);
        }
      } catch {
        // Silent fallback when running static frontend without worker proxy
      }
    }

    void checkHealth();
    return () => controller.abort();
  }, []);

  async function runValidation(rawDomain: string): Promise<void> {
    setValidationState({ kind: "loading" });

    try {
      const response = await fetch("/api/validate", {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
        },
        body: JSON.stringify({ domain: rawDomain }),
      });

      const payload: unknown = await response.json();

      if (response.ok && isValidateSuccess(payload)) {
        setValidationState({
          kind: "valid",
          domain: payload.domain,
          input: rawDomain,
        });
        return;
      }

      if (isValidateError(payload)) {
        setValidationState({
          kind: "invalid",
          code: payload.code,
          message: payload.error,
          input: rawDomain,
        });
        return;
      }

      setValidationState({
        kind: "network_error",
        message: "Respuesta inesperada del Worker al validar el dominio.",
      });
    } catch {
      setValidationState({
        kind: "network_error",
        message:
          "No se pudo conectar con /api/validate. Verifica que el Worker esté en ejecución.",
      });
    }
  }

  function handleSubmit(event: FormEvent<HTMLFormElement>): void {
    event.preventDefault();
    void runValidation(domainInput);
  }

  function handleSelectSample(value: string): void {
    setDomainInput(value);
    void runValidation(value);
  }

  const isLoading = validationState.kind === "loading";

  return (
    <div className="min-h-screen flex flex-col bg-[#0c0e11] text-[#edf0f5]">
      <header className="border-b border-white/[0.08] bg-[#0f1216]/90">
        <div className="mx-auto flex w-full max-w-3xl items-center justify-between px-4 py-4 sm:px-6">
          <div className="flex items-center gap-2.5">
            <div className="flex h-8 w-8 items-center justify-center rounded-md border border-white/10 bg-[#161a21]">
              <Shield className="h-4 w-4 text-emerald-400" aria-hidden="true" />
            </div>
            <div className="flex items-baseline gap-2">
              <span className="font-mono text-sm font-semibold tracking-tight text-[#edf0f5]">
                header-lens
              </span>
              <span className="font-mono text-xs text-[#7c8594]">
                v{apiHealth?.version ?? "0.1.0"}
              </span>
            </div>
          </div>

          <div className="flex items-center gap-2 font-mono text-xs text-[#8b94a3]">
            <span
              className={`h-2 w-2 rounded-full ${
                apiHealth?.status === "ok"
                  ? "bg-emerald-400"
                  : "bg-[#555e6d]"
              }`}
              aria-hidden="true"
            />
            <span>
              {apiHealth?.status === "ok" ? "edge api ok" : "edge api standby"}
            </span>
          </div>
        </div>
      </header>

      <main className="mx-auto flex w-full max-w-3xl flex-1 flex-col justify-center px-4 py-12 sm:px-6 sm:py-16">
        <section aria-labelledby="console-heading" className="space-y-8">
          <div className="space-y-3">
            <h1
              id="console-heading"
              className="text-2xl font-semibold tracking-tight text-[#f3f6fa] sm:text-3xl"
            >
              Auditor de postura HTTP y DNS en el edge
            </h1>
            <p className="max-w-2xl text-sm leading-relaxed text-[#9aa3b2] sm:text-base">
              Valida y normaliza un dominio público a través del filtro
              anti-SSRF en Cloudflare Workers antes de ejecutar inspecciones de
              cabeceras HTTP y registros DNS.
            </p>
          </div>

          <div className="rounded-lg border border-white/[0.09] bg-[#13161b] p-4 shadow-xl shadow-black/25 sm:p-6">
            <form onSubmit={handleSubmit} className="space-y-4" noValidate>
              <label
                htmlFor="domain-input"
                className="flex items-center justify-between text-xs font-medium uppercase tracking-wider text-[#8b94a3]"
              >
                <span>Dominio o URL objetivo</span>
                <span className="font-mono text-[11px] normal-case text-[#6e7787]">
                  POST /api/validate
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
                    name="domain"
                    type="text"
                    inputMode="url"
                    autoCapitalize="none"
                    autoCorrect="off"
                    spellCheck={false}
                    value={domainInput}
                    onChange={(event) => setDomainInput(event.target.value)}
                    placeholder="example.com o https://example.com"
                    className="w-full rounded-md border border-white/[0.11] bg-[#0c0e11] py-2.5 pl-10 pr-3.5 font-mono text-sm text-[#f3f6fa] placeholder:text-[#5b6474] transition-colors focus:border-emerald-400/70 focus:outline-none focus:ring-2 focus:ring-emerald-400/20"
                  />
                </div>

                <button
                  id="validate-submit"
                  type="submit"
                  disabled={isLoading}
                  className="inline-flex items-center justify-center gap-2 rounded-md bg-emerald-500 px-5 py-2.5 text-sm font-medium text-[#08120e] transition-colors hover:bg-emerald-400 focus:outline-none focus:ring-2 focus:ring-emerald-400/40 disabled:cursor-not-allowed disabled:opacity-60"
                >
                  {isLoading ? (
                    <>
                      <Loader2 className="h-4 w-4 animate-spin" aria-hidden="true" />
                      <span>Validando</span>
                    </>
                  ) : (
                    <>
                      <span>Validar</span>
                      <ArrowRight className="h-4 w-4" aria-hidden="true" />
                    </>
                  )}
                </button>
              </div>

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

            <div
              aria-live="polite"
              aria-atomic="true"
              className="mt-5 border-t border-white/[0.07] pt-5"
            >
              {validationState.kind === "idle" && (
                <div className="flex items-start gap-3 text-xs leading-relaxed text-[#7c8594]">
                  <Lock className="mt-0.5 h-4 w-4 shrink-0 text-[#6e7787]" aria-hidden="true" />
                  <p>
                    Introduce un FQDN público. Se bloquean IPs literales
                    (IPv4/IPv6, hex, octal, decimal),{" "}
                    <code className="font-mono text-[#b5becd]">localhost</code>,
                    sufijos reservados, puertos explícitos, credenciales y rutas
                    o queries.
                  </p>
                </div>
              )}

              {validationState.kind === "loading" && (
                <div className="flex items-center gap-2.5 font-mono text-xs text-[#9aa3b2]">
                  <Loader2 className="h-4 w-4 animate-spin text-emerald-400" aria-hidden="true" />
                  <span>Evaluando reglas anti-SSRF en el Worker…</span>
                </div>
              )}

              {validationState.kind === "valid" && (
                <div
                  id="validation-result-valid"
                  className="rounded-md border border-emerald-500/25 bg-emerald-950/25 p-4"
                >
                  <div className="flex items-start gap-3">
                    <CheckCircle2
                      className="mt-0.5 h-4 w-4 shrink-0 text-emerald-400"
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-sm font-medium text-emerald-200">
                          Dominio público válido y normalizado
                        </p>
                        <span className="rounded bg-emerald-500/15 px-2 py-0.5 font-mono text-[11px] text-emerald-300">
                          200 OK
                        </span>
                      </div>
                      <p className="break-all font-mono text-sm text-[#f3f6fa]">
                        {validationState.domain}
                      </p>
                      <p className="text-xs text-[#9aa3b2]">
                        Apto para auditoría HTTP/DNS en la siguiente fase. No se
                        realizó ninguna petición externa todavía.
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {validationState.kind === "invalid" && (
                <div
                  id="validation-result-invalid"
                  className="rounded-md border border-rose-500/25 bg-rose-950/25 p-4"
                >
                  <div className="flex items-start gap-3">
                    <ShieldAlert
                      className="mt-0.5 h-4 w-4 shrink-0 text-rose-400"
                      aria-hidden="true"
                    />
                    <div className="min-w-0 flex-1 space-y-1.5">
                      <div className="flex flex-wrap items-center justify-between gap-2">
                        <p className="text-sm font-medium text-rose-200">
                          Objetivo rechazado por la política anti-SSRF
                        </p>
                        <span className="rounded bg-rose-500/15 px-2 py-0.5 font-mono text-[11px] text-rose-300">
                          {validationState.code}
                        </span>
                      </div>
                      <p className="text-xs leading-relaxed text-[#d7dce5]">
                        {validationState.message}
                      </p>
                    </div>
                  </div>
                </div>
              )}

              {validationState.kind === "network_error" && (
                <div
                  id="validation-result-error"
                  className="rounded-md border border-amber-500/25 bg-amber-950/25 p-4"
                >
                  <div className="flex items-start gap-3">
                    <AlertTriangle
                      className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                      aria-hidden="true"
                    />
                    <p className="text-xs leading-relaxed text-amber-100">
                      {validationState.message}
                    </p>
                  </div>
                </div>
              )}
            </div>
          </div>

          <aside
            aria-label="Estado del proyecto"
            className="rounded-lg border border-amber-500/20 bg-[#141410] p-4 sm:p-5"
          >
            <div className="flex items-start gap-3">
              <AlertTriangle
                className="mt-0.5 h-4 w-4 shrink-0 text-amber-400"
                aria-hidden="true"
              />
              <div className="space-y-1.5">
                <h2 className="font-mono text-xs font-semibold uppercase tracking-wider text-amber-300">
                  Fase 1 — Motor de escaneo HTTP/DNS en construcción
                </h2>
                <p className="text-xs leading-relaxed text-[#a8adb8]">
                  Esta versión funda la arquitectura en Cloudflare Workers, el
                  validador anti-SSRF y las cabeceras defensivas de la API. La
                  inspección activa de cabeceras HTTP (HSTS, CSP, cookies) y
                  postura DNS (SPF, DMARC, CAA, DNSSEC) llegará en las próximas
                  fases.
                </p>
              </div>
            </div>
          </aside>
        </section>
      </main>

      <footer className="border-t border-white/[0.06]">
        <div className="mx-auto flex w-full max-w-3xl flex-col gap-2 px-4 py-5 text-xs text-[#6e7787] sm:flex-row sm:items-center sm:justify-between sm:px-6">
          <span>Zero PII · Sin almacenamiento ni rastreadores</span>
          <span className="font-mono">Cloudflare Workers · Hono · Vite</span>
        </div>
      </footer>
    </div>
  );
}
