# header-lens `v1.1.0`

Edge-based HTTP security headers & DNS posture auditor built 100% on **Cloudflare Workers** (Static Assets + Hono API + optional KV, D1, and Turnstile).

> **Production Ready (`v1.1.0`):** Defensive HTTP header & DoH DNS inspection, deterministic `0–100` scoring, copyable multi-platform remediation snippets, zero-dependency safe exports (Markdown, JSON, CWE-1236 CSV, PDF), edge caching in **Cloudflare KV** (100% language-agnostic), anonymous Zero-PII telemetry in **Cloudflare D1**, anti-bot verification via **Cloudflare Turnstile**, full **bilingual `ES / EN` UI & exports** (auto-detected from browser language with `localStorage` persistence), and the shared dark-first **Suite Contract** visual identity with [`ci-lens`](https://ci-lens.caceresmynor.workers.dev).

## Purpose

`header-lens` provides a fast, privacy-preserving console to evaluate a public domain's HTTP security headers and DNS posture directly from the Cloudflare edge — with zero user tracking, zero PII storage, and defense-in-depth protections against SSRF, abuse, XSS, and CSV formula injection.

## Architecture

A single Cloudflare Worker serves both the compiled SPA static assets (`./dist`) and the `/api/*` Hono backend (`run_worker_first: ["/api/*"]`), protected by Cloudflare WAF at the edge and optionally backed by KV, D1, and Turnstile.

```mermaid
flowchart LR
  User["Browser / Client"] -->|"HTTPS"| WAF["Cloudflare WAF (Free Rate Limiting)"]
  WAF -->|"GET /* (SPA Assets)"| Assets["Cloudflare Static Assets (./dist)"]
  WAF -->|"GET/POST /api/*"| Worker["Cloudflare Worker (Hono API)"]
  subgraph WorkerBoundary["src/worker/"]
    Worker --> SecHeaders["securityHeaders Middleware"]
    SecHeaders --> Health["GET /api/health (capabilities)"]
    SecHeaders --> Stats["GET /api/stats"]
    SecHeaders --> Validate["POST /api/validate (Zod)"]
    SecHeaders --> Audit["POST /api/audit (Zod)"]
    Validate --> AntiSSRF["domainValidator (Anti-SSRF)"]
    Audit --> AntiSSRF
    AntiSSRF --> Turnstile["Turnstile siteverify (Optional)"]
    Turnstile --> KVCache["auditCache (KV, 600s TTL)"]
    KVCache -->|"Cache Miss"| HttpAudit["httpAudit (<= 3 Hops, 4s Timeout)"]
    KVCache -->|"Cache Miss"| DnsAudit["dnsAudit (Cloudflare DoH, 4s Timeout)"]
    HttpAudit --> Scoring["scoring (0-100, A+ to F)"]
    DnsAudit --> Scoring
    Scoring -.->|"waitUntil (Live Scans Only)"| D1["telemetryStore (D1 Zero-PII)"]
  end
  Turnstile -->|"POST siteverify"| CFChallenge["challenges.cloudflare.com"]
  KVCache <--> KV[("Cloudflare KV (AUDIT_CACHE)")]
  D1 --> DB[("Cloudflare D1 (AUDIT_DB)")]
  Stats --> DB
  HttpAudit -->|"Guarded HTTPS/HTTP"| Target["Public Target Domain"]
  DnsAudit -->|"TXT / _dmarc / CAA"| DoH["cloudflare-dns.com/dns-query"]
```

## Threat Model

| Threat | Attack Vector | Mitigation (`v1.0.0`) |
| --- | --- | --- |
| **SSRF** | Submitting loopback/private/metadata IPs (`127.0.0.1`, `169.254.169.254`, `[::1]`, hex `0x7f000001`, octal `0177.0.0.1`, decimal `2130706433`), `localhost`, reserved suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`), explicit ports, credentials (`user@host`), or parser-confusion characters (`\`, `%`, fullwidth Unicode). | **Enforced:** `src/worker/security/domainValidator.ts` strictly normalizes to ASCII public FQDNs and blocks all IP literals, reserved suffixes, ports, credentials, paths, queries, and non-ASCII characters before any outbound request. |
| **Unsafe Redirects** | Public domain responds with `301`/`302`/`307`/`308` pointing to an internal IP (`127.0.0.1`, `169.254.169.254`), `localhost`, non-standard port, non-HTTP scheme, or infinite redirect loop. | **Enforced:** `src/worker/audit/httpAudit.ts` uses `redirect: "manual"`, caps redirects at 3 hops (`TOO_MANY_REDIRECTS`), resolves each `Location` header, blocks non-HTTP(S) schemes / credentials / non-standard ports, and re-runs `validateDomain` on every hop before fetching (`REDIRECT_SSRF_BLOCKED`). |
| **Abuse & Denial of Service (DoS)** | Automated bots spamming `/api/audit`, repeated scans against the same target, oversized payloads, slowloris upstreams, or giant response bodies. | **Layered Defense:** (1) Optional **Cloudflare Turnstile** (`src/worker/security/turnstile.ts`, 4000 ms timeout) blocks automated submissions with `403`; (2) **Cloudflare KV cache** (`AUDIT_CACHE`, 600 s TTL) absorbs repeat queries on the same domain without outbound fetches; (3) Free **Cloudflare WAF Rate Limiting** rule at the edge caps burst traffic per IP; (4) Strict 4000 ms `AbortController` timeouts (`504`), immediate `response.body?.cancel()`, and 512-char header truncation. |
| **XSS & Clickjacking** | Injecting malicious scripts via crafted domain inputs, echoed remote HTTP headers/DNS TXT records, or framing the console on untrusted sites. | **Enforced:** React auto-escaping with zero `dangerouslySetInnerHTML`, control-character stripping on remote headers/TXT records, strict `Content-Security-Policy` on API (`default-src 'none'; frame-ancestors 'none'`) and Static Assets (`public/_headers`, allowing only `'self'` and `https://challenges.cloudflare.com` for Turnstile `script-src`/`frame-src`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and restrictive `Permissions-Policy`. |
| **CSV Formula Injection (CWE-1236)** | Malicious remote HTTP headers or DNS TXT records starting with `=`, `+`, `-`, `@`, `\t`, `\r` (or leading spaces/control chars before them) executing spreadsheet commands when an exported `.csv` is opened in Excel or LibreOffice Calc. | **Enforced:** `src/utils/exporters.ts` (`neutralizeCsvFormula` + `escapeCsvCell`) prefixes any formula-triggering cell with `'`, applies RFC 4180 escaping, and prepends a UTF-8 BOM (`\uFEFF`). |
| **PII & Target Indexing** | Logging client IP addresses, echoing `Set-Cookie` values, or building a public database of vulnerable third-party domains. | **Privacy & Ethics by Design:** `audit_telemetry` in Cloudflare D1 stores **only** numeric scores, letter grades, and boolean control flags — **never** audited domain names, IP addresses, cookies, or User-Agent strings. This prevents leaking which targets users evaluate and avoids creating an exploitable index of poorly configured websites. Turnstile verification intentionally omits `remoteip`. |

## API Endpoints

| Method & Path | Payload | Description | Responses |
| --- | --- | --- | --- |
| `GET /api/health` | — | Liveness check + active runtime capabilities (never exposes secrets) | `200` `{ status: "ok", service: "header-lens", version: "1.1.0", capabilities: { cache, telemetry, turnstile }, turnstileSiteKey }` |
| `GET /api/stats` | — | Anonymous aggregated community telemetry from D1 (graceful empty fallback if unbound) | `200` `{ enabled, totalAudits, averageScore, gradeDistribution, controlAdoption }` |
| `POST /api/validate` | `{ "domain": "example.com" }` | Validates and normalizes a public FQDN through the anti-SSRF filter | `200` `{ valid: true, domain }` · `400` `{ valid: false, code, error }` |
| `POST /api/audit` | `{ "target": "example.com", "turnstileToken"?: "..." }` | Runs Turnstile verification (when configured), checks KV cache (`audit:v1:<domain>`), runs parallel HTTP + DoH audit, records anonymous D1 telemetry on live scans | `200` `AuditReport` (with `cache` metadata) · `400` invalid/SSRF · `403` Turnstile required/failed · `502` upstream error / redirect loop · `504` timeout (> 4000 ms) |

## Remediation & Export Features

### Copyable Remediation Engine (`src/utils/remediation.ts`)

- **Per-Finding Guidance (`Cómo remediar`):** Every `fail` or `warn` finding includes ready-to-copy snippets across **Cloudflare (`public/_headers` / DNS)**, **Hono (Worker middleware)**, and **Nginx**.
- **Consolidated `public/_headers` Block:** One-click copyable Cloudflare `_headers` block combining only the missing or weak HTTP headers detected for the audited domain.
- **Mobile & Subdomain UX:** Long `observed` values (> 160 chars) collapse cleanly on screen with expand/copy controls, and subdomains or shared platforms (`*.workers.dev`, `*.pages.dev`, `*.vercel.app`, `*.netlify.app`, `*.github.io`, etc.) show a contextual DNS inheritance notice.

### Zero-Dependency Report Exports (`src/utils/exporters.ts`)

| Format | Extension / Method | Highlights |
| --- | --- | --- |
| **Markdown** | `.md` | Jira/GitHub Issues ready; escapes `\|` and line breaks; appends consolidated `public/_headers` remediation when applicable. |
| **JSON** | `.json` | Pretty-printed (2 spaces) typed `AuditReport`, zero PII. |
| **CSV** | `.csv` | Excel-compatible UTF-8 BOM (`\uFEFF`), RFC 4180 quoting, and mandatory **CWE-1236 CSV Formula Injection** neutralization. |
| **PDF** | `window.print()` + `@media print` | High-contrast light print layout hiding form/controls, auto-expanding collapsed values, and preventing mid-card page splits (`break-inside: avoid`). |

## Deterministic Scoring Model (0–100)

The overall score combines **65 points for HTTP posture** and **35 points for DNS posture**.

### HTTP Posture (65 pts)

| Check ID | Control | Max Pts | Criteria |
| --- | --- | ---: | --- |
| `http-redirect` | Redirección HTTP → HTTPS | 8 | `8` redirects `http://` → public `https://` · `4` port 80 unreachable · `2` redirects to `http://` · `0` serves plaintext or unsafe redirect |
| `hsts` | `Strict-Transport-Security` | 12 | `12` `max-age >= 15552000` + `includeSubDomains` · `9` `max-age >= 15552000` without `includeSubDomains` · `4` short `max-age` · `0` missing or `max-age=0` |
| `csp` | `Content-Security-Policy` | 14 | `14` active CSP without `'unsafe-inline'`, `'unsafe-eval'`, or `*` in `default-src`/`script-src` · `7`/`5` active CSP with weaknesses · `3` Report-Only · `0` missing |
| `x-content-type-options` | `X-Content-Type-Options` | 8 | `8` `nosniff` · `0` missing or invalid |
| `x-frame-options` | Anti-Clickjacking (`XFO` / `frame-ancestors`) | 7 | `7` `DENY`/`SAMEORIGIN` or restrictive CSP `frame-ancestors` · `3` `frame-ancestors *` · `0` missing |
| `referrer-policy` | `Referrer-Policy` | 6 | `6` `no-referrer`, `same-origin`, `strict-origin`, or `strict-origin-when-cross-origin` · `3` moderate policy · `0` `unsafe-url` or missing |
| `permissions-policy` | `Permissions-Policy` | 6 | `6` present · `0` missing |
| `set-cookie` | `Set-Cookie` Flags (Zero Cookie Values) | 4 | `4` no cookies or all have `Secure`, `HttpOnly`, and `SameSite` · `2` all `Secure` but missing `HttpOnly`/`SameSite` · `0` missing `Secure` or invalid `SameSite=None` |
| `server-exposure` | `Server` / `X-Powered-By` Exposure | 0 | Informational (`info` if absent/generic, `warn` if version numbers or `X-Powered-By` are exposed) |

### DNS Posture via DoH (35 pts)

| Check ID | Control | Max Pts | Criteria |
| --- | --- | ---: | --- |
| `dns-spf` | SPF (`TXT` apex) | 10 | `10` single record with `-all` · `7` `~all` or `redirect=` · `2` `?all` or missing `all` · `0` `+all`, duplicate records, or missing |
| `dns-dmarc` | DMARC (`TXT` `_dmarc`) | 12 | `12` `p=reject` · `9` `p=quarantine` · `4` `p=none` · `0` missing, invalid, or duplicate |
| `dns-caa` | CAA (`CAA` apex) | 7 | `7` one or more CAA records present · `0` missing |
| `dns-dnssec` | DNSSEC (`AD` flag) | 6 | `6` DoH `AD=true` · `0` `AD=false` |

### Letter Grades

| Score | Grade |
| --- | --- |
| 95 – 100 | `A+` |
| 85 – 94 | `A` |
| 75 – 84 | `B` |
| 60 – 74 | `C` |
| 40 – 59 | `D` |
| 0 – 39 | `F` |

## Aprovisionamiento en Cloudflare (KV, D1, Turnstile y WAF)

Todos los bindings de la plataforma son **opcionales** y degradan con seguridad cuando no existen (por ejemplo en CI, desarrollo local o Cloudflare Preview URLs). Para activar el stack completo en producción:

### 1. Crear el namespace de caché en Cloudflare KV (`AUDIT_CACHE`)

```bash
npx wrangler kv namespace create AUDIT_CACHE
```

Copia el `id` devuelto y descomenta el bloque `kv_namespaces` en `wrangler.jsonc` (o enlázalo desde **Workers & Pages → header-lens → Settings → Bindings** con el nombre exacto `AUDIT_CACHE`).

### 2. Crear la base de datos anónima en Cloudflare D1 (`AUDIT_DB`) y aplicar la migración

```bash
# Crear la base de datos D1
npx wrangler d1 create header-lens-telemetry

# Aplicar la migración inicial (migrations/0001_initial_telemetry.sql) en producción
npx wrangler d1 migrations apply header-lens-telemetry --remote
```

Descomenta el bloque `d1_databases` en `wrangler.jsonc` con tu `database_id` real (o enlázalo desde el dashboard de Cloudflare con el nombre exacto `AUDIT_DB`).

### 3. Configurar Cloudflare Turnstile (`TURNSTILE_SITE_KEY` y `TURNSTILE_SECRET_KEY`)

1. Crea un widget en **Cloudflare Dashboard → Turnstile → Add widget** (modo *Managed*, agregando tu dominio de producción y opcionalmente `*.workers.dev`).
2. Configura la clave pública en `wrangler.jsonc` (`vars.TURNSTILE_SITE_KEY`) o en **Settings → Variables and Secrets** como variable de texto plano:
   - Nombre exacto: `TURNSTILE_SITE_KEY`
3. Guarda la clave secreta como secreto cifrado del Worker:
   ```bash
   npx wrangler secret put TURNSTILE_SECRET_KEY
   ```
   - Nombre exacto: `TURNSTILE_SECRET_KEY`

> Turnstile se activa automáticamente en backend y frontend **únicamente cuando ambas variables están presentes**. La CSP de `public/_headers` ya autoriza estrictamente `https://challenges.cloudflare.com` en `script-src` y `frame-src`.

### 4. Regla gratuita de Rate Limiting en Cloudflare WAF (recomendado con dominio personalizado)

En **Cloudflare Dashboard → Security → WAF → Rate limiting rules → Create rule**:
- **Expression:** `(http.request.uri.path eq "/api/audit" and http.request.method eq "POST")`
- **Characteristics:** `IP`
- **Requests:** `20` requests per `1 minute`
- **Action:** `Block` (o `Managed Challenge`) durante `60` segundos.

## Tech Stack

- **Frontend:** Vite, React 19, strict TypeScript (no `any`), Tailwind CSS v4, Lucide icons
- **Edge API:** Hono running on Cloudflare Workers (`src/worker/index.ts`)
- **Edge Platform (Optional):** Cloudflare KV (`AUDIT_CACHE`), Cloudflare D1 (`AUDIT_DB`), Cloudflare Turnstile, Cloudflare WAF
- **Validation & Testing:** Zod + Vitest (zero runtime bloat)
- **CI:** GitHub Actions (`.github/workflows/ci.yml`) running `typecheck`, `test`, `build`, and `npm audit --audit-level=high`

## Local Development

Prerequisites: **Node.js 22+** and **npm**.

```bash
# Install dependencies
npm ci

# Run verification suite (required before every commit)
npm run typecheck
npm test
npm run build
npm audit --audit-level=high
```

### Running Locally

- **Full-stack Cloudflare Worker preview (recommended):**
  ```bash
  npm run preview
  ```
  Builds `./dist` and starts `wrangler dev`, serving both the SPA and `/api/*` from the same origin.

- **Separate Vite HMR + Worker API:**
  ```bash
  # Terminal 1 — Edge Worker API on http://127.0.0.1:8787
  npm run dev:worker

  # Terminal 2 — Vite frontend with /api proxy to Wrangler
  npm run dev
  ```

## Suite DevSecOps / Open-Source

`header-lens` is part of an open-source, Zero-PII DevSecOps suite deployed on Cloudflare Workers:

- **[Mynor Cáceres · Hub](https://caceresmynor-hub.caceresmynor.workers.dev/)** — Central portfolio and project index.
- **[`ci-lens`](https://ci-lens.caceresmynor.workers.dev/)** — GitHub Actions & CI/CD security posture analyzer.
- **[`cert-sim`](https://cert-sim.caceresmynor.workers.dev/)** — Cybersecurity certification exam simulator.

## Security & Contributing

- See [`SECURITY.md`](./SECURITY.md) for responsible vulnerability disclosure.
- See [`AGENTS.md`](./AGENTS.md) for mandatory coding, security, Cloudflare bindings, and PR workflow guidelines.
- Licensed under the [MIT License](./LICENSE).
