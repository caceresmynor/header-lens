# header-lens

Edge-based HTTP security headers & DNS posture auditor built 100% on **Cloudflare Workers** (Static Assets + Hono API).

> **Project Status:** Phase 3 (Remediation & Safe Export) — Defensive HTTP/DoH audit engine, deterministic 0–100 scoring, copyable remediation snippets (Cloudflare `_headers`/DNS, Hono, Nginx), zero-dependency report exports (Markdown, JSON, CWE-1236-safe CSV, PDF via print CSS), and mobile UX polish are live. KV cache, anonymous D1 metrics, and Turnstile arrive in Phase 4.

## Purpose

`header-lens` provides a fast, privacy-preserving, stateless console to evaluate a public domain's web and DNS security posture directly from the edge — with zero user tracking, zero PII retention, and defense-in-depth protections against SSRF, XSS, and spreadsheet formula injection.

## Architecture

A single Cloudflare Worker serves both the compiled SPA static assets (`./dist`) and the `/api/*` Hono backend (`run_worker_first: ["/api/*"]`), with zero Cloudflare KV/D1/Turnstile bindings in Phases 1–3.

```mermaid
flowchart LR
  User["Browser / Client"] -->|"GET /* (SPA Assets)"| Assets["Cloudflare Static Assets (./dist)"]
  User -->|"GET/POST /api/*"| Worker["Cloudflare Worker (Hono API)"]
  subgraph WorkerBoundary["src/worker/"]
    Worker --> SecHeaders["securityHeaders Middleware"]
    SecHeaders --> Health["GET /api/health"]
    SecHeaders --> Validate["POST /api/validate (Zod)"]
    SecHeaders --> Audit["POST /api/audit (Zod)"]
    Validate --> AntiSSRF["domainValidator (Anti-SSRF)"]
    Audit --> AntiSSRF
    AntiSSRF --> HttpAudit["httpAudit (Manual Redirects <= 3, 4s Timeout)"]
    AntiSSRF --> DnsAudit["dnsAudit (Cloudflare DoH JSON, 4s Timeout)"]
    HttpAudit --> Scoring["scoring (0-100, A+ to F)"]
    DnsAudit --> Scoring
  end
  HttpAudit -->|"Guarded HTTPS/HTTP"| Target["Public Target Domain"]
  DnsAudit -->|"TXT / _dmarc / CAA"| DoH["cloudflare-dns.com/dns-query"]
```

## Threat Model

| Threat | Attack Vector | Mitigation (Current & Planned) |
| --- | --- | --- |
| **SSRF** | Submitting loopback/private/metadata IPs (`127.0.0.1`, `169.254.169.254`, `[::1]`, hex `0x7f000001`, octal `0177.0.0.1`, decimal `2130706433`), `localhost`, reserved suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`), explicit ports, credentials (`user@host`), or parser-confusion characters (`\`, `%`, fullwidth Unicode). | **Enforced:** `src/worker/security/domainValidator.ts` strictly normalizes to ASCII public FQDNs and blocks all IP literals, reserved suffixes, ports, credentials, paths, queries, and non-ASCII characters before any outbound request. |
| **Unsafe Redirects** | Public domain responds with `301`/`302`/`307`/`308` pointing to an internal IP (`127.0.0.1`, `169.254.169.254`), `localhost`, non-standard port, non-HTTP scheme, or infinite redirect loop. | **Enforced:** `src/worker/audit/httpAudit.ts` uses `redirect: "manual"`, caps redirects at 3 hops (`TOO_MANY_REDIRECTS`), resolves each `Location` header, blocks non-HTTP(S) schemes / credentials / non-standard ports, and re-runs `validateDomain` on every hop before fetching (`REDIRECT_SSRF_BLOCKED`). |
| **Denial of Service (DoS)** | Oversized request payloads, slowloris/stalled upstream targets, giant HTTP response bodies, or abusive request bursts against the Worker. | **Enforced:** Strict input length cap (512 chars raw / 253 chars FQDN), 4000 ms per-request `AbortController` timeouts (`504`), immediate `response.body?.cancel()` so response bodies are never buffered, and 512-char truncation on echoed header values. **Phase 4:** Documented rate limiting / Turnstile. |
| **XSS & Clickjacking** | Injecting malicious scripts via crafted domain inputs, echoed remote HTTP headers/DNS TXT records, or framing the console on untrusted sites. | **Enforced:** React auto-escaping with zero `dangerouslySetInnerHTML`, control-character stripping on remote headers/TXT records, strict `Content-Security-Policy` on both API (`default-src 'none'; frame-ancestors 'none'`) and Static Assets (`public/_headers`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and restrictive `Permissions-Policy`. |
| **CSV Formula Injection (CWE-1236)** | Malicious remote HTTP headers or DNS TXT records starting with `=`, `+`, `-`, `@`, `\t`, `\r` (or leading spaces/control chars before them) executing spreadsheet commands when an exported `.csv` is opened in Excel or LibreOffice Calc. | **Enforced:** `src/utils/exporters.ts` (`neutralizeCsvFormula` + `escapeCsvCell`) prefixes any formula-triggering cell with a single quote (`'`), applies RFC 4180 escaping, and prepends a UTF-8 BOM (`\uFEFF`) for safe Excel decoding. |
| **PII & Secret Leakage** | Logging client IP addresses, echoing `Set-Cookie` names/values, or returning query tokens from redirected URLs. | **Enforced:** Strictly stateless and zero-PII (`AGENTS.md`); `Set-Cookie` names and values are discarded immediately (only flag counts are reported), query strings/fragments are stripped from reported redirect URLs, no analytics/trackers, and `Cache-Control: no-store` on all API responses. |

## Remediation & Export Features (Phase 3)

### Copyable Remediation Engine (`src/utils/remediation.ts`)

- **Per-Finding Guidance (`Cómo remediar`):** Every `fail` or `warn` finding includes ready-to-copy snippets tailored by platform:
  - **Cloudflare (`public/_headers` / DNS):** static header rules for HTTP findings and copy-ready `TXT`/`CAA`/DNSSEC guidance for DNS findings.
  - **Hono (Worker middleware):** TypeScript header and cookie snippets for Cloudflare Workers APIs.
  - **Nginx:** `add_header ... always;`, HTTPS redirect, `server_tokens off`, and `proxy_cookie_flags` directives.
- **Consolidated `public/_headers` Block:** One-click copyable Cloudflare `_headers` block combining only the missing or weak HTTP headers detected for the audited domain.
- **Mobile & Subdomain UX:** Long `observed` values (> 160 chars) collapse cleanly on screen with expand/copy controls, and subdomains or shared hosting platforms (`*.workers.dev`, `*.pages.dev`, `*.vercel.app`, `*.netlify.app`, `*.github.io`, etc.) display a contextual DNS notice explaining apex inheritance.

### Zero-Dependency Report Exports (`src/utils/exporters.ts`)

| Format | Extension / Method | Highlights |
| --- | --- | --- |
| **Markdown** | `.md` | Ready for Jira / GitHub Issues; escapes `\|` and line breaks so tables never break; appends consolidated `public/_headers` remediation when applicable. |
| **JSON** | `.json` | Pretty-printed (2 spaces) typed `AuditReport`, zero PII. |
| **CSV** | `.csv` | Excel-compatible UTF-8 BOM (`\uFEFF`), RFC 4180 quoting, and mandatory **CWE-1236 CSV Formula Injection** neutralization on every cell. |
| **PDF** | `window.print()` + `@media print` | High-contrast light print layout hiding form/controls, auto-expanding collapsed values, and preventing mid-card page splits (`break-inside: avoid`). |

## API Endpoints

| Method & Path | Payload | Description | Responses |
| --- | --- | --- | --- |
| `GET /api/health` | — | Service liveness check | `200` `{ "status": "ok", "service": "header-lens", "version": "0.3.0" }` |
| `POST /api/validate` | `{ "domain": "example.com" }` | Validates and normalizes a public FQDN through the anti-SSRF filter | `200` `{ "valid": true, "domain": "example.com" }` · `400` `{ "valid": false, "code": "...", "error": "..." }` |
| `POST /api/audit` | `{ "target": "example.com" }` | Runs parallel HTTP header inspection and Cloudflare DoH DNS posture audit with deterministic 0–100 scoring | `200` `AuditReport` · `400` invalid input or SSRF / redirect block · `502` upstream unreachable / redirect loop · `504` upstream timeout (> 4000 ms) |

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

## Tech Stack

- **Frontend:** Vite, React 19, strict TypeScript (no `any`), Tailwind CSS v4, Lucide icons
- **Edge API:** Hono running on Cloudflare Workers (`src/worker/index.ts`)
- **Validation & Testing:** Zod + Vitest
- **Hosting & Config:** Cloudflare Workers Static Assets (`wrangler.jsonc`) — zero Cloudflare bindings in Phases 1–3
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

## Security & Contributing

- See [`SECURITY.md`](./SECURITY.md) for responsible vulnerability disclosure.
- See [`AGENTS.md`](./AGENTS.md) for mandatory coding, security, Cloudflare bindings, and PR workflow guidelines.
- Licensed under the [MIT License](./LICENSE).
