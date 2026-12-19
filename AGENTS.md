# AGENTS.md — Operational Guidelines for `header-lens`

This file defines mandatory engineering, security, and workflow rules for AI agents and human contributors working on `header-lens`.

## 1. Project Overview & Architecture

`header-lens` is a lightweight HTTP security headers and DNS posture auditor running 100% on Cloudflare Workers (Static Assets + Hono Edge API).

- **Frontend (`src/`)**: Vite + React + strict TypeScript + Tailwind CSS + Lucide icons. Built to `./dist` and served via Cloudflare Static Assets (`not_found_handling: "single-page-application"`).
- **Edge API (`src/worker/`)**: Hono application mounted at `/api/*` (`run_worker_first: ["/api/*"]` in `wrangler.jsonc`).
- **Validation & Testing**: Zod for runtime schema validation; Vitest for unit and integration tests.

## 2. Mandatory Coding Standards

- **Strict TypeScript — zero `any`**:
  - `strict: true`, `noUncheckedIndexedAccess: true`, `noImplicitOverride: true`, and `exactOptionalPropertyTypes: true` (where practical) must stay enabled.
  - Never use `any`, `@ts-ignore`, or `@ts-expect-error` to bypass type errors. Use `unknown` + Zod schemas or explicit type guards instead.
- **Keep frontend and Worker types cleanly separated**:
  - Frontend code uses DOM/browser types (`tsconfig.app.json`).
  - Worker code uses Cloudflare Workers runtime types (`tsconfig.worker.json`).
  - Shared pure TypeScript types/schemas (if introduced) must have zero runtime environment assumptions.

## 3. Privacy & Zero-PII Policy

- **Zero PII**: Never log, store, cache, or echo personally identifiable information (client IP addresses, `CF-Connecting-IP`, `Authorization` headers, cookies, query tokens, or user agents).
- Error responses must return clean, structured, non-sensitive error codes and messages — never raw stack traces or internal environment details.
- Do not introduce third-party analytics, telemetry scripts, or external trackers.

## 4. Defensive Security Rules (Non-Negotiable)

- **Mandatory Anti-SSRF Validation**:
  - Every user-supplied domain or URL **must** pass through `src/worker/security/domainValidator.ts` (`validateDomain`) before any outbound network call, DNS query, or processing.
  - Reject literal IPv4/IPv6 addresses (including hex, octal, decimal, shorthand, and IPv4-mapped IPv6), `localhost`, reserved/private suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`), explicit ports, embedded credentials (`user@host`), suspicious paths/queries, control characters, and domains without a valid public TLD.
  - In future scanning phases, follow-up redirects must re-validate every hop against the anti-SSRF validator, enforce strict hop/timeout/body-size limits, and never follow redirects to private/internal destinations.
- **Defensive Response Headers**:
  - All `/api/*` responses must pass through `src/worker/middleware/securityHeaders.ts`, enforcing strict `Content-Security-Policy`, `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and a restrictive `Permissions-Policy`.
- **Safe Output Rendering**:
  - Never use `dangerouslySetInnerHTML` or inject unescaped remote header/DNS values into HTML/Markdown sinks.

## 5. Cloudflare Bindings Governance

- **Never introduce Cloudflare bindings** (KV, D1, R2, Queues, Durable Objects, Rate Limiting, Secrets, Service Bindings, AI, etc.) silently.
- Before adding any new binding:
  1. Document its exact purpose, data retention/zero-PII impact, and failure mode in `README.md` (including the Architecture and Threat Model sections) and `AGENTS.md`.
  2. Declare it explicitly in `wrangler.jsonc` (or as documented commented templates when optional) and in the typed `Env` interface inside `src/worker/env.ts`.
  3. Ensure local development, previews, and tests work deterministically without requiring production IDs or secrets.
- **Approved Optional Bindings (`v1.0.0`, `src/worker/env.ts`)**:
  - `AUDIT_CACHE` (`KVNamespace`): caches public audit reports under `audit:v1:<normalizedDomain>` with fixed 600s TTL (zero PII, zero cookie values). Failure/corruption degrades silently to live scan.
  - `AUDIT_DB` (`D1Database`): stores strictly anonymous aggregate scores and control flags in `audit_telemetry` (`migrations/0001_initial_telemetry.sql`) — **never** domain names, IP addresses, or User-Agent strings. Failure/unmigrated DB degrades silently.
  - `TURNSTILE_SITE_KEY` & `TURNSTILE_SECRET_KEY` (`string`): enables Cloudflare Turnstile anti-bot verification on `POST /api/audit` only when **both** are set (never sends client IP to `siteverify`; never exposes secret key). Absent keys degrade cleanly to open dev/preview mode.

## 6. Git Workflow & Quality Gates

- **Always work via Pull Requests**:
  - Never push directly to `main`.
  - Create a dedicated feature/fix branch (e.g. `feat/...`, `fix/...`, `docs/...`, `chore/...`) and open a PR targeting `main`.
- **Required Pre-Commit Verification**:
  Before committing or pushing any change, run and verify all three gates pass with **0 errors**:
  ```bash
  npm run typecheck
  npm test
  npm run build
  ```
- Also ensure `npm audit --audit-level=high` passes with no high/critical vulnerabilities (enforced in `.github/workflows/ci.yml`).

## Brand & UI Tokens (Suite Contract)

`header-lens` shares a unified dark-first visual contract with its sister tool [`ci-lens`](https://ci-lens.caceresmynor.workers.dev) — no light/dark theme toggle in the web UI, while keeping a high-contrast light `@media print` stylesheet for PDF export.

### Mandatory `:root` CSS Custom Properties (`src/index.css`)

```css
:root {
  --bg-canvas: #090d0f;
  --bg-surface: #0f1519;
  --bg-elevated: #0b1013;
  --border-subtle: #1e2930;
  --border-hover: #2d3d47;
  --text-primary: #f1f5f9;
  --text-secondary: #94a3b8;
  --text-muted: #64748b;
  --accent-primary: #10b981;
  --accent-hover: #059669;
  --accent-warn: #f59e0b;
  --accent-danger: #f43f5e;
  --accent-info: #38bdf8;
}
```

### Suite Layout Rules

- **Header**: Left side displays the framed icon + `header-lens` + version (`v1.1.0`) in monospace; right side displays the compact `ES | EN` language switcher and `API ok` status indicator without horizontal overflow on 360 px mobile screens.
- **Footer**: Displays `header-lens v1.1.0`, zero-PII notice, and a discreet ecosystem link bar to the GitHub repository (`https://github.com/caceresmynor/header-lens`) and `ci-lens` (`https://ci-lens.caceresmynor.workers.dev`) using `rel="noopener noreferrer"`.
- **i18n & KV Cache Separation**: UI translation (`es` / `en`) lives exclusively in the frontend (`src/i18n/`). Cloudflare KV (`AUDIT_CACHE`) remains 100% language-agnostic so switching `ES ↔ EN` re-renders cached or live reports instantaneously without re-scanning or re-consuming Turnstile tokens.

