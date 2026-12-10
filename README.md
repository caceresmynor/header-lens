# header-lens

Edge-based HTTP security headers & DNS posture auditor built 100% on **Cloudflare Workers** (Static Assets + Hono API).

> **Project Status:** Phase 1 (Foundation) — Anti-SSRF domain validation, defensive API security headers, strict TypeScript/CI gates, and the base security console UI are live. The active HTTP header and DNS scanning engine is under construction for upcoming phases.

## Purpose

`header-lens` provides a fast, privacy-preserving, stateless console to evaluate a public domain's web and DNS security posture directly from the edge — with zero user tracking, zero PII retention, and defense-in-depth protections against SSRF and abuse.

## Architecture

A single Cloudflare Worker serves both the compiled SPA static assets (`./dist`) and the `/api/*` Hono backend (`run_worker_first: ["/api/*"]`), with zero external databases or undocumented bindings in Phase 1.

```mermaid
flowchart LR
  User["Browser / Client"] -->|"GET /* (SPA Assets)"| Assets["Cloudflare Static Assets (./dist)"]
  User -->|"GET/POST /api/*"| Worker["Cloudflare Worker (Hono API)"]
  subgraph WorkerBoundary["src/worker/"]
    Worker --> SecHeaders["securityHeaders Middleware"]
    SecHeaders --> Health["GET /api/health"]
    SecHeaders --> Validate["POST /api/validate (Zod)"]
    Validate --> AntiSSRF["domainValidator (Anti-SSRF)"]
  end
  AntiSSRF -.->|"Phase 2+ (Future)"| Scanner["Guarded Outbound HTTP / DNS-over-HTTPS"]
```

## Threat Model

| Threat | Attack Vector | Mitigation (Current & Planned) |
| --- | --- | --- |
| **SSRF** | Submitting loopback/private/metadata IPs (`127.0.0.1`, `169.254.169.254`, `[::1]`, hex `0x7f000001`, octal `0177.0.0.1`, decimal `2130706433`), `localhost`, reserved suffixes (`.local`, `.internal`, `.localhost`, `.lan`, `.home.arpa`), explicit ports, credentials (`user@host`), or parser-confusion characters (`\`, `%`, fullwidth Unicode). | **Enforced in Phase 1:** `src/worker/security/domainValidator.ts` strictly normalizes to ASCII public FQDNs and blocks all IP literals, reserved suffixes, ports, credentials, paths, queries, and non-ASCII characters before any processing. **Phase 2+:** Re-validate resolved IPs and every outbound target before fetching. |
| **Unsafe Redirects** | Public domain responds with `301`/`302`/`307`/`308` pointing to an internal IP, `localhost`, metadata endpoint, non-HTTP scheme, or redirect loop. | **Planned for Phase 2 (Scanner):** Outbound fetches will use `redirect: "manual"`, cap hops strictly (e.g., max 3–5 hops), and pass every `Location` target back through `domainValidator` before following. |
| **Denial of Service (DoS)** | Oversized request payloads, slowloris/stalled upstream targets, giant HTTP response bodies, or abusive request bursts against the Worker. | **Phase 1:** Strict input length cap (512 chars raw / 253 chars FQDN), Zod payload validation, stateless edge execution with zero heavy dependencies. **Phase 2+:** Strict `AbortController` timeouts, `HEAD`/bounded header reads (discarding bodies), and documented Cloudflare Rate Limiting if needed. |
| **XSS & Clickjacking** | Injecting malicious scripts via crafted domain inputs, echoed remote HTTP headers/DNS TXT records, or framing the console on untrusted sites. | **Enforced in Phase 1:** React auto-escaping with zero `dangerouslySetInnerHTML`, strict `Content-Security-Policy` on both API (`default-src 'none'; frame-ancestors 'none'`) and Static Assets (`public/_headers`), `X-Content-Type-Options: nosniff`, `X-Frame-Options: DENY`, `Referrer-Policy: no-referrer`, and restrictive `Permissions-Policy`. |
| **PII Leakage** | Logging client IP addresses, cookies, auth headers, or storing audit histories linked to users. | **Enforced in Phase 1:** Strictly stateless and zero-PII by policy (`AGENTS.md`); no analytics, no cookies, no third-party CDNs/fonts, and `Cache-Control: no-store` on all API responses. |

## Tech Stack

- **Frontend:** Vite, React 19, strict TypeScript (no `any`), Tailwind CSS v4, Lucide icons
- **Edge API:** Hono running on Cloudflare Workers (`src/worker/index.ts`)
- **Validation & Testing:** Zod + Vitest
- **Hosting & Config:** Cloudflare Workers Static Assets (`wrangler.jsonc`) — zero Cloudflare bindings in Phase 1
- **CI:** GitHub Actions (`.github/workflows/ci.yml`) running `typecheck`, `test`, `build`, and `npm audit --audit-level=high`

## API Endpoints (Phase 1)

| Method & Path | Description | Response |
| --- | --- | --- |
| `GET /api/health` | Service liveness check | `200` `{ "status": "ok", "service": "header-lens", "version": "0.1.0" }` |
| `POST /api/validate` | Validates and normalizes `{ "domain": "..." }` through the anti-SSRF filter | `200` `{ "valid": true, "domain": "example.com" }` or `400` `{ "valid": false, "code": "...", "error": "..." }` |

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
