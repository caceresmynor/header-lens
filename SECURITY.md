# Security Policy

## Supported Versions

`header-lens` is currently in active early development (`0.x`). Security fixes are applied directly to the `main` branch and included in the latest deployment.

| Version | Supported |
| ------- | --------- |
| `0.1.x` (`main`) | Yes |

## Reporting a Vulnerability

If you discover a security vulnerability in `header-lens` (such as an SSRF bypass, header injection, XSS, or denial-of-service vector), **please do not open a public GitHub Issue**.

Instead, report it privately using one of the following channels:

1. **GitHub Security Advisories (Preferred):** Use the **"Report a vulnerability"** button in the repository's **Security** tab (`https://github.com/caceresmynor/header-lens/security/advisories/new`).
2. **Direct Maintainer Contact:** If GitHub Security Advisories are unavailable, contact the repository maintainer (`@caceresmynor`) via GitHub profile channels to coordinate a private disclosure.

### What to Include

- A clear description of the vulnerability and its potential impact.
- Step-by-step reproduction instructions or a minimal proof of concept (for example, an input payload that bypasses `domainValidator`).
- Suggested remediation, if you have one.

### Response Expectations

- **Acknowledgement:** Within 72 hours of report receipt.
- **Triage & Fix Plan:** Within 7 days for confirmed High/Critical findings.
- **Coordinated Disclosure:** We will credit reporters (unless anonymity is requested) once a fix is merged and deployed.

## Security Scope

### In Scope

- Anti-SSRF domain validation (`src/worker/security/domainValidator.ts`) and any future outbound HTTP/DNS inspection logic.
- Edge API endpoints (`/api/*`), request validation, and defensive response headers (`src/worker/middleware/securityHeaders.ts`).
- Frontend rendering and XSS prevention (`src/`).
- Accidental PII exposure or credential leakage.

### Out of Scope

- Security misconfigurations on third-party domains audited *using* `header-lens`.
- Vulnerabilities requiring physical access to a user's device or compromised browser extensions.
- Volumetric DDoS attacks against Cloudflare edge infrastructure.
