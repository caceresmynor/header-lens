import { getMessages, type Locale } from "../i18n";
import type { AuditFinding, AuditReport } from "../shared/auditTypes";

export type RemediationPlatform = "cloudflare" | "hono" | "nginx";

export interface RemediationSnippet {
  readonly platform: RemediationPlatform;
  readonly label: string;
  readonly filename?: string;
  readonly code: string;
}

export interface RemediationGuide {
  readonly findingId: string;
  readonly summary: string;
  readonly snippets: readonly RemediationSnippet[];
}

const SHARED_PLATFORM_SUFFIXES: readonly string[] = [
  ".workers.dev",
  ".pages.dev",
  ".vercel.app",
  ".netlify.app",
  ".github.io",
  ".fly.dev",
  ".onrender.com",
  ".herokuapp.com",
  ".web.app",
  ".firebaseapp.com",
  ".azurewebsites.net",
  ".cloudfront.net",
];

const CONSOLIDATED_HEADER_LINES: Readonly<Record<string, string>> = {
  hsts: "Strict-Transport-Security: max-age=31536000; includeSubDomains; preload",
  csp: "Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",
  "x-content-type-options": "X-Content-Type-Options: nosniff",
  "x-frame-options": "X-Frame-Options: DENY",
  "referrer-policy": "Referrer-Policy: strict-origin-when-cross-origin",
  "permissions-policy":
    "Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",
  "server-exposure": "! X-Powered-By",
};

const CONSOLIDATED_HEADER_ORDER: readonly string[] = [
  "hsts",
  "csp",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "server-exposure",
];

function sanitizeDomainForSnippet(domain: string): string {
  const cleaned = domain
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, "")
    .slice(0, 253);
  return cleaned.length > 0 ? cleaned : "example.com";
}

/**
 * Returns a discreet contextual notice when auditing a subdomain or shared
 * hosting platform where apex DNS records (SPF/DMARC/CAA/DNSSEC) are typically
 * managed at the root domain or by the platform provider.
 */
export function getSubdomainDnsNotice(
  domain: string,
  locale: Locale = "es",
): string | null {
  const normalized = domain.trim().toLowerCase().replace(/\.$/, "");
  if (normalized.length === 0) {
    return null;
  }

  const messages = getMessages(locale);

  const matchedPlatform = SHARED_PLATFORM_SUFFIXES.find((suffix) =>
    normalized.endsWith(suffix),
  );
  if (matchedPlatform !== undefined) {
    return `${messages.subdomainNotice.sharedPlatformPrefix}${matchedPlatform}${messages.subdomainNotice.sharedPlatformSuffix}`;
  }

  const labels = normalized.split(".").filter((label) => label.length > 0);
  if (labels.length >= 3) {
    return messages.subdomainNotice.genericSubdomain;
  }

  return null;
}

/**
 * Maps any finding with status `fail` or `warn` to actionable, copy-ready
 * remediation snippets across Cloudflare, Hono, and Nginx (as applicable).
 */
export function getRemediationForFinding(
  finding: AuditFinding,
  domain: string,
  locale: Locale = "es",
): RemediationGuide | null {
  if (finding.status !== "fail" && finding.status !== "warn") {
    return null;
  }

  const safeDomain = sanitizeDomainForSnippet(domain);
  const messages = getMessages(locale);
  const comments = messages.remediationCodeComments;

  switch (finding.id) {
    case "http-redirect":
      return {
        findingId: finding.id,
        summary: messages.findings["http-redirect"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare",
            filename: "Cloudflare Dashboard / Rules",
            code: `# SSL/TLS -> Edge Certificates -> Always Use HTTPS: ON\n${comments.cloudflareHttpsOptional} http://${safeDomain}/* -> https://${safeDomain}/$1 (301)`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/httpsRedirect.ts",
            code: `app.use("*", async (c, next) => {\n  const url = new URL(c.req.url);\n  if (url.protocol === "http:") {\n    url.protocol = "https:";\n    return c.redirect(url.toString(), 301);\n  }\n  await next();\n});`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `server {\n  listen 80;\n  server_name ${safeDomain};\n  return 301 https://$host$request_uri;\n}`,
          },
        ],
      };

    case "hsts":
      return {
        findingId: finding.id,
        summary: messages.findings.hsts.remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  Strict-Transport-Security: max-age=31536000; includeSubDomains; preload`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `c.header(\n  "Strict-Transport-Security",\n  "max-age=31536000; includeSubDomains; preload",\n);`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `add_header Strict-Transport-Security "max-age=31536000; includeSubDomains; preload" always;`,
          },
        ],
      };

    case "csp":
      return {
        findingId: finding.id,
        summary: messages.findings.csp.remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  Content-Security-Policy: default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; font-src 'self'; connect-src 'self'; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `c.header(\n  "Content-Security-Policy",\n  "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'",\n);`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `add_header Content-Security-Policy "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; object-src 'none'; frame-ancestors 'none'; base-uri 'self'; form-action 'self'" always;`,
          },
        ],
      };

    case "x-content-type-options":
      return {
        findingId: finding.id,
        summary: messages.findings["x-content-type-options"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  X-Content-Type-Options: nosniff`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `c.header("X-Content-Type-Options", "nosniff");`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `add_header X-Content-Type-Options "nosniff" always;`,
          },
        ],
      };

    case "x-frame-options":
      return {
        findingId: finding.id,
        summary: messages.findings["x-frame-options"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  X-Frame-Options: DENY\n  Content-Security-Policy: frame-ancestors 'none'`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `c.header("X-Frame-Options", "DENY");\n${comments.honoFrameAncestorsComment}`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `add_header X-Frame-Options "DENY" always;`,
          },
        ],
      };

    case "referrer-policy":
      return {
        findingId: finding.id,
        summary: messages.findings["referrer-policy"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  Referrer-Policy: strict-origin-when-cross-origin`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `c.header("Referrer-Policy", "strict-origin-when-cross-origin");`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `add_header Referrer-Policy "strict-origin-when-cross-origin" always;`,
          },
        ],
      };

    case "permissions-policy":
      return {
        findingId: finding.id,
        summary: messages.findings["permissions-policy"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  Permissions-Policy: accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `c.header(\n  "Permissions-Policy",\n  "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()",\n);`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `add_header Permissions-Policy "accelerometer=(), camera=(), geolocation=(), gyroscope=(), magnetometer=(), microphone=(), payment=(), usb=()" always;`,
          },
        ],
      };

    case "set-cookie":
      return {
        findingId: finding.id,
        summary: messages.findings["set-cookie"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (Worker)",
            filename: "src/worker/cookies.ts",
            code: `${comments.cookieHostPrefixComment}\n// Set-Cookie: __Host-session=<token>; Path=/; Secure; HttpOnly; SameSite=Lax`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/auth.ts",
            code: `import { setCookie } from "hono/cookie";\n\nsetCookie(c, "__Host-session", token, {\n  path: "/",\n  secure: true,\n  httpOnly: true,\n  sameSite: "Lax",\n});`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `proxy_cookie_flags ~ secure httponly samesite=lax;`,
          },
        ],
      };

    case "server-exposure":
      return {
        findingId: finding.id,
        summary: messages.findings["server-exposure"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (_headers)",
            filename: "public/_headers",
            code: `/*\n  ! X-Powered-By`,
          },
          {
            platform: "hono",
            label: "Hono (Worker)",
            filename: "src/worker/middleware/securityHeaders.ts",
            code: `await next();\nc.res.headers.delete("X-Powered-By");`,
          },
          {
            platform: "nginx",
            label: "Nginx",
            filename: "nginx.conf",
            code: `server_tokens off;\nproxy_hide_header X-Powered-By;`,
          },
        ],
      };

    case "dns-spf":
      return {
        findingId: finding.id,
        summary: messages.findings["dns-spf"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (DNS)",
            filename: `DNS TXT · ${safeDomain}`,
            code: `${comments.spfNoMailComment}\nType: TXT\nName: ${safeDomain}\nContent: v=spf1 -all\n\n${comments.spfWithProviderComment}\n${comments.spfWithProviderContent}`,
          },
        ],
      };

    case "dns-dmarc":
      return {
        findingId: finding.id,
        summary: messages.findings["dns-dmarc"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (DNS)",
            filename: `DNS TXT · _dmarc.${safeDomain}`,
            code: `Type: TXT\nName: _dmarc.${safeDomain}\nContent: v=DMARC1; p=reject; sp=reject; adkim=s; aspf=s; rua=mailto:dmarc@${safeDomain}`,
          },
        ],
      };

    case "dns-caa":
      return {
        findingId: finding.id,
        summary: messages.findings["dns-caa"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (DNS)",
            filename: `DNS CAA · ${safeDomain}`,
            code: `Type: CAA | Name: ${safeDomain} | Flags: 0 | Tag: issue     | Value: letsencrypt.org\nType: CAA | Name: ${safeDomain} | Flags: 0 | Tag: issue     | Value: pki.goog\nType: CAA | Name: ${safeDomain} | Flags: 0 | Tag: issuewild | Value: ;`,
          },
        ],
      };

    case "dns-dnssec":
      return {
        findingId: finding.id,
        summary: messages.findings["dns-dnssec"].remediationSummary,
        snippets: [
          {
            platform: "cloudflare",
            label: "Cloudflare (DNS)",
            filename: `DNSSEC · ${safeDomain}`,
            code: `${comments.dnssecStepHeader}\n${comments.dnssecStep1Prefix} ${safeDomain}\n${comments.dnssecStep2}\n${comments.dnssecStep3}`,
          },
        ],
      };

    default:
      return null;
  }
}

/**
 * Generates a consolidated `public/_headers` block containing only the missing
 * or weak HTTP headers from the audited report for instant 1-click remediation
 * on Cloudflare Workers / Pages.
 */
export function buildConsolidatedCloudflareHeaders(
  report: AuditReport,
  locale: Locale = "es",
): string | null {
  const actionableIds = new Set<string>(
    report.categories.http.findings
      .filter(
        (finding) => finding.status === "fail" || finding.status === "warn",
      )
      .map((finding) => finding.id),
  );

  const lines: string[] = [];
  for (const id of CONSOLIDATED_HEADER_ORDER) {
    if (!actionableIds.has(id)) {
      continue;
    }
    const line = CONSOLIDATED_HEADER_LINES[id];
    if (line !== undefined) {
      lines.push(`  ${line}`);
    }
  }

  if (lines.length === 0) {
    return null;
  }

  const safeDomain = sanitizeDomainForSnippet(report.domain);
  const messages = getMessages(locale);
  return [
    `${messages.remediationCodeComments.consolidatedHeaderCommentPrefix} ${safeDomain}`,
    "/*",
    ...lines,
  ].join("\n");
}
