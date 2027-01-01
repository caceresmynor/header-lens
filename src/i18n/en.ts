import type { Messages } from "./types";

export const en: Messages = {
  meta: {
    title: "header-lens — HTTP & DNS Security Posture Console",
    description:
      "header-lens: lightweight HTTP security headers and DNS posture auditor running on Cloudflare Workers with anti-SSRF validation.",
  },
  header: {
    languageSwitcherLabel: "Select language",
    apiOk: "API ok",
    apiStandby: "API standby",
    apiStandbyTooltip: "Edge API on standby",
  },
  hero: {
    heading: "Edge HTTP & DNS security posture auditor",
    subtitle:
      "Inspect HTTP security headers, redirect chains, and DNS posture (SPF, DMARC, CAA, DNSSEC) directly from Cloudflare Workers with per-hop anti-SSRF enforcement.",
  },
  form: {
    sectionAriaLabel: "Audit form",
    label: "Target domain or URL",
    placeholder: "example.com or https://example.com",
    submit: "Audit",
    submitting: "Scanning",
    quickTests: "Quick tests:",
    idleHelpPrefix:
      "Enter a public domain to evaluate 9 HTTP controls (65 pts) and 4 DNS-over-HTTPS controls (35 pts). Literal IPs,",
    idleHelpSuffix:
      ", internal suffixes, non-standard ports, and unsafe redirects are blocked.",
    loadingPrefix: "Inspecting HTTP headers and DNS records for",
    loadingFallbackTarget: "target",
    turnstileAriaLabel: "Cloudflare Turnstile anti-bot verification",
    blockedAntiSsrfTitle: "Target blocked by anti-SSRF policy",
    blockedTurnstileTitle: "Anti-bot verification required",
    upstreamErrorTitle: "Remote inspection could not be completed",
  },
  tabs: {
    ariaLabel: "Filter findings category",
    all: "All",
  },
  summary: {
    sectionAriaLabel: "Audit summary",
    globalScore: "Overall score",
    gradeAriaPrefix: "Grade",
    httpCategory: "HTTP Headers",
    dnsCategory: "DNS Posture",
    pts: "pts",
    redirectChain: "Redirect chain",
    hopSingular: "hop",
    hopPlural: "hops",
    exportLabel: "Export report",
    liveScan: "Live Scan",
    edgeCacheHit: "Edge Cache · HIT",
  },
  sections: {
    httpTitle: "HTTP Headers",
    httpSubtitle:
      "HTTPS redirect, HSTS, CSP, defensive headers, and cookie flags (never values)",
    dnsTitle: "DNS Posture",
    dnsSubtitle:
      "DNS-over-HTTPS queries for SPF, DMARC, CAA, and DNSSEC validation",
    informational: "informational",
    copy: "Copy",
    copied: "Copied",
    showFull: "Show full",
    hide: "Hide",
    chars: "chars",
    howToRemediate: "How to remediate",
    remediationTabsAriaPrefix: "Remediation platform for",
    consolidatedHeadersPrefix: "Consolidated",
    consolidatedHeadersSuffix: "block (Cloudflare)",
    copyHeadersButton: "Copy _headers",
  },
  telemetry: {
    heading: "Community Pulse",
    subtitle:
      "Anonymous aggregated metrics on Cloudflare D1 · No domains or IPs",
    auditsLabel: "Audits:",
    averageLabel: "Average:",
    gradeDistribution: "Grade distribution",
    controlAdoption: "Key control adoption",
  },
  footer: {
    zeroPiiNotice: "Zero PII · No domain or cookie storage",
    ecosystemPrefix: "Suite:",
    hubLabel: "Mynor Cáceres · Hub",
    githubLabel: "GitHub",
    sisterToolsPrefix: "Tools:",
  },
  exportReport: {
    markdownTitlePrefix: "HTTP & DNS Security Posture Audit:",
    globalScore: "Overall score:",
    httpHeaders: "HTTP Headers:",
    dnsPostureDoh: "DNS Posture (DoH):",
    finalUrl: "Final URL:",
    duration: "Duration:",
    dateUtc: "Date (UTC):",
    redirectChain: "Redirect chain:",
    dnsPosture: "DNS Posture",
    remediationHeading: "Suggested remediation block (`public/_headers`)",
    tableStatus: "Status",
    tableControl: "Control",
    tablePoints: "Points",
    tableObserved: "Observed value",
    tableSummary: "Summary",
    infoPoints: "info",
    csvColumns: [
      "Domain",
      "Score",
      "Grade",
      "Category",
      "ID",
      "Control",
      "Status",
      "Points",
      "Max Points",
      "Observed Value",
      "Summary",
    ],
  },
  subdomainNotice: {
    sharedPlatformPrefix: "You are auditing a shared-platform subdomain (*",
    sharedPlatformSuffix:
      "). SPF, DMARC, CAA, and DNSSEC records are typically managed at the apex domain and may not be configurable on this host.",
    genericSubdomain:
      "You are auditing a subdomain. SPF, DMARC, CAA, and DNSSEC records are usually inherited from or configured at the apex domain and may not be required directly on this subdomain.",
  },
  remediationCodeComments: {
    consolidatedHeaderCommentPrefix:
      "# public/_headers — Suggested HTTP remediation for",
    cloudflareHttpsOptional: "# Optional (Redirect Rule):",
    honoFrameAncestorsComment:
      "// And include in your CSP: frame-ancestors 'none'",
    cookieHostPrefixComment:
      "// Use the __Host- prefix for sensitive session cookies:",
    spfNoMailComment: "; If this domain does NOT send email:",
    spfWithProviderComment:
      "; If it sends email (example with an authorized provider):",
    spfWithProviderContent:
      "; Content: v=spf1 include:_spf.your-provider.com -all",
    dnssecStepHeader: "# In Cloudflare Dashboard:",
    dnssecStep1Prefix: "# 1. Select the apex zone for",
    dnssecStep2: "# 2. DNS -> Settings -> Enable DNSSEC",
    dnssecStep3:
      "# 3. Copy the DS record (Key Tag, Algorithm, Digest Type, Digest) to your domain registrar.",
  },
  observedLabels: {
    port80Unreachable: "Port 80 unreachable",
    blockedTargetSuffix: "blocked target",
    noRedirectSuffix: "no redirect",
    noInitialCookies: "No cookies in initial response",
    noBannersExposed: "No banners exposed",
  },
  findingDetails: {
    httpRedirectUnreachable:
      "Port 80 did not respond during the probe; for HTTPS-only sites, make sure HSTS remains enabled.",
    httpRedirectToHttp:
      "The server initially redirects to another unencrypted HTTP destination instead of upgrading directly to HTTPS.",
    httpRedirectUnsafe:
      "The HTTP response attempted to redirect to a non-public or invalid target blocked by the anti-SSRF policy.",
    hstsPreload:
      "Strong HSTS with max-age >= 180 days, includeSubDomains, and preload directive.",
    hstsNoIncludeSubDomains:
      "HSTS has a solid max-age (>= 180 days), but lacks includeSubDomains to protect subdomains.",
    hstsShortMaxAge:
      "HSTS is present, but max-age is shorter than 180 days (15552000 seconds).",
    hstsInvalidMaxAge:
      "HSTS has an invalid or zero max-age, which disables browser enforcement.",
    cspReportOnly:
      "Only Content-Security-Policy-Report-Only was detected; violations are reported but not blocked.",
    cspWeaknessesPrefix:
      "CSP is active but weakens XSS mitigation by allowing:",
    cspMissingDefaultOrScript: "missing default-src and script-src",
    cspWildcard: "wildcard *",
    xfoFrameAncestors:
      "Protected against clickjacking via restrictive CSP frame-ancestors.",
    xfoWildcard:
      "CSP includes a wildcard * in frame-ancestors, allowing framing from any origin.",
    referrerStrongPrefix: "Recommended restrictive policy active",
    referrerModeratePrefix:
      "Moderate policy active; strict-origin-when-cross-origin or no-referrer is recommended.",
    cookiesNone:
      "The initial response does not set cookies (smaller attack surface).",
    cookiesMissingSecure:
      "One or more cookies are missing the mandatory Secure attribute or use SameSite=None without Secure.",
    cookiesMissingRecommended:
      "All cookies set Secure, but recommended flags (HttpOnly or SameSite) are missing.",
    serverGenericBanner:
      "Generic Server header detected without version numbers or X-Powered-By.",
    spfRedirect:
      "SPF record delegates via redirect=; verify that the target policy terminates with -all.",
    spfPassAll:
      "SPF uses +all, which authorizes any server on the Internet to send mail on behalf of this domain.",
    spfNeutralOrMissingAll:
      "SPF uses ?all (neutral) or lacks a final rejection mechanism (-all / ~all).",
    spfMultiple:
      "Multiple SPF records detected; per RFC 7208, multiple records cause a PermError.",
    spfMissing: "No v=spf1 TXT record found at the apex domain.",
    dmarcQuarantine:
      "DMARC policy enforces quarantine (p=quarantine); consider progressing to p=reject.",
    dmarcNone:
      "DMARC is in monitoring mode (p=none) without enforcing spoofing protection.",
    dmarcMultiple:
      "Multiple DMARC records detected; only a single valid record is allowed.",
    dmarcInvalid:
      "The DMARC record is missing a valid policy tag (p=).",
    dmarcMissing:
      "No v=DMARC1 TXT record found at _dmarc to protect against email spoofing.",
  },
  findings: {
    "http-redirect": {
      title: "HTTP → HTTPS Redirect",
      summaries: {
        pass: "Unencrypted HTTP traffic redirects cleanly to a public HTTPS destination.",
        warn: "Port 80 did not respond or redirects to HTTP first; ensure direct HTTPS upgrades and active HSTS.",
        fail: "The server responded over plaintext HTTP without automatically redirecting to HTTPS.",
        info: "Informational HTTP redirect status.",
      },
      remediationSummary:
        "Redirect all HTTP (port 80) traffic to HTTPS with a permanent 301 status code.",
    },
    hsts: {
      title: "Strict-Transport-Security (HSTS)",
      summaries: {
        pass: "Strong HSTS with max-age >= 180 days and includeSubDomains enabled.",
        warn: "HSTS is present but incomplete (missing includeSubDomains or max-age under 180 days).",
        fail: "Missing HSTS header; browsers will not persistently enforce HTTPS.",
        info: "Informational HSTS status.",
      },
      remediationSummary:
        "Enable HSTS with at least 180 days (1 year / 31536000 s recommended) and includeSubDomains.",
    },
    csp: {
      title: "Content-Security-Policy (CSP)",
      summaries: {
        pass: "Active CSP with no unsafe directives detected ('unsafe-inline', 'unsafe-eval', or wildcard *).",
        warn: "CSP is present but contains weak directives or runs in Report-Only mode.",
        fail: "No Content-Security-Policy sent to restrict script and resource execution.",
        info: "Informational CSP status.",
      },
      remediationSummary:
        "Define a strict Content-Security-Policy without 'unsafe-inline', 'unsafe-eval', or wildcard * in script directives.",
    },
    "x-content-type-options": {
      title: "X-Content-Type-Options",
      summaries: {
        pass: "Set to nosniff to prevent unsafe browser MIME-type sniffing.",
        warn: "Partial X-Content-Type-Options configuration.",
        fail: "Missing X-Content-Type-Options: nosniff (or invalid value).",
        info: "Informational X-Content-Type-Options status.",
      },
      remediationSummary:
        "Prevent browser MIME-sniffing by sending X-Content-Type-Options: nosniff.",
    },
    "x-frame-options": {
      title: "Anti-Clickjacking (XFO / frame-ancestors)",
      summaries: {
        pass: "Protected against clickjacking via X-Frame-Options or restrictive CSP frame-ancestors.",
        warn: "CSP includes a wildcard * in frame-ancestors, allowing framing from any origin.",
        fail: "Neither X-Frame-Options (DENY/SAMEORIGIN) nor CSP frame-ancestors was found.",
        info: "Informational clickjacking protection status.",
      },
      remediationSummary:
        "Block third-party iframe embedding with X-Frame-Options: DENY and CSP frame-ancestors 'none'.",
    },
    "referrer-policy": {
      title: "Referrer-Policy",
      summaries: {
        pass: "Recommended restrictive Referrer-Policy is active.",
        warn: "Moderate Referrer-Policy; strict-origin-when-cross-origin or no-referrer is recommended.",
        fail: "Missing or overly permissive Referrer-Policy; full URLs may leak in Referer headers.",
        info: "Informational Referrer-Policy status.",
      },
      remediationSummary:
        "Limit the information sent in the Referer header when navigating to external origins.",
    },
    "permissions-policy": {
      title: "Permissions-Policy",
      summaries: {
        pass: "Permissions-Policy is present to restrict sensitive browser APIs.",
        warn: "Permissions-Policy is partially configured.",
        fail: "No Permissions-Policy declared to restrict camera, microphone, geolocation, or other browser APIs.",
        info: "Informational Permissions-Policy status.",
      },
      remediationSummary:
        "Disable sensitive browser APIs that your application does not require.",
    },
    "set-cookie": {
      title: "Set-Cookie Flags",
      summaries: {
        pass: "All declared cookies include Secure, HttpOnly, and SameSite flags.",
        warn: "All cookies set Secure, but recommended flags (HttpOnly or SameSite) are missing.",
        fail: "One or more cookies are missing the mandatory Secure attribute or use SameSite=None without Secure.",
        info: "Informational cookie status.",
      },
      remediationSummary:
        "Harden all cookies with Secure, HttpOnly, and SameSite=Lax (or Strict) to mitigate session hijacking and CSRF.",
    },
    "server-exposure": {
      title: "Server / X-Powered-By Exposure",
      summaries: {
        pass: "The server does not expose sensitive stack details.",
        warn: "Version numbers or X-Powered-By headers are exposed, aiding stack fingerprinting.",
        fail: "Critical server banner exposure.",
        info: "The server does not expose Server or X-Powered-By technology details.",
      },
      remediationSummary:
        "Hide server version numbers and strip X-Powered-By headers to reduce fingerprinting.",
    },
    "dns-spf": {
      title: "SPF (Sender Policy Framework)",
      summaries: {
        pass: "Single SPF record with strict -all (HardFail) policy against unauthorized senders.",
        warn: "SPF configured with ~all (SoftFail); acceptable, though -all enforces stricter rejection.",
        fail: "SPF record is missing, duplicated, or uses an unsafe policy (+all / ?all).",
        info: "Could not query the SPF record via DNS-over-HTTPS (timeout or network error).",
      },
      remediationSummary:
        "Publish a single SPF TXT record at the apex domain ending with -all (or include only authorized mail providers).",
    },
    "dns-dmarc": {
      title: "DMARC (_dmarc)",
      summaries: {
        pass: "Optimal DMARC policy (p=reject) instructing receivers to reject unauthenticated mail.",
        warn: "DMARC is configured without strict rejection (p=quarantine or p=none).",
        fail: "No valid v=DMARC1 TXT record found at _dmarc to protect against email spoofing.",
        info: "Could not query _dmarc via DNS-over-HTTPS (timeout or network error).",
      },
      remediationSummary:
        "Publish a single DMARC TXT record at _dmarc with p=reject (you may start with p=quarantine while reviewing reports).",
    },
    "dns-caa": {
      title: "CAA (Certification Authority Authorization)",
      summaries: {
        pass: "CAA records are present to restrict which CAs may issue TLS certificates.",
        warn: "No CAA records at the apex domain; any public CA may issue certificates upon domain validation.",
        fail: "Invalid or missing CAA records.",
        info: "Could not query CAA records via DNS-over-HTTPS (timeout or network error).",
      },
      remediationSummary:
        "Add CAA records at the apex domain to authorize only the Certificate Authorities that issue your TLS certificates.",
    },
    "dns-dnssec": {
      title: "DNSSEC (AD Flag)",
      summaries: {
        pass: "DNS-over-HTTPS confirmed cryptographic DNSSEC validation (AD=true).",
        warn: "DNSSEC not validated (AD=false); no verified DNSSEC signature chain was detected.",
        fail: "DNSSEC validation failed.",
        info: "Could not verify DNSSEC status due to a DoH query failure.",
      },
      remediationSummary:
        "Enable DNSSEC on your DNS zone and publish the generated DS record at your domain registrar.",
    },
  },
  errors: {
    EMPTY_INPUT: "Please enter a domain name to inspect.",
    INPUT_TOO_LONG: "Input exceeds the maximum allowed length.",
    INVALID_CHARACTERS:
      "Input contains invalid characters, internal whitespace, or unsupported encoding.",
    UNSUPPORTED_SCHEME:
      "Unsupported URL scheme. Provide only a public domain or http:// / https://.",
    CREDENTIALS_NOT_ALLOWED:
      "Embedded credentials (user@host) are not allowed.",
    PATH_OR_QUERY_NOT_ALLOWED:
      "URL paths, query strings (?query), and fragments (#) are not allowed. Enter only the domain.",
    PORT_NOT_ALLOWED:
      "Explicit ports are not allowed. Provide only the domain name.",
    IP_LITERAL_NOT_ALLOWED:
      "Literal IP addresses (IPv4/IPv6, hex, octal, or decimal) are not allowed. Provide a public domain.",
    LOCALHOST_NOT_ALLOWED:
      "Localhost targets are blocked to prevent SSRF.",
    RESERVED_SUFFIX_NOT_ALLOWED:
      "Private, local, or reserved domain suffixes (.local, .internal, .lan, etc.) are blocked by anti-SSRF.",
    INVALID_DOMAIN_FORMAT:
      "Invalid domain format. Labels must use ASCII letters, digits, or internal hyphens.",
    INVALID_TLD:
      "Domain must include a valid public top-level domain (e.g., example.com).",
    INVALID_JSON: "Request body must be valid JSON.",
    INVALID_PAYLOAD: 'Request payload must include a string "target" field.',
    REDIRECT_SSRF_BLOCKED:
      "Redirect aborted by anti-SSRF protection targeting a private, non-public, or invalid destination.",
    TOO_MANY_REDIRECTS:
      "Exceeded the maximum limit of 3 consecutive redirects.",
    INVALID_REDIRECT:
      "The server returned a redirect without a valid Location header.",
    UPSTREAM_TIMEOUT:
      "The target server did not respond within the 4000 ms timeout.",
    UPSTREAM_UNREACHABLE:
      "Could not establish an HTTPS connection with the target domain.",
    TURNSTILE_REQUIRED:
      "Complete the anti-bot verification (Turnstile) before starting the audit.",
    TURNSTILE_VERIFICATION_FAILED:
      "Anti-bot verification (Turnstile) failed or expired. Please try again.",
    UNEXPECTED_RESPONSE:
      "Unexpected Worker response while running the audit.",
    NETWORK_ERROR:
      "Could not connect to /api/audit. Check your connection or verify that the Worker is running.",
  },
};
