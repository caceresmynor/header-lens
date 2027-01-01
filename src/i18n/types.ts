import type { FindingStatus } from "../shared/auditTypes";

export type Locale = "es" | "en";

export const FINDING_IDS = [
  "http-redirect",
  "hsts",
  "csp",
  "x-content-type-options",
  "x-frame-options",
  "referrer-policy",
  "permissions-policy",
  "set-cookie",
  "server-exposure",
  "dns-spf",
  "dns-dmarc",
  "dns-caa",
  "dns-dnssec",
] as const;

export type FindingId = (typeof FINDING_IDS)[number];

export const API_ERROR_CODES = [
  "EMPTY_INPUT",
  "INPUT_TOO_LONG",
  "INVALID_CHARACTERS",
  "UNSUPPORTED_SCHEME",
  "CREDENTIALS_NOT_ALLOWED",
  "PATH_OR_QUERY_NOT_ALLOWED",
  "PORT_NOT_ALLOWED",
  "IP_LITERAL_NOT_ALLOWED",
  "LOCALHOST_NOT_ALLOWED",
  "RESERVED_SUFFIX_NOT_ALLOWED",
  "INVALID_DOMAIN_FORMAT",
  "INVALID_TLD",
  "INVALID_JSON",
  "INVALID_PAYLOAD",
  "REDIRECT_SSRF_BLOCKED",
  "TOO_MANY_REDIRECTS",
  "INVALID_REDIRECT",
  "UPSTREAM_TIMEOUT",
  "UPSTREAM_UNREACHABLE",
  "TURNSTILE_REQUIRED",
  "TURNSTILE_VERIFICATION_FAILED",
  "UNEXPECTED_RESPONSE",
  "NETWORK_ERROR",
] as const;

export type ApiErrorCode = (typeof API_ERROR_CODES)[number];

export interface FindingLocaleEntry {
  readonly title: string;
  readonly summaries: Readonly<Record<FindingStatus, string>>;
  readonly remediationSummary: string;
}

export interface Messages {
  readonly meta: {
    readonly title: string;
    readonly description: string;
  };
  readonly header: {
    readonly languageSwitcherLabel: string;
    readonly apiOk: string;
    readonly apiStandby: string;
    readonly apiStandbyTooltip: string;
  };
  readonly hero: {
    readonly heading: string;
    readonly subtitle: string;
  };
  readonly form: {
    readonly sectionAriaLabel: string;
    readonly label: string;
    readonly placeholder: string;
    readonly submit: string;
    readonly submitting: string;
    readonly quickTests: string;
    readonly idleHelpPrefix: string;
    readonly idleHelpSuffix: string;
    readonly loadingPrefix: string;
    readonly loadingFallbackTarget: string;
    readonly turnstileAriaLabel: string;
    readonly blockedAntiSsrfTitle: string;
    readonly blockedTurnstileTitle: string;
    readonly upstreamErrorTitle: string;
  };
  readonly tabs: {
    readonly ariaLabel: string;
    readonly all: string;
  };
  readonly summary: {
    readonly sectionAriaLabel: string;
    readonly globalScore: string;
    readonly gradeAriaPrefix: string;
    readonly httpCategory: string;
    readonly dnsCategory: string;
    readonly pts: string;
    readonly redirectChain: string;
    readonly hopSingular: string;
    readonly hopPlural: string;
    readonly exportLabel: string;
    readonly liveScan: string;
    readonly edgeCacheHit: string;
  };
  readonly sections: {
    readonly httpTitle: string;
    readonly httpSubtitle: string;
    readonly dnsTitle: string;
    readonly dnsSubtitle: string;
    readonly informational: string;
    readonly copy: string;
    readonly copied: string;
    readonly showFull: string;
    readonly hide: string;
    readonly chars: string;
    readonly howToRemediate: string;
    readonly remediationTabsAriaPrefix: string;
    readonly consolidatedHeadersPrefix: string;
    readonly consolidatedHeadersSuffix: string;
    readonly copyHeadersButton: string;
  };
  readonly telemetry: {
    readonly heading: string;
    readonly subtitle: string;
    readonly auditsLabel: string;
    readonly averageLabel: string;
    readonly gradeDistribution: string;
    readonly controlAdoption: string;
  };
  readonly footer: {
    readonly zeroPiiNotice: string;
    readonly ecosystemPrefix: string;
    readonly hubLabel: string;
    readonly githubLabel: string;
    readonly sisterToolsPrefix: string;
  };
  readonly exportReport: {
    readonly markdownTitlePrefix: string;
    readonly globalScore: string;
    readonly httpHeaders: string;
    readonly dnsPostureDoh: string;
    readonly finalUrl: string;
    readonly duration: string;
    readonly dateUtc: string;
    readonly redirectChain: string;
    readonly dnsPosture: string;
    readonly remediationHeading: string;
    readonly tableStatus: string;
    readonly tableControl: string;
    readonly tablePoints: string;
    readonly tableObserved: string;
    readonly tableSummary: string;
    readonly infoPoints: string;
    readonly csvColumns: readonly [
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
      string,
    ];
  };
  readonly subdomainNotice: {
    readonly sharedPlatformPrefix: string;
    readonly sharedPlatformSuffix: string;
    readonly genericSubdomain: string;
  };
  readonly remediationCodeComments: {
    readonly consolidatedHeaderCommentPrefix: string;
    readonly cloudflareHttpsOptional: string;
    readonly honoFrameAncestorsComment: string;
    readonly cookieHostPrefixComment: string;
    readonly spfNoMailComment: string;
    readonly spfWithProviderComment: string;
    readonly spfWithProviderContent: string;
    readonly dnssecStepHeader: string;
    readonly dnssecStep1Prefix: string;
    readonly dnssecStep2: string;
    readonly dnssecStep3: string;
  };
  readonly observedLabels: {
    readonly port80Unreachable: string;
    readonly blockedTargetSuffix: string;
    readonly noRedirectSuffix: string;
    readonly noInitialCookies: string;
    readonly noBannersExposed: string;
  };
  readonly findingDetails: {
    readonly httpRedirectUnreachable: string;
    readonly httpRedirectToHttp: string;
    readonly httpRedirectUnsafe: string;
    readonly hstsPreload: string;
    readonly hstsNoIncludeSubDomains: string;
    readonly hstsShortMaxAge: string;
    readonly hstsInvalidMaxAge: string;
    readonly cspReportOnly: string;
    readonly cspWeaknessesPrefix: string;
    readonly cspMissingDefaultOrScript: string;
    readonly cspWildcard: string;
    readonly xfoFrameAncestors: string;
    readonly xfoWildcard: string;
    readonly referrerStrongPrefix: string;
    readonly referrerModeratePrefix: string;
    readonly cookiesNone: string;
    readonly cookiesMissingSecure: string;
    readonly cookiesMissingRecommended: string;
    readonly serverGenericBanner: string;
    readonly spfRedirect: string;
    readonly spfPassAll: string;
    readonly spfNeutralOrMissingAll: string;
    readonly spfMultiple: string;
    readonly spfMissing: string;
    readonly dmarcQuarantine: string;
    readonly dmarcNone: string;
    readonly dmarcMultiple: string;
    readonly dmarcInvalid: string;
    readonly dmarcMissing: string;
  };
  readonly findings: Readonly<Record<FindingId, FindingLocaleEntry>>;
  readonly errors: Readonly<Record<ApiErrorCode, string>>;
}
