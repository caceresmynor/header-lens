export type DomainValidationErrorCode =
  | "EMPTY_INPUT"
  | "INPUT_TOO_LONG"
  | "INVALID_CHARACTERS"
  | "UNSUPPORTED_SCHEME"
  | "CREDENTIALS_NOT_ALLOWED"
  | "PATH_OR_QUERY_NOT_ALLOWED"
  | "PORT_NOT_ALLOWED"
  | "IP_LITERAL_NOT_ALLOWED"
  | "LOCALHOST_NOT_ALLOWED"
  | "RESERVED_SUFFIX_NOT_ALLOWED"
  | "INVALID_DOMAIN_FORMAT"
  | "INVALID_TLD";

export type DomainValidationResult =
  | {
      readonly ok: true;
      readonly domain: string;
    }
  | {
      readonly ok: false;
      readonly code: DomainValidationErrorCode;
      readonly message: string;
    };

const MAX_RAW_INPUT_LENGTH = 512;
const MAX_DOMAIN_LENGTH = 253;
const MAX_LABEL_LENGTH = 63;

const RESERVED_SUFFIXES: readonly string[] = [
  ".localhost",
  ".local",
  ".internal",
  ".lan",
  ".home.arpa",
  ".localdomain",
  ".arpa",
  ".invalid",
];

const RESERVED_EXACT_HOSTS = new Set<string>([
  "local",
  "internal",
  "lan",
  "arpa",
  "localdomain",
  "invalid",
]);

const KNOWN_DISALLOWED_SCHEMES = new Set<string>([
  "javascript",
  "data",
  "file",
  "ftp",
  "ftps",
  "gopher",
  "mailto",
  "blob",
  "about",
  "vbscript",
  "ws",
  "wss",
  "ssh",
  "telnet",
  "dict",
  "ldap",
  "ldaps",
]);

const LABEL_PATTERN = /^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/;
const ALPHA_TLD_PATTERN = /^[a-z]{2,63}$/;
const PUNYCODE_TLD_PATTERN = /^xn--[a-z0-9]{2,59}$/;

function fail(
  code: DomainValidationErrorCode,
  message: string,
): DomainValidationResult {
  return { ok: false, code, message };
}

/**
 * Checks whether a single dot-separated token could be parsed by legacy
 * inet_aton / WHATWG URL host parsers as a numeric IPv4 component
 * (decimal, hexadecimal `0x...`, or octal `0...`).
 */
function isNumericIpv4Part(part: string): boolean {
  if (part.length === 0) {
    return false;
  }
  if (/^\d+$/.test(part)) {
    return true;
  }
  if (/^0x[0-9a-f]+$/i.test(part)) {
    return true;
  }
  return false;
}

/**
 * Detects literal IPv4 addresses in standard dotted-quad, shorthand (`127.1`),
 * single-integer decimal (`2130706433`), hexadecimal (`0x7f000001`, `0x7f.0.0.1`),
 * octal (`0177.0.0.1`), or mixed notations, as well as IPv6 literals.
 */
function isIpLiteral(candidate: string): boolean {
  if (
    candidate.includes(":") ||
    candidate.includes("[") ||
    candidate.includes("]")
  ) {
    return true;
  }

  const parts = candidate.split(".");
  if (parts.length >= 1 && parts.length <= 4) {
    if (parts.every((part) => isNumericIpv4Part(part))) {
      return true;
    }
  }

  return false;
}

/**
 * Validates and normalizes user-supplied domain or URL input into a lowercase
 * public FQDN, strictly rejecting SSRF vectors and unsafe syntax.
 */
export function validateDomain(rawInput: string): DomainValidationResult {
  const trimmed = rawInput.trim();

  if (trimmed.length === 0) {
    return fail("EMPTY_INPUT", "Please enter a domain name to inspect.");
  }

  if (trimmed.length > MAX_RAW_INPUT_LENGTH) {
    return fail(
      "INPUT_TOO_LONG",
      `Input exceeds the maximum allowed length of ${MAX_RAW_INPUT_LENGTH} characters.`,
    );
  }

  // Reject control chars, internal whitespace, non-ASCII (homoglyph/fullwidth bypasses),
  // backslashes (URL parser confusion), and percent-encoding.
  if (
    /[\u0000-\u001F\u007F]/.test(trimmed) ||
    /\s/.test(trimmed) ||
    /[^\x21-\x7E]/.test(trimmed) ||
    trimmed.includes("\\") ||
    trimmed.includes("%")
  ) {
    return fail(
      "INVALID_CHARACTERS",
      "Input contains invalid characters, whitespace, or unsupported encoding.",
    );
  }

  let remainder = trimmed;

  // Reject protocol-relative URLs like //example.com
  if (remainder.startsWith("//")) {
    return fail(
      "UNSUPPORTED_SCHEME",
      "Protocol-relative URLs are not allowed. Use a domain name or https://.",
    );
  }

  // Optional http:// or https:// scheme stripping
  const schemeSeparatorIndex = remainder.indexOf("://");
  if (schemeSeparatorIndex !== -1) {
    const scheme = remainder.slice(0, schemeSeparatorIndex).toLowerCase();
    if (scheme !== "http" && scheme !== "https") {
      return fail(
        "UNSUPPORTED_SCHEME",
        `Unsupported URL scheme "${scheme}://". Only http:// and https:// are accepted.`,
      );
    }
    remainder = remainder.slice(schemeSeparatorIndex + 3);
    if (remainder.length === 0) {
      return fail("INVALID_DOMAIN_FORMAT", "Missing hostname after URL scheme.");
    }
  }

  // Reject embedded userinfo / credentials (user@host or user:pass@host)
  if (remainder.includes("@")) {
    return fail(
      "CREDENTIALS_NOT_ALLOWED",
      "Embedded credentials (user@host) are not allowed.",
    );
  }

  // Reject queries and fragments outright
  if (remainder.includes("?") || remainder.includes("#")) {
    return fail(
      "PATH_OR_QUERY_NOT_ALLOWED",
      "Query strings and URL fragments are not allowed. Enter only a domain name.",
    );
  }

  // Allow at most a single trailing root slash (e.g., https://example.com/)
  if (remainder.includes("/")) {
    if (
      remainder.endsWith("/") &&
      remainder.indexOf("/") === remainder.length - 1 &&
      remainder.length > 1
    ) {
      remainder = remainder.slice(0, -1);
    } else {
      return fail(
        "PATH_OR_QUERY_NOT_ALLOWED",
        "URL paths are not allowed. Enter only the target domain name.",
      );
    }
  }

  // Reject IPv6 literals (bracketed or unbracketed) before port checks
  const colonCount = (remainder.match(/:/g) ?? []).length;
  if (
    remainder.startsWith("[") ||
    remainder.endsWith("]") ||
    remainder.includes("[") ||
    remainder.includes("]") ||
    colonCount >= 2
  ) {
    return fail(
      "IP_LITERAL_NOT_ALLOWED",
      "Literal IPv6 addresses are not allowed. Provide a public domain name.",
    );
  }

  // Single colon indicates either a non-HTTP scheme (javascript:...) or an explicit port
  if (colonCount === 1) {
    const [left = "", right = ""] = remainder.split(":");
    if (KNOWN_DISALLOWED_SCHEMES.has(left.toLowerCase())) {
      return fail(
        "UNSUPPORTED_SCHEME",
        `Unsupported URL scheme "${left.toLowerCase()}:". Only http:// and https:// are accepted.`,
      );
    }
    if (/^\d*$/.test(right)) {
      return fail(
        "PORT_NOT_ALLOWED",
        "Explicit ports are not allowed. Provide only the domain name.",
      );
    }
    return fail(
      "PORT_NOT_ALLOWED",
      "Colons and explicit ports are not allowed in the domain name.",
    );
  }

  let normalized = remainder.toLowerCase();

  // Reject consecutive dots or leading dot before handling optional trailing DNS root dot
  if (normalized.startsWith(".") || normalized.includes("..")) {
    return fail(
      "INVALID_DOMAIN_FORMAT",
      "Domain contains empty labels or consecutive dots.",
    );
  }

  if (normalized.endsWith(".")) {
    normalized = normalized.slice(0, -1);
  }

  if (normalized.length === 0) {
    return fail("INVALID_DOMAIN_FORMAT", "Domain name cannot be empty.");
  }

  if (normalized.length > MAX_DOMAIN_LENGTH) {
    return fail(
      "INPUT_TOO_LONG",
      `Domain exceeds the DNS maximum length of ${MAX_DOMAIN_LENGTH} characters.`,
    );
  }

  // Explicit localhost block
  if (normalized === "localhost") {
    return fail(
      "LOCALHOST_NOT_ALLOWED",
      "Localhost targets are blocked to prevent SSRF.",
    );
  }

  // Explicit reserved / internal suffix block
  if (
    RESERVED_EXACT_HOSTS.has(normalized) ||
    RESERVED_SUFFIXES.some((suffix) => normalized.endsWith(suffix))
  ) {
    return fail(
      "RESERVED_SUFFIX_NOT_ALLOWED",
      "Private, local, or reserved domain suffixes are blocked to prevent SSRF.",
    );
  }

  // Literal IPv4 (including decimal, octal, hex, shorthand) and IPv6 check
  if (isIpLiteral(normalized)) {
    return fail(
      "IP_LITERAL_NOT_ALLOWED",
      "Literal IP addresses (IPv4/IPv6, including hex/octal/decimal forms) are not allowed.",
    );
  }

  const labels = normalized.split(".");
  if (labels.length < 2) {
    return fail(
      "INVALID_TLD",
      "Domain must include a valid public top-level domain (e.g., example.com).",
    );
  }

  for (const label of labels) {
    if (
      label.length === 0 ||
      label.length > MAX_LABEL_LENGTH ||
      !LABEL_PATTERN.test(label)
    ) {
      return fail(
        "INVALID_DOMAIN_FORMAT",
        "Domain contains invalid label syntax. Labels must use ASCII letters, digits, or internal hyphens.",
      );
    }
  }

  const tld = labels[labels.length - 1];
  if (
    tld === undefined ||
    (!ALPHA_TLD_PATTERN.test(tld) && !PUNYCODE_TLD_PATTERN.test(tld))
  ) {
    return fail(
      "INVALID_TLD",
      "Domain must end with a valid public top-level domain.",
    );
  }

  return { ok: true, domain: normalized };
}
