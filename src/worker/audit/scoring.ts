import type {
  AuditFinding,
  AuditGrade,
  AuditReport,
  CategoryAuditResult,
} from "../../shared/auditTypes";
import type { DnsAuditData } from "./dnsAudit";
import type { HttpAuditData } from "./httpAudit";
import { MAX_HEADER_VALUE_LENGTH, sanitizeHeaderValue } from "./httpAudit";

const MIN_HSTS_MAX_AGE = 15_552_000; // 180 days

const STRONG_REFERRER_POLICIES = new Set<string>([
  "no-referrer",
  "same-origin",
  "strict-origin",
  "strict-origin-when-cross-origin",
]);

const MODERATE_REFERRER_POLICIES = new Set<string>([
  "origin",
  "origin-when-cross-origin",
  "no-referrer-when-downgrade",
]);

export function calculateGrade(score: number): AuditGrade {
  if (score >= 95) return "A+";
  if (score >= 85) return "A";
  if (score >= 75) return "B";
  if (score >= 60) return "C";
  if (score >= 40) return "D";
  return "F";
}

interface ParsedCsp {
  readonly directives: ReadonlyMap<string, readonly string[]>;
  readonly hasFrameAncestors: boolean;
  readonly frameAncestorsAllowsWildcard: boolean;
  readonly weaknesses: readonly string[];
}

function parseCsp(csp: string): ParsedCsp {
  const directives = new Map<string, string[]>();

  for (const rawDirective of csp.split(";")) {
    const trimmed = rawDirective.trim();
    if (trimmed.length === 0) {
      continue;
    }
    const tokens = trimmed.split(/\s+/);
    const name = tokens[0]?.toLowerCase();
    if (name === undefined || name.length === 0) {
      continue;
    }
    if (!directives.has(name)) {
      directives.set(
        name,
        tokens.slice(1).map((token) => token.toLowerCase()),
      );
    }
  }

  const weaknesses: string[] = [];
  const defaultSrc = directives.get("default-src");
  const scriptSrc = directives.get("script-src");

  if (defaultSrc === undefined && scriptSrc === undefined) {
    weaknesses.push("sin default-src ni script-src");
  } else {
    const combinedTokens = new Set<string>([
      ...(defaultSrc ?? []),
      ...(scriptSrc ?? []),
    ]);

    if (combinedTokens.has("'unsafe-inline'")) {
      weaknesses.push("'unsafe-inline'");
    }
    if (combinedTokens.has("'unsafe-eval'")) {
      weaknesses.push("'unsafe-eval'");
    }
    if (combinedTokens.has("*")) {
      weaknesses.push("comodín *");
    }
  }

  const frameAncestors = directives.get("frame-ancestors");
  const hasFrameAncestors =
    frameAncestors !== undefined && frameAncestors.length > 0;
  const frameAncestorsAllowsWildcard =
    frameAncestors !== undefined && frameAncestors.includes("*");

  return {
    directives,
    hasFrameAncestors,
    frameAncestorsAllowsWildcard,
    weaknesses,
  };
}

function evaluateHttpRedirect(http: HttpAuditData): AuditFinding {
  const probe = http.httpRedirectProbe;
  const maxPoints = 8;

  if (probe.state === "redirects_to_https") {
    return {
      id: "http-redirect",
      category: "http",
      title: "Redirección HTTP → HTTPS",
      status: "pass",
      points: 8,
      maxPoints,
      observed:
        probe.targetUrl !== null
          ? `${probe.status ?? 301} → ${probe.targetUrl}`
          : `${probe.status ?? 301} → HTTPS`,
      summary:
        "El tráfico HTTP sin cifrar redirige correctamente a una ubicación HTTPS pública.",
    };
  }

  if (probe.state === "unreachable") {
    return {
      id: "http-redirect",
      category: "http",
      title: "Redirección HTTP → HTTPS",
      status: "warn",
      points: 4,
      maxPoints,
      observed: "Puerto 80 sin respuesta",
      summary:
        "El puerto 80 no respondió durante la sonda; si es un sitio solo-HTTPS, asegúrate de mantener HSTS activo.",
    };
  }

  if (probe.state === "redirects_to_http") {
    return {
      id: "http-redirect",
      category: "http",
      title: "Redirección HTTP → HTTPS",
      status: "warn",
      points: 2,
      maxPoints,
      observed:
        probe.targetUrl !== null
          ? `${probe.status ?? 302} → ${probe.targetUrl}`
          : `${probe.status ?? 302} → HTTP`,
      summary:
        "El servidor redirige inicialmente a otro destino HTTP sin cifrar en lugar de actualizar directo a HTTPS.",
    };
  }

  if (probe.state === "unsafe_redirect") {
    return {
      id: "http-redirect",
      category: "http",
      title: "Redirección HTTP → HTTPS",
      status: "fail",
      points: 0,
      maxPoints,
      observed: `${probe.status ?? 302} → destino bloqueado`,
      summary:
        "La respuesta HTTP intentó redirigir hacia un destino no público o inválido según la política anti-SSRF.",
    };
  }

  return {
    id: "http-redirect",
    category: "http",
    title: "Redirección HTTP → HTTPS",
    status: "fail",
    points: 0,
    maxPoints,
    observed: probe.status !== null ? `HTTP ${probe.status} sin redirección` : null,
    summary:
      "El servidor respondió sobre HTTP plano sin redirigir automáticamente a HTTPS.",
  };
}

function evaluateHsts(http: HttpAuditData): AuditFinding {
  const maxPoints = 12;
  const raw = http.headers.strictTransportSecurity;

  if (raw === null) {
    return {
      id: "hsts",
      category: "http",
      title: "Strict-Transport-Security (HSTS)",
      status: "fail",
      points: 0,
      maxPoints,
      observed: null,
      summary:
        "Falta la cabecera HSTS; los navegadores no forzarán HTTPS de forma persistente.",
    };
  }

  const maxAgeMatch = raw.match(/max-age\s*=\s*(\d+)/i);
  const maxAge =
    maxAgeMatch?.[1] !== undefined ? Number.parseInt(maxAgeMatch[1], 10) : -1;
  const hasIncludeSubDomains = /(?:^|;)\s*includesubdomains\b/i.test(raw);
  const hasPreload = /(?:^|;)\s*preload\b/i.test(raw);

  if (maxAge <= 0) {
    return {
      id: "hsts",
      category: "http",
      title: "Strict-Transport-Security (HSTS)",
      status: "fail",
      points: 0,
      maxPoints,
      observed: raw,
      summary:
        "HSTS tiene un max-age inválido o igual a 0, lo que desactiva la protección en el navegador.",
    };
  }

  if (maxAge >= MIN_HSTS_MAX_AGE && hasIncludeSubDomains) {
    return {
      id: "hsts",
      category: "http",
      title: "Strict-Transport-Security (HSTS)",
      status: "pass",
      points: 12,
      maxPoints,
      observed: raw,
      summary: hasPreload
        ? "HSTS sólido con max-age >= 180 días, includeSubDomains y directiva preload."
        : "HSTS sólido con max-age >= 180 días e includeSubDomains habilitado.",
    };
  }

  if (maxAge >= MIN_HSTS_MAX_AGE) {
    return {
      id: "hsts",
      category: "http",
      title: "Strict-Transport-Security (HSTS)",
      status: "warn",
      points: 9,
      maxPoints,
      observed: raw,
      summary:
        "HSTS tiene buen max-age (>= 180 días), pero falta includeSubDomains para proteger subdominios.",
    };
  }

  return {
    id: "hsts",
    category: "http",
    title: "Strict-Transport-Security (HSTS)",
    status: "warn",
    points: 4,
    maxPoints,
    observed: raw,
    summary:
      "HSTS está presente pero max-age es menor a 180 días (15552000 segundos).",
  };
}

function evaluateCsp(
  http: HttpAuditData,
  parsedCsp: ParsedCsp | null,
): AuditFinding {
  const maxPoints = 14;
  const raw = http.headers.contentSecurityPolicy;

  if (raw === null || parsedCsp === null) {
    if (http.headers.contentSecurityPolicyReportOnly !== null) {
      return {
        id: "csp",
        category: "http",
        title: "Content-Security-Policy (CSP)",
        status: "warn",
        points: 3,
        maxPoints,
        observed: `Report-Only: ${http.headers.contentSecurityPolicyReportOnly}`,
        summary:
          "Solo se detectó CSP en modo Report-Only; el navegador reporta violaciones pero no las bloquea.",
      };
    }

    return {
      id: "csp",
      category: "http",
      title: "Content-Security-Policy (CSP)",
      status: "fail",
      points: 0,
      maxPoints,
      observed: null,
      summary:
        "No se envió Content-Security-Policy para restringir la ejecución de scripts y recursos.",
    };
  }

  if (parsedCsp.weaknesses.length === 0) {
    return {
      id: "csp",
      category: "http",
      title: "Content-Security-Policy (CSP)",
      status: "pass",
      points: 14,
      maxPoints,
      observed: raw,
      summary:
        "CSP activa sin directivas inseguras detectadas ('unsafe-inline', 'unsafe-eval' ni comodín *).",
    };
  }

  const points = parsedCsp.weaknesses.length === 1 ? 7 : 5;
  return {
    id: "csp",
    category: "http",
    title: "Content-Security-Policy (CSP)",
    status: "warn",
    points,
    maxPoints,
    observed: raw,
    summary: `CSP presente pero debilita la mitigación XSS al permitir: ${parsedCsp.weaknesses.join(", ")}.`,
  };
}

function evaluateXContentTypeOptions(http: HttpAuditData): AuditFinding {
  const maxPoints = 8;
  const raw = http.headers.xContentTypeOptions;

  if (raw !== null && raw.toLowerCase() === "nosniff") {
    return {
      id: "x-content-type-options",
      category: "http",
      title: "X-Content-Type-Options",
      status: "pass",
      points: 8,
      maxPoints,
      observed: raw,
      summary:
        "Configurada en nosniff para impedir la inferencia insegura de tipos MIME.",
    };
  }

  return {
    id: "x-content-type-options",
    category: "http",
    title: "X-Content-Type-Options",
    status: "fail",
    points: 0,
    maxPoints,
    observed: raw,
    summary:
      "Falta X-Content-Type-Options: nosniff (o tiene un valor inválido).",
  };
}

function evaluateFrameProtection(
  http: HttpAuditData,
  parsedCsp: ParsedCsp | null,
): AuditFinding {
  const maxPoints = 7;
  const rawXfo = http.headers.xFrameOptions;
  const normalizedXfo = rawXfo?.toUpperCase() ?? null;
  const validXfo = normalizedXfo === "DENY" || normalizedXfo === "SAMEORIGIN";
  const hasStrictCspFrameAncestors =
    parsedCsp !== null &&
    parsedCsp.hasFrameAncestors &&
    !parsedCsp.frameAncestorsAllowsWildcard;

  if (validXfo || hasStrictCspFrameAncestors) {
    const observedParts: string[] = [];
    if (rawXfo !== null) {
      observedParts.push(`X-Frame-Options: ${rawXfo}`);
    }
    if (parsedCsp?.hasFrameAncestors) {
      const tokens = parsedCsp.directives.get("frame-ancestors") ?? [];
      observedParts.push(`CSP frame-ancestors ${tokens.join(" ")}`);
    }

    return {
      id: "x-frame-options",
      category: "http",
      title: "Protección Anti-Clickjacking (XFO / frame-ancestors)",
      status: "pass",
      points: 7,
      maxPoints,
      observed: observedParts.join(" · "),
      summary: hasStrictCspFrameAncestors
        ? "Protegido contra clickjacking mediante CSP frame-ancestors restrictivo."
        : `Protegido contra clickjacking mediante X-Frame-Options: ${normalizedXfo}.`,
    };
  }

  if (parsedCsp?.frameAncestorsAllowsWildcard) {
    return {
      id: "x-frame-options",
      category: "http",
      title: "Protección Anti-Clickjacking (XFO / frame-ancestors)",
      status: "warn",
      points: 3,
      maxPoints,
      observed: "CSP frame-ancestors *",
      summary:
        "CSP incluye frame-ancestors con comodín *, lo que permite incrustar el sitio desde cualquier origen.",
    };
  }

  return {
    id: "x-frame-options",
    category: "http",
    title: "Protección Anti-Clickjacking (XFO / frame-ancestors)",
    status: "fail",
    points: 0,
    maxPoints,
    observed: rawXfo,
    summary:
      "No se encontró X-Frame-Options (DENY/SAMEORIGIN) ni CSP frame-ancestors.",
  };
}

function evaluateReferrerPolicy(http: HttpAuditData): AuditFinding {
  const maxPoints = 6;
  const raw = http.headers.referrerPolicy;

  if (raw === null) {
    return {
      id: "referrer-policy",
      category: "http",
      title: "Referrer-Policy",
      status: "fail",
      points: 0,
      maxPoints,
      observed: null,
      summary:
        "Falta Referrer-Policy; conviene establecer no-referrer o strict-origin-when-cross-origin.",
    };
  }

  const tokens = raw
    .split(",")
    .map((token) => token.trim().toLowerCase())
    .filter((token) => token.length > 0);
  const effectivePolicy = tokens[tokens.length - 1] ?? "";

  if (STRONG_REFERRER_POLICIES.has(effectivePolicy)) {
    return {
      id: "referrer-policy",
      category: "http",
      title: "Referrer-Policy",
      status: "pass",
      points: 6,
      maxPoints,
      observed: raw,
      summary: `Política restrictiva recomendada activa (${effectivePolicy}).`,
    };
  }

  if (MODERATE_REFERRER_POLICIES.has(effectivePolicy)) {
    return {
      id: "referrer-policy",
      category: "http",
      title: "Referrer-Policy",
      status: "warn",
      points: 3,
      maxPoints,
      observed: raw,
      summary: `Política moderada (${effectivePolicy}); se recomienda strict-origin-when-cross-origin o no-referrer.`,
    };
  }

  return {
    id: "referrer-policy",
    category: "http",
    title: "Referrer-Policy",
    status: "fail",
    points: 0,
    maxPoints,
    observed: raw,
    summary:
      "Referrer-Policy permisiva o no reconocida; puede filtrar rutas completas en cabeceras Referer.",
  };
}

function evaluatePermissionsPolicy(http: HttpAuditData): AuditFinding {
  const maxPoints = 6;
  const raw = http.headers.permissionsPolicy;

  if (raw !== null) {
    return {
      id: "permissions-policy",
      category: "http",
      title: "Permissions-Policy",
      status: "pass",
      points: 6,
      maxPoints,
      observed: raw,
      summary:
        "Permissions-Policy presente para restringir APIs sensibles del navegador.",
    };
  }

  return {
    id: "permissions-policy",
    category: "http",
    title: "Permissions-Policy",
    status: "fail",
    points: 0,
    maxPoints,
    observed: null,
    summary:
      "No se declaró Permissions-Policy para limitar cámara, micrófono, geolocalización u otras APIs.",
  };
}

function evaluateCookies(http: HttpAuditData): AuditFinding {
  const maxPoints = 4;
  const { cookies } = http;

  if (cookies.total === 0) {
    return {
      id: "set-cookie",
      category: "http",
      title: "Banderas de Set-Cookie",
      status: "pass",
      points: 4,
      maxPoints,
      observed: "Sin cookies en la respuesta inicial",
      summary:
        "La respuesta inicial no establece cookies (menor superficie de exposición).",
    };
  }

  const missingSecure = cookies.total - cookies.withSecure;
  const missingHttpOnly = cookies.total - cookies.withHttpOnly;
  const missingSameSite = cookies.total - cookies.withSameSite;

  const observed = `${cookies.total} ${cookies.total === 1 ? "cookie" : "cookies"} · Secure: ${cookies.withSecure}/${cookies.total}, HttpOnly: ${cookies.withHttpOnly}/${cookies.total}, SameSite: ${cookies.withSameSite}/${cookies.total}`;

  if (
    missingSecure === 0 &&
    missingHttpOnly === 0 &&
    missingSameSite === 0 &&
    cookies.invalidSameSiteNone === 0
  ) {
    return {
      id: "set-cookie",
      category: "http",
      title: "Banderas de Set-Cookie",
      status: "pass",
      points: 4,
      maxPoints,
      observed,
      summary:
        "Todas las cookies declaradas incluyen las banderas Secure, HttpOnly y SameSite.",
    };
  }

  const missingFlags: string[] = [];
  if (missingSecure > 0) missingFlags.push(`Secure (${missingSecure})`);
  if (missingHttpOnly > 0) missingFlags.push(`HttpOnly (${missingHttpOnly})`);
  if (missingSameSite > 0) missingFlags.push(`SameSite (${missingSameSite})`);
  if (cookies.invalidSameSiteNone > 0) {
    missingFlags.push(`SameSite=None sin Secure (${cookies.invalidSameSiteNone})`);
  }

  if (missingSecure > 0 || cookies.invalidSameSiteNone > 0) {
    return {
      id: "set-cookie",
      category: "http",
      title: "Banderas de Set-Cookie",
      status: "fail",
      points: 0,
      maxPoints,
      observed,
      summary: `Hay cookies sin atributo Secure obligatorio. Faltantes: ${missingFlags.join(", ")}.`,
    };
  }

  return {
    id: "set-cookie",
    category: "http",
    title: "Banderas de Set-Cookie",
    status: "warn",
    points: 2,
    maxPoints,
    observed,
    summary: `Todas las cookies llevan Secure, pero faltan banderas recomendadas: ${missingFlags.join(", ")}.`,
  };
}

function evaluateServerExposure(http: HttpAuditData): AuditFinding {
  const { server, xPoweredBy } = http.headers;
  const observedParts: string[] = [];
  if (server !== null) observedParts.push(`Server: ${server}`);
  if (xPoweredBy !== null) observedParts.push(`X-Powered-By: ${xPoweredBy}`);

  if (observedParts.length === 0) {
    return {
      id: "server-exposure",
      category: "http",
      title: "Exposición de Server / X-Powered-By",
      status: "info",
      points: 0,
      maxPoints: 0,
      observed: "Sin banners expuestos",
      summary:
        "El servidor no expone cabeceras Server ni X-Powered-By con detalles de tecnología.",
    };
  }

  const hasVersionOrPoweredBy =
    xPoweredBy !== null || (server !== null && /\d+\.\d+/.test(server));

  if (hasVersionOrPoweredBy) {
    return {
      id: "server-exposure",
      category: "http",
      title: "Exposición de Server / X-Powered-By",
      status: "warn",
      points: 0,
      maxPoints: 0,
      observed: observedParts.join(" · "),
      summary:
        "Se exponen versiones o cabeceras X-Powered-By que facilitan el fingerprinting del stack.",
    };
  }

  return {
    id: "server-exposure",
    category: "http",
    title: "Exposición de Server / X-Powered-By",
    status: "info",
    points: 0,
    maxPoints: 0,
    observed: observedParts.join(" · "),
    summary:
      "Cabecera Server genérica detectada sin número de versión ni X-Powered-By.",
  };
}

function evaluateSpf(dns: DnsAuditData): AuditFinding {
  const maxPoints = 10;
  const { spf } = dns;

  switch (spf.policy) {
    case "hardfail":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "pass",
        points: 10,
        maxPoints,
        observed: spf.record,
        summary:
          "Registro SPF único con política estricta -all (HardFail) contra remitentes no autorizados.",
      };
    case "softfail":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "warn",
        points: 7,
        maxPoints,
        observed: spf.record,
        summary:
          "Registro SPF configurado con ~all (SoftFail); es aceptable, aunque -all endurece el rechazo.",
      };
    case "redirect":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "warn",
        points: 7,
        maxPoints,
        observed: spf.record,
        summary:
          "Registro SPF delegado mediante redirect=; verifica que el dominio destino cierre con -all.",
      };
    case "pass_all":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "fail",
        points: 0,
        maxPoints,
        observed: spf.record,
        summary:
          "SPF usa +all, lo que autoriza a cualquier servidor de Internet a enviar correo en nombre del dominio.",
      };
    case "neutral":
    case "missing_all":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "fail",
        points: 2,
        maxPoints,
        observed: spf.record,
        summary:
          "SPF usa ?all (neutral) o carece de mecanismo final de rechazo (-all / ~all).",
      };
    case "multiple":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "fail",
        points: 0,
        maxPoints,
        observed: spf.record,
        summary: `Se detectaron ${spf.recordCount} registros SPF; según RFC 7208 múltiples registros producen PermError.`,
      };
    case "missing":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "fail",
        points: 0,
        maxPoints,
        observed: null,
        summary:
          "No se encontró registro TXT v=spf1 en el dominio raíz.",
      };
    case "error":
      return {
        id: "dns-spf",
        category: "dns",
        title: "SPF (Sender Policy Framework)",
        status: "info",
        points: 0,
        maxPoints,
        observed: null,
        summary:
          "No se pudo consultar el registro SPF vía DNS-over-HTTPS (timeout o error de red).",
      };
  }
}

function evaluateDmarc(dns: DnsAuditData): AuditFinding {
  const maxPoints = 12;
  const { dmarc } = dns;

  switch (dmarc.policy) {
    case "reject":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "pass",
        points: 12,
        maxPoints,
        observed: dmarc.record,
        summary:
          "Política DMARC óptima (p=reject) que instruye rechazar correos no autenticados.",
      };
    case "quarantine":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "warn",
        points: 9,
        maxPoints,
        observed: dmarc.record,
        summary:
          "Política DMARC activa en cuarentena (p=quarantine); considera avanzar a p=reject.",
      };
    case "none":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "warn",
        points: 4,
        maxPoints,
        observed: dmarc.record,
        summary:
          "DMARC está en modo monitoreo (p=none) sin aplicar bloqueo contra suplantación.",
      };
    case "multiple":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "fail",
        points: 0,
        maxPoints,
        observed: dmarc.record,
        summary: `Se detectaron ${dmarc.recordCount} registros DMARC; debe existir un único registro válido.`,
      };
    case "invalid":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "fail",
        points: 0,
        maxPoints,
        observed: dmarc.record,
        summary:
          "El registro DMARC encontrado carece de una etiqueta de política p= válida.",
      };
    case "missing":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "fail",
        points: 0,
        maxPoints,
        observed: null,
        summary:
          "No se encontró registro TXT v=DMARC1 en _dmarc para proteger contra spoofing de correo.",
      };
    case "error":
      return {
        id: "dns-dmarc",
        category: "dns",
        title: "DMARC (_dmarc)",
        status: "info",
        points: 0,
        maxPoints,
        observed: null,
        summary:
          "No se pudo consultar _dmarc vía DNS-over-HTTPS (timeout o error de red).",
      };
  }
}

function evaluateCaa(dns: DnsAuditData): AuditFinding {
  const maxPoints = 7;
  const { caa } = dns;

  if (caa.status === "present") {
    return {
      id: "dns-caa",
      category: "dns",
      title: "CAA (Certification Authority Authorization)",
      status: "pass",
      points: 7,
      maxPoints,
      observed: sanitizeHeaderValue(
        caa.records.join(" · "),
        MAX_HEADER_VALUE_LENGTH,
      ),
      summary:
        "Registros CAA presentes para restringir qué autoridades pueden emitir certificados TLS.",
    };
  }

  if (caa.status === "error") {
    return {
      id: "dns-caa",
      category: "dns",
      title: "CAA (Certification Authority Authorization)",
      status: "info",
      points: 0,
      maxPoints,
      observed: null,
      summary:
        "No se pudo consultar registros CAA vía DNS-over-HTTPS (timeout o error de red).",
    };
  }

  return {
    id: "dns-caa",
    category: "dns",
    title: "CAA (Certification Authority Authorization)",
    status: "warn",
    points: 0,
    maxPoints,
    observed: null,
    summary:
      "Sin registros CAA en el dominio raíz; cualquier CA pública podría emitir certificados si valida control.",
  };
}

function evaluateDnssec(dns: DnsAuditData): AuditFinding {
  const maxPoints = 6;
  const { dnssec } = dns;

  if (dnssec.status === "validated") {
    return {
      id: "dns-dnssec",
      category: "dns",
      title: "DNSSEC (Bandera AD)",
      status: "pass",
      points: 6,
      maxPoints,
      observed: "AD=true (Authenticated Data)",
      summary:
        "La respuesta DNS-over-HTTPS confirmó validación criptográfica DNSSEC (AD=true).",
    };
  }

  if (dnssec.status === "error") {
    return {
      id: "dns-dnssec",
      category: "dns",
      title: "DNSSEC (Bandera AD)",
      status: "info",
      points: 0,
      maxPoints,
      observed: null,
      summary:
        "No se pudo comprobar el estado DNSSEC debido a un fallo en la consulta DoH.",
    };
  }

  return {
    id: "dns-dnssec",
    category: "dns",
    title: "DNSSEC (Bandera AD)",
    status: "warn",
    points: 0,
    maxPoints,
    observed: "AD=false",
    summary:
      "DNSSEC no validado (AD=false); el dominio no cuenta con firma DNSSEC verificada en la cadena.",
  };
}

function summarizeCategory(findings: readonly AuditFinding[]): CategoryAuditResult {
  const score = findings.reduce((total, finding) => total + finding.points, 0);
  const maxScore = findings.reduce(
    (total, finding) => total + finding.maxPoints,
    0,
  );
  return { score, maxScore, findings };
}

export interface BuildAuditReportParams {
  readonly domain: string;
  readonly httpData: HttpAuditData;
  readonly dnsData: DnsAuditData;
  readonly durationMs: number;
  readonly auditedAt?: string;
}

/**
 * Deterministically scores HTTP (0-65 pts) and DNS (0-35 pts) findings into
 * a complete 0-100 posture report with letter grade (A+ through F).
 */
export function buildAuditReport(params: BuildAuditReportParams): AuditReport {
  const { domain, httpData, dnsData, durationMs } = params;
  const parsedCsp =
    httpData.headers.contentSecurityPolicy !== null
      ? parseCsp(httpData.headers.contentSecurityPolicy)
      : null;

  const httpFindings: readonly AuditFinding[] = [
    evaluateHttpRedirect(httpData),
    evaluateHsts(httpData),
    evaluateCsp(httpData, parsedCsp),
    evaluateXContentTypeOptions(httpData),
    evaluateFrameProtection(httpData, parsedCsp),
    evaluateReferrerPolicy(httpData),
    evaluatePermissionsPolicy(httpData),
    evaluateCookies(httpData),
    evaluateServerExposure(httpData),
  ];

  const dnsFindings: readonly AuditFinding[] = [
    evaluateSpf(dnsData),
    evaluateDmarc(dnsData),
    evaluateCaa(dnsData),
    evaluateDnssec(dnsData),
  ];

  const httpCategory = summarizeCategory(httpFindings);
  const dnsCategory = summarizeCategory(dnsFindings);
  const totalScore = Math.max(
    0,
    Math.min(100, httpCategory.score + dnsCategory.score),
  );

  return {
    domain,
    finalUrl: httpData.finalUrl,
    httpStatus: httpData.httpStatus,
    score: totalScore,
    grade: calculateGrade(totalScore),
    durationMs: Math.max(0, Math.round(durationMs)),
    auditedAt: params.auditedAt ?? new Date().toISOString(),
    redirectChain: httpData.redirectChain,
    categories: {
      http: httpCategory,
      dns: dnsCategory,
    },
  };
}
