import type { Messages } from "./types";

export const es: Messages = {
  meta: {
    title: "header-lens — Consola de Postura de Seguridad HTTP y DNS",
    description:
      "header-lens: auditor ligero de postura de seguridad HTTP y DNS corriendo en Cloudflare Workers con validación anti-SSRF.",
  },
  header: {
    languageSwitcherLabel: "Seleccionar idioma",
    apiOk: "API ok",
    apiStandby: "API standby",
    apiStandbyTooltip: "Edge API en espera",
  },
  hero: {
    heading: "Auditor de postura HTTP y DNS en el edge",
    subtitle:
      "Inspecciona cabeceras de seguridad HTTP, cadena de redirecciones y postura DNS (SPF, DMARC, CAA, DNSSEC) desde Cloudflare Workers con protección anti-SSRF en cada salto.",
  },
  form: {
    sectionAriaLabel: "Formulario de auditoría",
    label: "Dominio o URL objetivo",
    placeholder: "example.com o https://example.com",
    submit: "Auditar",
    submitting: "Analizando",
    quickTests: "Pruebas rápidas:",
    idleHelpPrefix:
      "Introduce un dominio público para evaluar 9 controles HTTP (65 pts) y 4 controles DNS vía DoH (35 pts). Se bloquean IPs literales,",
    idleHelpSuffix:
      ", sufijos internos, puertos no estándar y redirecciones inseguras.",
    loadingPrefix: "Inspeccionando cabeceras HTTP y registros DNS para",
    loadingFallbackTarget: "objetivo",
    turnstileAriaLabel: "Verificación anti-bots de Cloudflare Turnstile",
    blockedAntiSsrfTitle: "Objetivo bloqueado por la política anti-SSRF",
    blockedTurnstileTitle: "Verificación anti-bots requerida",
    upstreamErrorTitle: "No se pudo completar la inspección remota",
  },
  tabs: {
    ariaLabel: "Filtrar categoría de hallazgos",
    all: "Todo",
  },
  summary: {
    sectionAriaLabel: "Resumen de auditoría",
    globalScore: "Puntaje global",
    gradeAriaPrefix: "Calificación",
    httpCategory: "Cabeceras HTTP",
    dnsCategory: "Postura DNS",
    pts: "pts",
    redirectChain: "Cadena de redirecciones",
    hopSingular: "salto",
    hopPlural: "saltos",
    exportLabel: "Exportar reporte",
    liveScan: "Live Scan",
    edgeCacheHit: "Edge Cache · HIT",
  },
  sections: {
    httpTitle: "Cabeceras HTTP",
    httpSubtitle:
      "Redirección HTTPS, HSTS, CSP, cabeceras defensivas y banderas de cookies (sin valores)",
    dnsTitle: "Postura DNS",
    dnsSubtitle:
      "Consultas DNS-over-HTTPS para SPF, DMARC, CAA y validación DNSSEC",
    informational: "informativo",
    copy: "Copiar",
    copied: "Copiado",
    showFull: "Ver completo",
    hide: "Ocultar",
    chars: "chars",
    howToRemediate: "Cómo remediar",
    remediationTabsAriaPrefix: "Plataforma de remediación para",
    consolidatedHeadersPrefix: "Bloque consolidado",
    consolidatedHeadersSuffix: "(Cloudflare)",
    copyHeadersButton: "Copiar _headers",
  },
  telemetry: {
    heading: "Pulso comunitario",
    subtitle:
      "Métricas agregadas anónimas en Cloudflare D1 · Sin dominios ni IPs",
    auditsLabel: "Auditorías:",
    averageLabel: "Promedio:",
    gradeDistribution: "Distribución de calificaciones",
    controlAdoption: "Adopción de controles clave",
  },
  footer: {
    zeroPiiNotice: "Zero PII · Sin almacenamiento de dominios ni cookies",
    ecosystemPrefix: "Suite:",
    hubLabel: "Mynor Cáceres · Hub",
    githubLabel: "GitHub",
    sisterToolsPrefix: "Herramientas:",
  },
  exportReport: {
    markdownTitlePrefix: "Auditoría de postura HTTP y DNS:",
    globalScore: "Puntaje global:",
    httpHeaders: "Cabeceras HTTP:",
    dnsPostureDoh: "Postura DNS (DoH):",
    finalUrl: "URL final:",
    duration: "Duración:",
    dateUtc: "Fecha (UTC):",
    redirectChain: "Cadena de redirecciones:",
    dnsPosture: "Postura DNS",
    remediationHeading: "Bloque sugerido de remediación (`public/_headers`)",
    tableStatus: "Estado",
    tableControl: "Control",
    tablePoints: "Puntos",
    tableObserved: "Valor observado",
    tableSummary: "Resumen",
    infoPoints: "info",
    csvColumns: [
      "Dominio",
      "Puntaje",
      "Calificación",
      "Categoría",
      "ID",
      "Control",
      "Estado",
      "Puntos",
      "Máximo",
      "Valor observado",
      "Resumen",
    ],
  },
  subdomainNotice: {
    sharedPlatformPrefix:
      "Estás auditando un subdominio en plataforma compartida (*",
    sharedPlatformSuffix:
      "). Los registros SPF, DMARC, CAA y DNSSEC suelen configurarse en el dominio raíz y pueden no ser controlables en este host.",
    genericSubdomain:
      "Estás auditando un subdominio. Los registros SPF, DMARC, CAA y DNSSEC suelen heredarse o configurarse en el dominio raíz, por lo que pueden no requerirse directamente en este subdominio.",
  },
  remediationCodeComments: {
    consolidatedHeaderCommentPrefix:
      "# public/_headers — Remediación HTTP sugerida para",
    cloudflareHttpsOptional: "# Opcional (Redirect Rule):",
    honoFrameAncestorsComment:
      "// Y en tu CSP incluye: frame-ancestors 'none'",
    cookieHostPrefixComment:
      "// Usa prefijo __Host- para cookies críticas de sesión:",
    spfNoMailComment: "; Si el dominio NO envía correo:",
    spfWithProviderComment:
      "; Si envía correo (ejemplo con proveedor autorizado):",
    spfWithProviderContent:
      "; Content: v=spf1 include:_spf.tu-proveedor.com -all",
    dnssecStepHeader: "# En Cloudflare Dashboard:",
    dnssecStep1Prefix: "# 1. Selecciona la zona raíz de",
    dnssecStep2: "# 2. DNS -> Settings -> Enable DNSSEC",
    dnssecStep3:
      "# 3. Copia el registro DS (Key Tag, Algorithm, Digest Type, Digest) en tu registrador.",
  },
  observedLabels: {
    port80Unreachable: "Puerto 80 sin respuesta",
    blockedTargetSuffix: "destino bloqueado",
    noRedirectSuffix: "sin redirección",
    noInitialCookies: "Sin cookies en la respuesta inicial",
    noBannersExposed: "Sin banners expuestos",
  },
  findingDetails: {
    httpRedirectUnreachable:
      "El puerto 80 no respondió durante la sonda; si es un sitio solo-HTTPS, asegúrate de mantener HSTS activo.",
    httpRedirectToHttp:
      "El servidor redirige inicialmente a otro destino HTTP sin cifrar en lugar de actualizar directo a HTTPS.",
    httpRedirectUnsafe:
      "La respuesta HTTP intentó redirigir hacia un destino no público o inválido según la política anti-SSRF.",
    hstsPreload:
      "HSTS sólido con max-age >= 180 días, includeSubDomains y directiva preload.",
    hstsNoIncludeSubDomains:
      "HSTS tiene buen max-age (>= 180 días), pero falta includeSubDomains para proteger subdominios.",
    hstsShortMaxAge:
      "HSTS está presente pero max-age es menor a 180 días (15552000 segundos).",
    hstsInvalidMaxAge:
      "HSTS tiene un max-age inválido o igual a 0, lo que desactiva la protección en el navegador.",
    cspReportOnly:
      "Solo se detectó CSP en modo Report-Only; el navegador reporta violaciones pero no las bloquea.",
    cspWeaknessesPrefix:
      "CSP presente pero debilita la mitigación XSS al permitir:",
    cspMissingDefaultOrScript: "sin default-src ni script-src",
    cspWildcard: "comodín *",
    xfoFrameAncestors:
      "Protegido contra clickjacking mediante CSP frame-ancestors restrictivo.",
    xfoWildcard:
      "CSP incluye frame-ancestors con comodín *, lo que permite incrustar el sitio desde cualquier origen.",
    referrerStrongPrefix: "Política restrictiva recomendada activa",
    referrerModeratePrefix:
      "Política moderada; se recomienda strict-origin-when-cross-origin o no-referrer.",
    cookiesNone:
      "La respuesta inicial no establece cookies (menor superficie de exposición).",
    cookiesMissingSecure:
      "Hay cookies sin atributo Secure obligatorio o con SameSite=None sin Secure.",
    cookiesMissingRecommended:
      "Todas las cookies llevan Secure, pero faltan banderas recomendadas (HttpOnly o SameSite).",
    serverGenericBanner:
      "Cabecera Server genérica detectada sin número de versión ni X-Powered-By.",
    spfRedirect:
      "Registro SPF delegado mediante redirect=; verifica que el dominio destino cierre con -all.",
    spfPassAll:
      "SPF usa +all, lo que autoriza a cualquier servidor de Internet a enviar correo en nombre del dominio.",
    spfNeutralOrMissingAll:
      "SPF usa ?all (neutral) o carece de mecanismo final de rechazo (-all / ~all).",
    spfMultiple:
      "Se detectaron múltiples registros SPF; según RFC 7208 múltiples registros producen PermError.",
    spfMissing: "No se encontró registro TXT v=spf1 en el dominio raíz.",
    dmarcQuarantine:
      "Política DMARC activa en cuarentena (p=quarantine); considera avanzar a p=reject.",
    dmarcNone:
      "DMARC está en modo monitoreo (p=none) sin aplicar bloqueo contra suplantación.",
    dmarcMultiple:
      "Se detectaron múltiples registros DMARC; debe existir un único registro válido.",
    dmarcInvalid:
      "El registro DMARC encontrado carece de una etiqueta de política p= válida.",
    dmarcMissing:
      "No se encontró registro TXT v=DMARC1 en _dmarc para proteger contra spoofing de correo.",
  },
  findings: {
    "http-redirect": {
      title: "Redirección HTTP → HTTPS",
      summaries: {
        pass: "El tráfico HTTP sin cifrar redirige correctamente a una ubicación HTTPS pública.",
        warn: "El puerto 80 no respondió o redirige primero a HTTP; asegúrate de forzar HTTPS directo y mantener HSTS activo.",
        fail: "El servidor respondió sobre HTTP plano sin redirigir automáticamente a HTTPS.",
        info: "Estado informativo de redirección HTTP.",
      },
      remediationSummary:
        "Redirige todo el tráfico HTTP (puerto 80) hacia HTTPS con código 301 permanente.",
    },
    hsts: {
      title: "Strict-Transport-Security (HSTS)",
      summaries: {
        pass: "HSTS sólido con max-age >= 180 días e includeSubDomains habilitado.",
        warn: "HSTS presente pero incompleto (falta includeSubDomains o max-age menor a 180 días).",
        fail: "Falta la cabecera HSTS; los navegadores no forzarán HTTPS de forma persistente.",
        info: "Estado informativo de HSTS.",
      },
      remediationSummary:
        "Activa HSTS con al menos 180 días (recomendado 1 año: 31536000 s) e includeSubDomains.",
    },
    csp: {
      title: "Content-Security-Policy (CSP)",
      summaries: {
        pass: "CSP activa sin directivas inseguras detectadas ('unsafe-inline', 'unsafe-eval' ni comodín *).",
        warn: "CSP presente pero con directivas débiles o en modo Report-Only.",
        fail: "No se envió Content-Security-Policy para restringir la ejecución de scripts y recursos.",
        info: "Estado informativo de CSP.",
      },
      remediationSummary:
        "Define una Content-Security-Policy estricta sin 'unsafe-inline', 'unsafe-eval' ni comodines * en scripts.",
    },
    "x-content-type-options": {
      title: "X-Content-Type-Options",
      summaries: {
        pass: "Configurada en nosniff para impedir la inferencia insegura de tipos MIME.",
        warn: "Configuración parcial de X-Content-Type-Options.",
        fail: "Falta X-Content-Type-Options: nosniff (o tiene un valor inválido).",
        info: "Estado informativo de X-Content-Type-Options.",
      },
      remediationSummary:
        "Evita el MIME-sniffing del navegador enviando X-Content-Type-Options: nosniff.",
    },
    "x-frame-options": {
      title: "Protección Anti-Clickjacking (XFO / frame-ancestors)",
      summaries: {
        pass: "Protegido contra clickjacking mediante X-Frame-Options o CSP frame-ancestors restrictivo.",
        warn: "CSP incluye frame-ancestors con comodín *, lo que permite incrustar el sitio desde cualquier origen.",
        fail: "No se encontró X-Frame-Options (DENY/SAMEORIGIN) ni CSP frame-ancestors.",
        info: "Estado informativo de protección anti-clickjacking.",
      },
      remediationSummary:
        "Bloquea incrustación en iframes de terceros con X-Frame-Options: DENY y CSP frame-ancestors 'none'.",
    },
    "referrer-policy": {
      title: "Referrer-Policy",
      summaries: {
        pass: "Política restrictiva recomendada activa.",
        warn: "Política moderada; se recomienda strict-origin-when-cross-origin o no-referrer.",
        fail: "Falta Referrer-Policy o es demasiado permisiva; puede filtrar rutas en cabeceras Referer.",
        info: "Estado informativo de Referrer-Policy.",
      },
      remediationSummary:
        "Limita la información enviada en la cabecera Referer al navegar hacia orígenes externos.",
    },
    "permissions-policy": {
      title: "Permissions-Policy",
      summaries: {
        pass: "Permissions-Policy presente para restringir APIs sensibles del navegador.",
        warn: "Permissions-Policy parcialmente configurada.",
        fail: "No se declaró Permissions-Policy para limitar cámara, micrófono, geolocalización u otras APIs.",
        info: "Estado informativo de Permissions-Policy.",
      },
      remediationSummary:
        "Deshabilita APIs sensibles del navegador que tu aplicación no necesita.",
    },
    "set-cookie": {
      title: "Banderas de Set-Cookie",
      summaries: {
        pass: "Todas las cookies declaradas incluyen las banderas Secure, HttpOnly y SameSite.",
        warn: "Todas las cookies llevan Secure, pero faltan banderas recomendadas (HttpOnly o SameSite).",
        fail: "Hay cookies sin atributo Secure obligatorio o con SameSite=None sin Secure.",
        info: "Estado informativo de cookies.",
      },
      remediationSummary:
        "Asegura todas las cookies con Secure, HttpOnly y SameSite=Lax (o Strict) para prevenir robo de sesión y CSRF.",
    },
    "server-exposure": {
      title: "Exposición de Server / X-Powered-By",
      summaries: {
        pass: "El servidor no expone detalles sensibles de tecnología.",
        warn: "Se exponen versiones o cabeceras X-Powered-By que facilitan el fingerprinting del stack.",
        fail: "Exposición crítica de cabeceras de servidor.",
        info: "El servidor no expone cabeceras Server ni X-Powered-By con detalles de tecnología.",
      },
      remediationSummary:
        "Oculta versiones de servidor y cabeceras X-Powered-By para reducir fingerprinting.",
    },
    "dns-spf": {
      title: "SPF (Sender Policy Framework)",
      summaries: {
        pass: "Registro SPF único con política estricta -all (HardFail) contra remitentes no autorizados.",
        warn: "Registro SPF configurado con ~all (SoftFail); es aceptable, aunque -all endurece el rechazo.",
        fail: "Registro SPF ausente, duplicado o con política insegura (+all / ?all).",
        info: "No se pudo consultar el registro SPF vía DNS-over-HTTPS (timeout o error de red).",
      },
      remediationSummary:
        "Publica un único registro TXT SPF en el dominio raíz cerrando con -all (o incluye solo tus proveedores autorizados).",
    },
    "dns-dmarc": {
      title: "DMARC (_dmarc)",
      summaries: {
        pass: "Política DMARC óptima (p=reject) que instruye rechazar correos no autenticados.",
        warn: "DMARC configurado pero sin rechazo estricto (p=quarantine o p=none).",
        fail: "No se encontró un registro TXT v=DMARC1 válido en _dmarc para proteger contra spoofing.",
        info: "No se pudo consultar _dmarc vía DNS-over-HTTPS (timeout o error de red).",
      },
      remediationSummary:
        "Configura un único registro TXT DMARC en _dmarc con política p=reject (puedes iniciar en p=quarantine tras validar reportes).",
    },
    "dns-caa": {
      title: "CAA (Certification Authority Authorization)",
      summaries: {
        pass: "Registros CAA presentes para restringir qué autoridades pueden emitir certificados TLS.",
        warn: "Sin registros CAA en el dominio raíz; cualquier CA pública podría emitir certificados si valida control.",
        fail: "Registros CAA inválidos o ausentes.",
        info: "No se pudo consultar registros CAA vía DNS-over-HTTPS (timeout o error de red).",
      },
      remediationSummary:
        "Agrega registros CAA en el dominio raíz para autorizar únicamente a las CAs que emiten tus certificados TLS.",
    },
    "dns-dnssec": {
      title: "DNSSEC (Bandera AD)",
      summaries: {
        pass: "La respuesta DNS-over-HTTPS confirmó validación criptográfica DNSSEC (AD=true).",
        warn: "DNSSEC no validado (AD=false); el dominio no cuenta con firma DNSSEC verificada en la cadena.",
        fail: "Validación DNSSEC fallida.",
        info: "No se pudo comprobar el estado DNSSEC debido a un fallo en la consulta DoH.",
      },
      remediationSummary:
        "Activa DNSSEC en tu zona DNS y publica el registro DS generado en tu registrador de dominio.",
    },
  },
  errors: {
    EMPTY_INPUT: "Introduce un nombre de dominio para inspeccionar.",
    INPUT_TOO_LONG: "La entrada excede la longitud máxima permitida.",
    INVALID_CHARACTERS:
      "La entrada contiene caracteres inválidos, espacios internos o codificación no permitida.",
    UNSUPPORTED_SCHEME:
      "Esquema URL no permitido. Usa únicamente un dominio público o http:// / https://.",
    CREDENTIALS_NOT_ALLOWED:
      "No se permiten credenciales embebidas (user@host).",
    PATH_OR_QUERY_NOT_ALLOWED:
      "No se permiten rutas, consultas (?query) ni fragmentos (#). Introduce solo el dominio.",
    PORT_NOT_ALLOWED:
      "No se permiten puertos explícitos. Proporciona únicamente el nombre de dominio.",
    IP_LITERAL_NOT_ALLOWED:
      "No se permiten direcciones IP literales (IPv4/IPv6, hex, octal o decimal). Usa un dominio público.",
    LOCALHOST_NOT_ALLOWED:
      "Los objetivos localhost están bloqueados para prevenir SSRF.",
    RESERVED_SUFFIX_NOT_ALLOWED:
      "Los sufijos privados, locales o reservados (.local, .internal, .lan, etc.) están bloqueados por anti-SSRF.",
    INVALID_DOMAIN_FORMAT:
      "El formato del dominio es inválido. Usa etiquetas ASCII con letras, dígitos o guiones internos.",
    INVALID_TLD:
      "El dominio debe incluir un TLD público válido (por ejemplo, example.com).",
    INVALID_JSON: "El cuerpo de la solicitud debe ser JSON válido.",
    INVALID_PAYLOAD:
      'El cuerpo de la solicitud debe incluir un campo de texto "target".',
    REDIRECT_SSRF_BLOCKED:
      "Redirección abortada por protección anti-SSRF hacia un destino privado, no público o inválido.",
    TOO_MANY_REDIRECTS:
      "Se excedió el límite máximo de 3 redirecciones consecutivas.",
    INVALID_REDIRECT:
      "El servidor respondió con una redirección sin cabecera Location válida.",
    UPSTREAM_TIMEOUT:
      "El servidor objetivo no respondió dentro del límite de 4000 ms.",
    UPSTREAM_UNREACHABLE:
      "No se pudo establecer conexión HTTPS con el dominio objetivo.",
    TURNSTILE_REQUIRED:
      "Completa la verificación anti-bots (Turnstile) antes de iniciar la auditoría.",
    TURNSTILE_VERIFICATION_FAILED:
      "La verificación anti-bots (Turnstile) falló o expiró. Intenta nuevamente.",
    UNEXPECTED_RESPONSE:
      "Respuesta inesperada del Worker al ejecutar la auditoría.",
    NETWORK_ERROR:
      "No se pudo conectar con /api/audit. Verifica tu conexión o que el Worker esté activo.",
  },
};
