import { getMessages, localizeReport, type Locale } from "../i18n";
import type { AuditFinding, AuditReport } from "../shared/auditTypes";
import { buildConsolidatedCloudflareHeaders } from "./remediation";

const UTF8_BOM = "\uFEFF";
const DIRECT_FORMULA_PREFIX = /^[=+\-@\t\r]/;
const LEADING_WS_FORMULA_PREFIX = /^[\s\u0000-\u001F\u007F]*[=+\-@]/;

/**
 * Neutralizes CSV Formula Injection (CWE-1236) by prefixing a single quote
 * whenever a cell begins (directly or after leading whitespace/control chars)
 * with `=`, `+`, `-`, `@`, `\t`, or `\r`.
 */
export function neutralizeCsvFormula(value: string): string {
  if (
    DIRECT_FORMULA_PREFIX.test(value) ||
    LEADING_WS_FORMULA_PREFIX.test(value)
  ) {
    return `'${value}`;
  }
  return value;
}

/**
 * Applies CWE-1236 neutralization and RFC 4180 escaping to a single CSV cell.
 */
export function escapeCsvCell(value: string): string {
  const safe = neutralizeCsvFormula(value);
  if (/[",\r\n]/.test(safe)) {
    return `"${safe.replace(/"/g, '""')}"`;
  }
  return safe;
}

/**
 * Escapes pipes and line breaks so remote values never break Markdown tables.
 */
export function escapeMarkdownCell(value: string): string {
  return value
    .replace(/\r?\n/g, " ")
    .replace(/\|/g, "\\|")
    .replace(/\s+/g, " ")
    .trim();
}

export function buildExportFilename(
  domain: string,
  extension: "md" | "json" | "csv",
  auditedAt?: string,
): string {
  const safeDomain = domain
    .toLowerCase()
    .replace(/[^a-z0-9.-]/g, "-")
    .replace(/^-+|-+$/g, "")
    .slice(0, 80);
  const datePart = (auditedAt ?? new Date().toISOString()).slice(0, 10);
  return `header-lens-${safeDomain || "report"}-${datePart}.${extension}`;
}

function renderMarkdownFindingsTable(
  findings: readonly AuditFinding[],
  locale: Locale,
): string {
  const t = getMessages(locale).exportReport;
  const header = [
    `| ${t.tableStatus} | ${t.tableControl} | ${t.tablePoints} | ${t.tableObserved} | ${t.tableSummary} |`,
    "| --- | --- | ---: | --- | --- |",
  ];

  const rows = findings.map((finding) => {
    const status = finding.status.toUpperCase();
    const title = escapeMarkdownCell(finding.title);
    const points =
      finding.maxPoints > 0
        ? `${finding.points}/${finding.maxPoints}`
        : t.infoPoints;
    const observed =
      finding.observed !== null
        ? `\`${escapeMarkdownCell(finding.observed).replace(/`/g, "'")}\``
        : "—";
    const summary = escapeMarkdownCell(finding.summary);
    return `| ${status} | ${title} | ${points} | ${observed} | ${summary} |`;
  });

  return [...header, ...rows].join("\n");
}

/**
 * Generates a clean, Jira/GitHub Issues-ready Markdown audit report localized
 * in the active UI language without mutating the source AuditReport.
 */
export function exportReportToMarkdown(
  report: AuditReport,
  locale: Locale = "es",
): string {
  const localized = localizeReport(report, locale);
  const t = getMessages(locale).exportReport;
  const pts = getMessages(locale).summary.pts;

  const redirectText =
    localized.redirectChain.length > 0
      ? localized.redirectChain
          .map((hop) => `${hop.status} ${escapeMarkdownCell(hop.url)}`)
          .join(" → ")
      : "—";

  const sections: string[] = [
    `# ${t.markdownTitlePrefix} ${escapeMarkdownCell(localized.domain)}`,
    "",
    `- **${t.globalScore}** ${localized.score}/100 (**${localized.grade}**)`,
    `- **${t.httpHeaders}** ${localized.categories.http.score}/${localized.categories.http.maxScore} ${pts}`,
    `- **${t.dnsPostureDoh}** ${localized.categories.dns.score}/${localized.categories.dns.maxScore} ${pts}`,
    `- **${t.finalUrl}** ${escapeMarkdownCell(localized.finalUrl)} (HTTP ${localized.httpStatus})`,
    `- **${t.duration}** ${localized.durationMs} ms`,
    `- **${t.dateUtc}** ${escapeMarkdownCell(localized.auditedAt)}`,
    `- **${t.redirectChain}** ${redirectText}`,
    "",
    `## ${getMessages(locale).summary.httpCategory} (${localized.categories.http.score}/${localized.categories.http.maxScore} ${pts})`,
    "",
    renderMarkdownFindingsTable(localized.categories.http.findings, locale),
    "",
    `## ${t.dnsPosture} (${localized.categories.dns.score}/${localized.categories.dns.maxScore} ${pts})`,
    "",
    renderMarkdownFindingsTable(localized.categories.dns.findings, locale),
  ];

  const consolidatedHeaders = buildConsolidatedCloudflareHeaders(
    localized,
    locale,
  );
  if (consolidatedHeaders !== null) {
    sections.push(
      "",
      `## ${t.remediationHeading}`,
      "",
      "```text",
      consolidatedHeaders,
      "```",
    );
  }

  return `${sections.join("\n")}\n`;
}

/**
 * Generates a pretty-printed (2-space) JSON representation of the AuditReport.
 */
export function exportReportToJson(report: AuditReport): string {
  return `${JSON.stringify(report, null, 2)}\n`;
}

/**
 * Generates an Excel-compatible UTF-8 BOM CSV with RFC 4180 escaping and
 * CWE-1236 CSV Formula Injection neutralization on every cell, localized in
 * the active UI language without mutating the source AuditReport.
 */
export function exportReportToCsv(
  report: AuditReport,
  locale: Locale = "es",
): string {
  const localized = localizeReport(report, locale);
  const headerColumns = getMessages(locale).exportReport.csvColumns;

  const allFindings: readonly AuditFinding[] = [
    ...localized.categories.http.findings,
    ...localized.categories.dns.findings,
  ];

  const lines: string[] = [
    headerColumns.map((col) => escapeCsvCell(col)).join(","),
  ];

  for (const finding of allFindings) {
    const row = [
      localized.domain,
      String(localized.score),
      localized.grade,
      finding.category.toUpperCase(),
      finding.id,
      finding.title,
      finding.status.toUpperCase(),
      String(finding.points),
      String(finding.maxPoints),
      finding.observed ?? "",
      finding.summary,
    ];
    lines.push(row.map((cell) => escapeCsvCell(cell)).join(","));
  }

  return `${UTF8_BOM}${lines.join("\r\n")}\r\n`;
}

/**
 * Triggers a client-side file download with zero third-party dependencies.
 */
export function downloadTextFile(
  filename: string,
  content: string,
  mimeType: string,
): void {
  const blob = new Blob([content], { type: mimeType });
  const objectUrl = URL.createObjectURL(blob);
  const anchor = document.createElement("a");
  anchor.href = objectUrl;
  anchor.download = filename;
  anchor.rel = "noopener";
  document.body.appendChild(anchor);
  anchor.click();
  anchor.remove();
  URL.revokeObjectURL(objectUrl);
}
