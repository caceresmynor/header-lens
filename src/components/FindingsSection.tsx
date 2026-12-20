import {
  Check,
  ChevronDown,
  ChevronUp,
  Copy,
  FileCode2,
  Info,
  Wrench,
} from "lucide-react";
import { useState } from "react";
import { getMessages, type Locale } from "../i18n";
import type {
  AuditFinding,
  CategoryAuditResult,
  FindingStatus,
} from "../shared/auditTypes";
import {
  getRemediationForFinding,
  type RemediationPlatform,
} from "../utils/remediation";

interface FindingsSectionProps {
  readonly id: string;
  readonly title: string;
  readonly subtitle: string;
  readonly domain: string;
  readonly locale: Locale;
  readonly category: CategoryAuditResult;
  readonly notice?: string | null;
  readonly consolidatedHeaders?: string | null;
}

const OBSERVED_COLLAPSE_THRESHOLD = 160;

const STATUS_BADGE_STYLES: Readonly<Record<FindingStatus, string>> = {
  pass: "border-[#10b981]/30 bg-emerald-950/40 text-emerald-300 print-badge-pass",
  warn: "border-[#f59e0b]/30 bg-amber-950/40 text-amber-300 print-badge-warn",
  fail: "border-[#f43f5e]/30 bg-rose-950/40 text-rose-300 print-badge-fail",
  info: "border-[#38bdf8]/25 bg-sky-950/30 text-sky-300 print-badge-info",
};

const STATUS_LABELS: Readonly<Record<FindingStatus, string>> = {
  pass: "PASS",
  warn: "WARN",
  fail: "FAIL",
  info: "INFO",
};

async function copyTextToClipboard(text: string): Promise<boolean> {
  try {
    if (navigator.clipboard?.writeText) {
      await navigator.clipboard.writeText(text);
      return true;
    }
  } catch {
    // Fallback below when Clipboard API is restricted
  }

  try {
    const textarea = document.createElement("textarea");
    textarea.value = text;
    textarea.setAttribute("readonly", "");
    textarea.style.position = "fixed";
    textarea.style.opacity = "0";
    document.body.appendChild(textarea);
    textarea.select();
    const ok = document.execCommand("copy");
    textarea.remove();
    return ok;
  } catch {
    return false;
  }
}

function CopyButton({
  text,
  label,
  copiedLabel,
  buttonId,
}: {
  readonly text: string;
  readonly label: string;
  readonly copiedLabel: string;
  readonly buttonId?: string;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy(): Promise<void> {
    const success = await copyTextToClipboard(text);
    if (success) {
      setCopied(true);
      window.setTimeout(() => setCopied(false), 2000);
    }
  }

  return (
    <button
      id={buttonId}
      type="button"
      onClick={() => void handleCopy()}
      className="no-print inline-flex items-center gap-1.5 rounded border border-[#1e2930] bg-[#0f1519] px-2 py-1 font-mono text-[11px] text-[#94a3b8] transition-colors hover:border-[#2d3d47] hover:text-[#f1f5f9]"
    >
      {copied ? (
        <>
          <Check className="h-3 w-3 text-[#10b981]" aria-hidden="true" />
          <span className="text-emerald-300">{copiedLabel}</span>
        </>
      ) : (
        <>
          <Copy className="h-3 w-3 text-[#64748b]" aria-hidden="true" />
          <span>{label}</span>
        </>
      )}
    </button>
  );
}

function ObservedValueBox({
  findingId,
  observed,
  locale,
}: {
  readonly findingId: string;
  readonly observed: string;
  readonly locale: Locale;
}) {
  const t = getMessages(locale).sections;
  const isLong = observed.length > OBSERVED_COLLAPSE_THRESHOLD;
  const [expanded, setExpanded] = useState(false);
  const preview = isLong
    ? `${observed.slice(0, OBSERVED_COLLAPSE_THRESHOLD)}…`
    : observed;

  return (
    <div className="print-code-box rounded border border-[#1e2930] bg-[#0b1013] px-3 py-2">
      <div className="flex items-start justify-between gap-2">
        <div className="min-w-0 flex-1">
          {isLong && !expanded ? (
            <>
              <code className="block break-all font-mono text-[11px] leading-relaxed text-[#f1f5f9] print:hidden">
                {preview}
              </code>
              <code className="hidden break-all font-mono text-[11px] leading-relaxed text-[#f1f5f9] print:block print-text-primary">
                {observed}
              </code>
            </>
          ) : (
            <code className="print-text-primary block break-all font-mono text-[11px] leading-relaxed text-[#f1f5f9]">
              {observed}
            </code>
          )}
        </div>

        <div className="no-print shrink-0">
          <CopyButton
            text={observed}
            label={t.copy}
            copiedLabel={t.copied}
            buttonId={`copy-observed-${findingId}`}
          />
        </div>
      </div>

      {isLong && (
        <div className="no-print mt-2 flex items-center border-t border-[#1e2930] pt-1.5">
          <button
            type="button"
            onClick={() => setExpanded((current) => !current)}
            className="inline-flex items-center gap-1 font-mono text-[11px] text-[#94a3b8] transition-colors hover:text-[#f1f5f9]"
          >
            {expanded ? (
              <>
                <ChevronUp className="h-3 w-3" aria-hidden="true" />
                <span>{t.hide}</span>
              </>
            ) : (
              <>
                <ChevronDown className="h-3 w-3" aria-hidden="true" />
                <span>
                  {t.showFull} ({observed.length} {t.chars})
                </span>
              </>
            )}
          </button>
        </div>
      )}
    </div>
  );
}

function FindingRow({
  finding,
  domain,
  locale,
}: {
  readonly finding: AuditFinding;
  readonly domain: string;
  readonly locale: Locale;
}) {
  const messages = getMessages(locale);
  const t = messages.sections;
  const remediation = getRemediationForFinding(finding, domain, locale);
  const [remediationOpen, setRemediationOpen] = useState(false);
  const [selectedPlatform, setSelectedPlatform] =
    useState<RemediationPlatform>(
      remediation?.snippets[0]?.platform ?? "cloudflare",
    );

  const activeSnippet =
    remediation?.snippets.find((item) => item.platform === selectedPlatform) ??
    remediation?.snippets[0] ??
    null;

  return (
    <li className="print-avoid-break space-y-2.5 p-4 sm:px-5 sm:py-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${STATUS_BADGE_STYLES[finding.status]}`}
          >
            {STATUS_LABELS[finding.status]}
          </span>
          <h3 className="print-text-primary text-sm font-medium text-[#f1f5f9]">
            {finding.title}
          </h3>
        </div>

        <span className="print-text-muted shrink-0 font-mono text-xs text-[#94a3b8]">
          {finding.maxPoints > 0
            ? `${finding.points}/${finding.maxPoints} ${messages.summary.pts}`
            : t.informational}
        </span>
      </div>

      <p className="print-text-muted text-xs leading-relaxed text-[#94a3b8]">
        {finding.summary}
      </p>

      {finding.observed !== null && (
        <ObservedValueBox
          findingId={finding.id}
          observed={finding.observed}
          locale={locale}
        />
      )}

      {remediation !== null && activeSnippet !== null && (
        <div className="no-print pt-1">
          <button
            id={`remediate-toggle-${finding.id}`}
            type="button"
            aria-expanded={remediationOpen}
            onClick={() => setRemediationOpen((open) => !open)}
            className="inline-flex items-center gap-1.5 rounded border border-[#1e2930] bg-[#0b1013] px-2.5 py-1 text-xs font-medium text-[#f1f5f9] transition-colors hover:border-[#2d3d47]"
          >
            <Wrench className="h-3.5 w-3.5 text-[#10b981]" aria-hidden="true" />
            <span>{t.howToRemediate}</span>
            {remediationOpen ? (
              <ChevronUp className="h-3.5 w-3.5 text-[#94a3b8]" aria-hidden="true" />
            ) : (
              <ChevronDown className="h-3.5 w-3.5 text-[#94a3b8]" aria-hidden="true" />
            )}
          </button>

          {remediationOpen && (
            <div className="mt-2.5 space-y-3 rounded-md border border-[#1e2930] bg-[#0b1013] p-3.5">
              <p className="text-xs leading-relaxed text-[#94a3b8]">
                {remediation.summary}
              </p>

              <div className="flex flex-wrap items-center justify-between gap-2">
                <div
                  role="tablist"
                  aria-label={`${t.remediationTabsAriaPrefix} ${finding.title}`}
                  className="flex flex-wrap items-center gap-1"
                >
                  {remediation.snippets.map((snippet) => (
                    <button
                      key={snippet.platform}
                      type="button"
                      role="tab"
                      aria-selected={activeSnippet.platform === snippet.platform}
                      onClick={() => setSelectedPlatform(snippet.platform)}
                      className={`rounded px-2.5 py-1 font-mono text-[11px] transition-colors ${
                        activeSnippet.platform === snippet.platform
                          ? "bg-[#1e2930] text-[#f1f5f9]"
                          : "text-[#94a3b8] hover:text-[#f1f5f9]"
                      }`}
                    >
                      {snippet.label}
                    </button>
                  ))}
                </div>

                <CopyButton
                  text={activeSnippet.code}
                  label={t.copy}
                  copiedLabel={t.copied}
                  buttonId={`copy-remediation-${finding.id}`}
                />
              </div>

              <div className="overflow-x-auto rounded border border-[#1e2930] bg-[#090d0f] p-3">
                {activeSnippet.filename !== undefined && (
                  <p className="mb-1.5 font-mono text-[10px] text-[#64748b]">
                    {activeSnippet.filename}
                  </p>
                )}
                <pre className="whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-[#f1f5f9]">
                  <code>{activeSnippet.code}</code>
                </pre>
              </div>
            </div>
          )}
        </div>
      )}
    </li>
  );
}

export function FindingsSection({
  id,
  title,
  subtitle,
  domain,
  locale,
  category,
  notice,
  consolidatedHeaders,
}: FindingsSectionProps) {
  const messages = getMessages(locale);
  const t = messages.sections;
  const [headersPreviewOpen, setHeadersPreviewOpen] = useState(false);

  return (
    <section
      id={id}
      aria-labelledby={`${id}-heading`}
      className="print-surface overflow-hidden rounded-lg border border-[#1e2930] bg-[#0f1519]"
    >
      <div className="print-header-bar flex flex-wrap items-center justify-between gap-2 border-b border-[#1e2930] bg-[#0b1013] px-4 py-3.5 sm:px-5">
        <div>
          <h2
            id={`${id}-heading`}
            className="print-text-primary text-sm font-semibold tracking-tight text-[#f1f5f9]"
          >
            {title}
          </h2>
          <p className="print-text-muted text-xs text-[#64748b]">{subtitle}</p>
        </div>
        <span className="print-badge-info rounded border border-[#1e2930] bg-[#090d0f] px-2.5 py-1 font-mono text-xs text-[#f1f5f9]">
          {category.score} / {category.maxScore} {messages.summary.pts}
        </span>
      </div>

      {notice !== undefined && notice !== null && (
        <div className="print-code-box flex items-start gap-2.5 border-b border-[#1e2930] bg-[#0b1013] px-4 py-3 text-xs text-[#94a3b8] sm:px-5">
          <Info
            className="mt-0.5 h-3.5 w-3.5 shrink-0 text-[#38bdf8]"
            aria-hidden="true"
          />
          <p className="print-text-muted leading-relaxed">{notice}</p>
        </div>
      )}

      {consolidatedHeaders !== undefined && consolidatedHeaders !== null && (
        <div className="no-print border-b border-[#1e2930] bg-[#0b1013] px-4 py-3 sm:px-5">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <button
              id="toggle-consolidated-headers"
              type="button"
              aria-expanded={headersPreviewOpen}
              onClick={() => setHeadersPreviewOpen((open) => !open)}
              className="inline-flex items-center gap-2 text-xs font-medium text-[#f1f5f9] transition-colors hover:text-white"
            >
              <FileCode2
                className="h-3.5 w-3.5 text-[#10b981]"
                aria-hidden="true"
              />
              <span>
                {t.consolidatedHeadersPrefix}{" "}
                <code className="font-mono text-emerald-300">
                  public/_headers
                </code>{" "}
                {t.consolidatedHeadersSuffix}
              </span>
              {headersPreviewOpen ? (
                <ChevronUp className="h-3.5 w-3.5 text-[#94a3b8]" aria-hidden="true" />
              ) : (
                <ChevronDown className="h-3.5 w-3.5 text-[#94a3b8]" aria-hidden="true" />
              )}
            </button>

            <CopyButton
              text={consolidatedHeaders}
              label={t.copyHeadersButton}
              copiedLabel={t.copied}
              buttonId="copy-consolidated-headers"
            />
          </div>

          {headersPreviewOpen && (
            <div className="mt-2.5 overflow-x-auto rounded border border-[#1e2930] bg-[#090d0f] p-3">
              <pre className="whitespace-pre-wrap break-all font-mono text-[11px] leading-relaxed text-[#f1f5f9]">
                <code>{consolidatedHeaders}</code>
              </pre>
            </div>
          )}
        </div>
      )}

      <ul className="divide-y divide-[#1e2930] print:divide-gray-200">
        {category.findings.map((finding) => (
          <FindingRow
            key={finding.id}
            finding={finding}
            domain={domain}
            locale={locale}
          />
        ))}
      </ul>
    </section>
  );
}
