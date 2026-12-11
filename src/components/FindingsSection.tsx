import type {
  AuditFinding,
  CategoryAuditResult,
  FindingStatus,
} from "../shared/auditTypes";

interface FindingsSectionProps {
  readonly id: string;
  readonly title: string;
  readonly subtitle: string;
  readonly category: CategoryAuditResult;
}

const STATUS_BADGE_STYLES: Readonly<Record<FindingStatus, string>> = {
  pass: "border-emerald-500/25 bg-emerald-950/40 text-emerald-300",
  warn: "border-amber-500/25 bg-amber-950/40 text-amber-300",
  fail: "border-rose-500/25 bg-rose-950/40 text-rose-300",
  info: "border-white/10 bg-[#1a1f27] text-[#9aa3b2]",
};

const STATUS_LABELS: Readonly<Record<FindingStatus, string>> = {
  pass: "PASS",
  warn: "WARN",
  fail: "FAIL",
  info: "INFO",
};

function FindingRow({ finding }: { readonly finding: AuditFinding }) {
  return (
    <li className="space-y-2.5 p-4 sm:px-5 sm:py-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <div className="flex min-w-0 items-center gap-2.5">
          <span
            className={`inline-flex shrink-0 items-center rounded border px-1.5 py-0.5 font-mono text-[10px] font-semibold tracking-wider ${STATUS_BADGE_STYLES[finding.status]}`}
          >
            {STATUS_LABELS[finding.status]}
          </span>
          <h3 className="text-sm font-medium text-[#edf0f5]">
            {finding.title}
          </h3>
        </div>

        <span className="shrink-0 font-mono text-xs text-[#8b94a3]">
          {finding.maxPoints > 0
            ? `${finding.points}/${finding.maxPoints} pts`
            : "informativo"}
        </span>
      </div>

      <p className="text-xs leading-relaxed text-[#9aa3b2]">
        {finding.summary}
      </p>

      {finding.observed !== null && (
        <div className="rounded border border-white/[0.06] bg-[#0c0e11] px-3 py-2">
          <code className="block break-all font-mono text-[11px] leading-relaxed text-[#c8d0dc]">
            {finding.observed}
          </code>
        </div>
      )}
    </li>
  );
}

export function FindingsSection({
  id,
  title,
  subtitle,
  category,
}: FindingsSectionProps) {
  return (
    <section
      id={id}
      aria-labelledby={`${id}-heading`}
      className="overflow-hidden rounded-lg border border-white/[0.09] bg-[#13161b]"
    >
      <div className="flex flex-wrap items-center justify-between gap-2 border-b border-white/[0.07] bg-[#161a21] px-4 py-3.5 sm:px-5">
        <div>
          <h2
            id={`${id}-heading`}
            className="text-sm font-semibold tracking-tight text-[#f3f6fa]"
          >
            {title}
          </h2>
          <p className="text-xs text-[#7c8594]">{subtitle}</p>
        </div>
        <span className="rounded border border-white/10 bg-[#0c0e11] px-2.5 py-1 font-mono text-xs text-[#c8d0dc]">
          {category.score} / {category.maxScore} pts
        </span>
      </div>

      <ul className="divide-y divide-white/[0.06]">
        {category.findings.map((finding) => (
          <FindingRow key={finding.id} finding={finding} />
        ))}
      </ul>
    </section>
  );
}
