import { ExternalLink } from "lucide-react"

import { formatRelative } from "@/lib/format"
import { virusTotalVerdict, type VirusTotalReport, type VirusTotalVerdict } from "@/lib/intel"
import { cn } from "@/lib/utils"
import { safeHref } from "@/lib/safe-href"

const VERDICT_STYLE: Record<VirusTotalVerdict, string> = {
  malicious: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  suspicious: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  clean: "border-emerald-500/30 bg-emerald-500/10 text-emerald-600 dark:text-emerald-400",
  unknown: "border-border bg-muted text-muted-foreground",
}

const TYPE_LABEL: Record<VirusTotalReport["type"], string> = {
  ip: "IP", domain: "domain", url: "URL", file_hash: "hash",
}

function engines(r: VirusTotalReport): number {
  return (r.malicious ?? 0) + (r.suspicious ?? 0) + (r.harmless ?? 0) + (r.undetected ?? 0)
}

/** VirusTotal results stored for an alert's or entity's observables. Never triggers a lookup. */
export function VirusTotalReports({ reports, showValue = true }: { reports: VirusTotalReport[]; showValue?: boolean }) {
  return (
    <ul className="space-y-1.5" data-testid="virustotal">
      {reports.map((r) => {
        const verdict = virusTotalVerdict(r)
        return (
          <li key={`${r.source}:${r.type}:${r.value}`} className="text-xs">
            <div className="flex min-w-0 items-center gap-1.5">
              <span className={cn("shrink-0 rounded-sm border px-1.5 py-px text-[10px] font-semibold uppercase tracking-wide", VERDICT_STYLE[verdict])}>
                {verdict === "unknown" ? "not in VT" : `${r.malicious ?? 0}/${engines(r)}`}
              </span>
              {showValue && <span className="min-w-0 truncate font-mono" title={r.value}><span className="text-subtle">{TYPE_LABEL[r.type]} </span>{r.value}</span>}
              <a href={safeHref(r.url)} target="_blank" rel="noopener noreferrer" className="ml-auto inline-flex shrink-0 items-center gap-0.5 text-primary hover:underline" aria-label={`Open ${r.value} in VirusTotal`}>
                VT <ExternalLink className="size-3" aria-hidden />
              </a>
            </div>
            <p className="mt-0.5 text-subtle">
              {verdict === "unknown" ? "VirusTotal has no report for this value" : (
                <>
                  {r.label && <span className="font-medium text-foreground">{r.label} · </span>}
                  {r.suspicious ? `${r.suspicious} suspicious · ` : ""}
                  {r.reputation != null && `community ${r.reputation} · `}
                  {r.owner && `${r.owner} · `}
                  {r.country && `${r.country} · `}
                </>
              )}
              {" "}checked {formatRelative(r.checked_at)}
            </p>
          </li>
        )
      })}
    </ul>
  )
}
