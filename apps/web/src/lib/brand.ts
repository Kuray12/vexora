/** Brand monitoring: types and display helpers shared by the page and its tests. */

export interface BrandMonitor {
  id: string
  name: string
  domains: string[]
  keywords: string[]
  enabled: boolean
  last_scan_at: string | null
  last_scan: { candidates?: number; checked?: number; registered?: number; new?: number; error?: string } | null
  last_ct_at: string | null
  last_ct: { names?: number; new?: number; errors?: string[]; error?: string } | null
  scan_pending: boolean
  counts: { registered?: number; high_risk?: number; live?: number }
}

export interface BrandLookalike {
  id: string
  monitor_id: string
  domain: string
  display: string | null
  defanged: string
  technique: string
  source: string
  imitates: string
  first_seen_at: string
  last_checked_at: string | null
  next_check_at: string
  registered: boolean
  a_records: string[]
  mx_records: string[]
  ns_records: string[]
  web_state: string
  web_state_label: string
  http_status: number | null
  http_url: string | null
  http_error: string | null
  final_url: string | null
  title: string | null
  registered_at: string | null
  expires_at: string | null
  registrar: string | null
  registration_source: string | null
  registration_error: string | null
  registration_checked_at?: string | null
  cert_seen_at: string | null
  risk: number
  risk_level: "low" | "medium" | "high" | "critical"
  reasons: string[]
  history: { at: string; change: string }[]
}

export const LEVEL_CLASS: Record<string, string> = {
  critical: "border-sev-critical/40 bg-sev-critical/10 text-sev-critical",
  high: "border-sev-high/40 bg-sev-high/10 text-sev-high",
  medium: "border-sev-medium/40 bg-sev-medium/10 text-sev-medium",
  low: "border-border text-muted-foreground",
}

export const STATE_CLASS: Record<string, string> = {
  live: "border-sev-critical/40 text-sev-critical",
  redirect: "border-sev-high/40 text-sev-high",
  tls_error: "border-sev-medium/40 text-sev-medium",
  http_error: "border-sev-medium/40 text-sev-medium",
  parked: "border-border text-muted-foreground",
  redirect_official: "border-sev-low/40 text-sev-low",
  no_web: "border-border text-subtle",
  private: "border-border text-subtle",
  pending: "border-dashed border-border text-subtle",
  unregistered: "border-border text-subtle",
}

/** Colour of an HTTP status chip: 2xx is a working site (the risky case for a lookalike). */
export function httpTone(status: number | null): string {
  if (status === null) return ""
  if (status < 300) return "bg-sev-critical/15 text-sev-critical"
  if (status < 400) return "bg-sev-info/15 text-sev-info"
  return "bg-muted text-muted-foreground"
}

/** "registered 3 days ago"; recent = within 30 days (a common phishing signal). */
export function registeredAgo(iso: string, now = Date.now()): { label: string; recent: boolean } {
  const days = Math.floor((now - new Date(iso).getTime()) / 86_400_000)
  if (Number.isNaN(days)) return { label: "", recent: false }
  const label = days <= 0 ? "today" : days === 1 ? "1 day ago" : days < 60 ? `${days} days ago` : days < 730 ? `${Math.floor(days / 30)} months ago` : `${Math.floor(days / 365)} years ago`
  return { label, recent: days <= 30 }
}
