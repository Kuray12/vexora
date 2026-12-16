import type { LucideIcon } from "lucide-react"
import {
  BellRing,
  RefreshCw,
  Activity,
  BookOpen,
  BrainCircuit,
  Bug,
  Cable,
  CalendarClock,
  CheckSquare,
  Cloud,
  Crosshair,
  Database,
  Radar,
  FileSearch,
  FileText,
  GitBranch,
  History,
  KeyRound,
  LayoutDashboard,
  ListChecks,
  Network,
  Newspaper,
  ScrollText,
  Server,
  Settings,
  ShieldAlert,
  ShieldCheck,
  Siren,
  Filter,
  Sparkles,
  Target,
  UserCog,
  Users,
  Workflow,
  Zap,
} from "lucide-react"

/**
 * Navigation registry: single source of truth for the sidebar, the page
 * search (Ctrl+K) and the "planned module" pages.
 *
 * `status: "planned"` items have NO implementation yet. Their page states the
 * phase that delivers them and the prerequisites. They never show sample data.
 */
export interface NavItem {
  label: string
  href: string
  icon: LucideIcon
  /** Visible if the user holds ANY of these permissions. */
  anyOf: string[]
  status: "available" | "planned"
  phase?: number
  summary?: string
  prerequisites?: string[]
}

export interface NavGroup {
  label: string
  items: NavItem[]
}

export const NAVIGATION: NavGroup[] = [
  {
    label: "Overview",
    items: [
      { label: "Dashboard", href: "/dashboard", icon: LayoutDashboard, anyOf: ["dashboard.read"], status: "available" },
      { label: "Reports", href: "/reports", icon: FileText, anyOf: ["reports.read"], status: "available" },
    ],
  },
  {
    label: "SOC Operations",
    items: [
      { label: "Alerts", href: "/alerts", icon: Siren, anyOf: ["alerts.read"], status: "available" },
      { label: "Auto Triage", href: "/triage", icon: Filter, anyOf: ["alerts.read"], status: "available" },
      { label: "Case Management", href: "/investigations", icon: FileSearch, anyOf: ["investigation.read"], status: "available" },
      { label: "Incidents", href: "/incidents", icon: ShieldAlert, anyOf: ["incidents.read"], status: "available" },
      { label: "Assets", href: "/assets", icon: Server, anyOf: ["assets.read"], status: "available" },
      { label: "Attack Graph", href: "/attack-graph", icon: GitBranch, anyOf: ["attack_graph.read"], status: "available" },
      { label: "Event Timeline", href: "/timeline", icon: History, anyOf: ["timeline.read"], status: "available" },
    ],
  },
  {
    label: "Threat Intelligence",
    items: [
      { label: "IOC Intelligence", href: "/intel/iocs", icon: Crosshair, anyOf: ["threat_intel.read"], status: "available" },
      { label: "Cyber News", href: "/intel/news", icon: Newspaper, anyOf: ["threat_intel.read"], status: "available" },
      { label: "Brand Monitoring", href: "/intel/brand", icon: Radar, anyOf: ["threat_intel.read"], status: "available" },
      { label: "Threat Actors", href: "/intel/actors", icon: Target, anyOf: ["threat_intel.read"], status: "available" },
      { label: "Threat Hunting", href: "/hunting", icon: Activity, anyOf: ["threat_hunting.execute"], status: "available" },
      { label: "Vulnerabilities", href: "/vulnerabilities", icon: Bug, anyOf: ["vulnerabilities.read"], status: "available" },
      { label: "Detection Engineering", href: "/detection", icon: ListChecks, anyOf: ["detection.read"], status: "available" },
    ],
  },
  {
    label: "AI Intelligence",
    items: [
      { label: "AI SOC Orchestrator", href: "/ai/orchestrator", icon: BrainCircuit, anyOf: ["ai.read"], status: "available" },
      { label: "AI Settings", href: "/ai/settings", icon: Settings, anyOf: ["ai.execute", "ai.read", "skills.read"], status: "available" },
      { label: "Autonomous Operations", href: "/ai/operations", icon: CalendarClock, anyOf: ["ai.read"], status: "available" },
      { label: "Execution History", href: "/ai/executions", icon: ScrollText, anyOf: ["ai.read"], status: "available" },
      { label: "AI Copilot", href: "/ai/copilot", icon: Sparkles, anyOf: ["ai.execute"], status: "available" },
    ],
  },
  {
    label: "Security Automation",
    items: [
      { label: "Playbooks", href: "/automation/playbooks", icon: Workflow, anyOf: ["playbooks.read"], status: "available" },
      { label: "Response Actions", href: "/automation/actions", icon: Zap, anyOf: ["response.request", "response.approve", "response.execute"], status: "available" },
      { label: "Approvals", href: "/automation/approvals", icon: CheckSquare, anyOf: ["response.approve", "response.execute"], status: "available" },
    ],
  },
  {
    label: "Integrations",
    items: [
      { label: "SIEM Connectors", href: "/integrations/siem", icon: Cable, anyOf: ["integrations.read"], status: "available" },
      { label: "EDR / XDR", href: "/integrations/edr", icon: ShieldCheck, anyOf: ["integrations.read"], status: "available" },
      { label: "Network Security", href: "/integrations/network", icon: Network, anyOf: ["integrations.read"], status: "available" },
      { label: "Identity", href: "/integrations/identity", icon: UserCog, anyOf: ["integrations.read"], status: "available" },
      { label: "Forensics", href: "/integrations/forensics", icon: FileSearch, anyOf: ["integrations.read"], status: "available" },
      { label: "Notifications", href: "/integrations/notifications", icon: BellRing, anyOf: ["integrations.read", "alerts.read"], status: "available" },
      { label: "Threat Intelligence Sources", href: "/integrations/threat-intel", icon: BookOpen, anyOf: ["integrations.read"], status: "available" },
      { label: "Storage Providers", href: "/integrations/storage", icon: Database, anyOf: ["integrations.read"], status: "available" },
      { label: "LLM Providers", href: "/integrations/llm", icon: Cloud, anyOf: ["ai.manage"], status: "available" },
    ],
  },
  {
    label: "Administration",
    items: [
      { label: "Users", href: "/admin/users", icon: Users, anyOf: ["users.read"], status: "available" },
      { label: "Roles & Permissions", href: "/admin/roles", icon: UserCog, anyOf: ["roles.read"], status: "available" },
      { label: "Audit Logs", href: "/admin/audit", icon: ScrollText, anyOf: ["audit.read"], status: "available" },
      { label: "Single Sign-On", href: "/admin/sso", icon: KeyRound, anyOf: ["settings.read"], status: "available" },
      { label: "General Settings", href: "/admin/settings", icon: Settings, anyOf: ["settings.read"], status: "available" },
      { label: "System & Updates", href: "/admin/system", icon: RefreshCw, anyOf: ["settings.read"], status: "available" },
    ],
  },
]

export function visibleNavigation(permissions: ReadonlySet<string>): NavGroup[] {
  return NAVIGATION.map((g) => ({
    ...g,
    items: g.items.filter((i) => i.anyOf.some((p) => permissions.has(p))),
  })).filter((g) => g.items.length > 0)
}

export function findNavItem(pathname: string): { group: NavGroup; item: NavItem } | undefined {
  for (const group of NAVIGATION) {
    for (const item of group.items) {
      if (pathname === item.href || pathname.startsWith(`${item.href}/`)) return { group, item }
    }
  }
  return undefined
}
