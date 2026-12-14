"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import { ChevronRight, ChevronsLeft, ChevronsRight } from "lucide-react"
import { useMemo, useState, useSyncExternalStore } from "react"

import { Logo } from "@/components/brand/logo"
import { Tooltip, TooltipContent, TooltipTrigger } from "@/components/ui/tooltip"
import { useAuth } from "@/lib/auth"
import { visibleNavigation, type NavItem } from "@/lib/navigation"
import { cn } from "@/lib/utils"

function isActive(pathname: string, href: string) {
  return pathname === href || pathname.startsWith(`${href}/`)
}

function NavLink({
  item,
  active,
  collapsed,
  onNavigate,
}: {
  item: NavItem
  active: boolean
  collapsed: boolean
  onNavigate?: () => void
}) {
  const Icon = item.icon
  const planned = item.status === "planned"
  const link = (
    <Link
      href={item.href}
      onClick={onNavigate}
      aria-current={active ? "page" : undefined}
      className={cn(
        "group relative flex h-8 items-center gap-2.5 rounded-md px-2.5 text-[13px] transition-colors",
        "text-sidebar-foreground/85 hover:bg-sidebar-accent hover:text-sidebar-accent-foreground",
        "focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-sidebar-ring",
        active && "bg-sidebar-accent font-medium text-sidebar-accent-foreground",
        collapsed && "justify-center px-0",
      )}
    >
      <Icon className={cn("size-4 shrink-0", planned && !active && "opacity-60")} aria-hidden />
      {!collapsed && (
        <>
          <span className={cn("truncate", planned && !active && "text-sidebar-foreground/60")}>{item.label}</span>
          {planned && (
            <span className="ml-auto text-[10px] font-medium uppercase tracking-wide text-subtle" title={`Planned for Phase ${item.phase}`}>
              P{item.phase}
            </span>
          )}
        </>
      )}
    </Link>
  )
  if (!collapsed) return link
  return (
    <Tooltip>
      <TooltipTrigger asChild>{link}</TooltipTrigger>
      <TooltipContent side="right">
        {item.label}
        {planned && <span className="ml-1.5 text-muted-foreground">· planned (Phase {item.phase})</span>}
      </TooltipContent>
    </Tooltip>
  )
}

export const OPEN_KEY = "vexora.nav.open"
/** Open at every sign-in; the other modules stay folded until opened by hand. */
const DEFAULT_OPEN = new Set(["Overview", "SOC Operations"])

const OPEN_EVENT = "vexora-nav-open"

function subscribeOpen(cb: () => void) {
  window.addEventListener("storage", cb)
  window.addEventListener(OPEN_EVENT, cb)
  return () => { window.removeEventListener("storage", cb); window.removeEventListener(OPEN_EVENT, cb) }
}

function openSnapshot(): string {
  try { return localStorage.getItem(OPEN_KEY) ?? "{}" } catch { return "{}" }
}

function saveOpen(next: Record<string, boolean>) {
  try { localStorage.setItem(OPEN_KEY, JSON.stringify(next)) } catch { /* storage unavailable */ }
  window.dispatchEvent(new Event(OPEN_EVENT))
}

export function SidebarNav({ collapsed = false, onNavigate }: { collapsed?: boolean; onNavigate?: () => void }) {
  const pathname = usePathname()
  const { permissions } = useAuth()
  const groups = visibleNavigation(permissions)
  // Each module can be folded. Closed by default, except the one holding the current page.
  const raw = useSyncExternalStore(subscribeOpen, openSnapshot, () => "{}")
  const stored = useMemo(() => { try { return JSON.parse(raw) as Record<string, boolean> } catch { return {} } }, [raw])
  const activeGroup = groups.find((g) => g.items.some((i) => isActive(pathname, i.href)))?.label
  // The module holding the current page opens by itself; it can still be folded while there.
  const [foldedHere, setFoldedHere] = useState<{ label: string; path: string } | null>(null)
  const isOpenFor = (label: string) =>
    label === activeGroup ? !(foldedHere?.label === label && foldedHere.path === pathname) : (stored[label] ?? DEFAULT_OPEN.has(label))
  function toggle(label: string) {
    const now = isOpenFor(label)
    if (label === activeGroup) setFoldedHere(now ? { label, path: pathname } : null)
    saveOpen({ ...stored, [label]: !now })
  }
  return (
    <nav aria-label="Main navigation" className={cn("flex flex-col px-2 py-3", collapsed ? "gap-4" : "gap-1")}>
      {groups.map((g) => {
        const isOpen = collapsed || isOpenFor(g.label)
        const id = `nav-${g.label.toLowerCase().replace(/[^a-z]+/g, "-")}`
        return (
          <div key={g.label} className="flex flex-col">
            {!collapsed ? (
              <button type="button" onClick={() => toggle(g.label)} aria-expanded={isOpen} aria-controls={id}
                className="group flex h-7 items-center gap-1.5 rounded-md px-2.5 text-[10.5px] font-semibold tracking-[0.07em] text-subtle uppercase hover:bg-sidebar-accent/60 hover:text-sidebar-foreground focus-visible:ring-2 focus-visible:ring-sidebar-ring focus-visible:outline-none">
                <span className="flex-1 text-left">{g.label}</span>
                {!isOpen && <span className="text-[10px] font-medium tracking-normal normal-case opacity-70">{g.items.length}</span>}
                <ChevronRight className={cn("size-3.5 transition-transform duration-200", isOpen && "rotate-90")} aria-hidden />
              </button>
            ) : (
              <div className="mx-auto mb-1 h-px w-6 bg-sidebar-border" aria-hidden />
            )}
            <div id={id} className={cn("grid transition-[grid-template-rows] duration-200 ease-out", isOpen ? "grid-rows-[1fr]" : "grid-rows-[0fr]")}>
              <div className={cn("flex min-h-0 flex-col gap-0.5 overflow-hidden", !collapsed && isOpen && "pt-0.5 pb-2")} inert={!isOpen || undefined}>
                {g.items.map((item) => (
                  <NavLink
                    key={item.href}
                    item={item}
                    active={isActive(pathname, item.href)}
                    collapsed={collapsed}
                    onNavigate={onNavigate}
                  />
                ))}
              </div>
            </div>
          </div>
        )
      })}
    </nav>
  )
}

export function OrgIdentity({ collapsed }: { collapsed: boolean }) {
  const { me, can } = useAuth()
  if (collapsed) return null
  if (me.organization_name) {
    return <p className="truncate text-xs text-muted-foreground" title={me.organization_name}>{me.organization_name}</p>
  }
  return can("settings.manage") ? (
    <Link href="/admin/settings" className="text-xs text-subtle underline-offset-2 hover:text-foreground hover:underline">
      Set organisation name
    </Link>
  ) : (
    <p className="text-xs text-subtle">Organisation not named</p>
  )
}

export function Sidebar({ collapsed, onToggle }: { collapsed: boolean; onToggle: () => void }) {
  return (
    <aside
      className={cn(
        "sticky top-0 hidden h-svh shrink-0 flex-col bg-sidebar lg:flex",
        collapsed ? "w-14" : "w-62",
      )}
    >
      <div className={cn("flex h-14 shrink-0 flex-col justify-center border-b border-sidebar-border", collapsed ? "items-center px-0" : "px-4")}>
        <Link href="/dashboard" aria-label="VEXORA dashboard" className="block">
          <Logo variant={collapsed ? "mark" : "full"} className={collapsed ? "h-6" : "h-5"} />
        </Link>
        <OrgIdentity collapsed={collapsed} />
      </div>
      <div className="no-scrollbar min-h-0 flex-1 overflow-y-auto">
        <SidebarNav collapsed={collapsed} />
      </div>
      <div className="shrink-0 border-t border-sidebar-border p-2">
        <button
          type="button"
          onClick={onToggle}
          aria-label={collapsed ? "Expand sidebar" : "Collapse sidebar"}
          className={cn(
            "flex h-8 w-full items-center gap-2 rounded-md px-2.5 text-xs text-muted-foreground hover:bg-sidebar-accent hover:text-foreground",
            collapsed && "justify-center px-0",
          )}
        >
          {collapsed ? <ChevronsRight className="size-4" /> : <><ChevronsLeft className="size-4" /> Collapse</>}
        </button>
      </div>
    </aside>
  )
}
