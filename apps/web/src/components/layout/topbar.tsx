"use client"

import Link from "next/link"
import { usePathname } from "next/navigation"
import { useTheme } from "next-themes"
import { Bell, ChevronRight, LogOut, Menu, Moon, Sun, UserRound } from "lucide-react"
import { useState } from "react"

import { PageSearch } from "@/components/layout/page-search"
import { OrgIdentity, SidebarNav } from "@/components/layout/sidebar"
import { Logo } from "@/components/brand/logo"
import { Button } from "@/components/ui/button"
import {
  DropdownMenu,
  DropdownMenuContent,
  DropdownMenuItem,
  DropdownMenuLabel,
  DropdownMenuSeparator,
  DropdownMenuTrigger,
} from "@/components/ui/dropdown-menu"
import { Popover, PopoverContent, PopoverTrigger } from "@/components/ui/popover"
import { Sheet, SheetContent, SheetTitle } from "@/components/ui/sheet"
import { useAuth } from "@/lib/auth"
import { initials } from "@/lib/format"
import { findNavItem } from "@/lib/navigation"

function Breadcrumbs() {
  const pathname = usePathname()
  const crumbs: { label: string; href?: string }[] = []
  if (pathname.startsWith("/account")) {
    crumbs.push({ label: "Account" })
  } else {
    const hit = findNavItem(pathname)
    if (hit) {
      crumbs.push({ label: hit.group.label })
      const deeper = pathname !== hit.item.href
      crumbs.push({ label: hit.item.label, href: deeper ? hit.item.href : undefined })
      if (deeper) crumbs.push({ label: "Details" })
    }
  }
  return (
    <nav aria-label="Breadcrumb" className="hidden min-w-0 items-center gap-1 text-xs text-muted-foreground md:flex">
      {crumbs.map((c, i) => (
        <span key={`${c.label}-${i}`} className="flex min-w-0 items-center gap-1">
          {i > 0 && <ChevronRight className="size-3 shrink-0 text-subtle" aria-hidden />}
          {c.href ? (
            <Link href={c.href} className="truncate hover:text-foreground">{c.label}</Link>
          ) : (
            <span className={i === crumbs.length - 1 ? "truncate text-foreground" : "truncate"}>{c.label}</span>
          )}
        </span>
      ))}
    </nav>
  )
}

function Notifications() {
  return (
    <Popover>
      <PopoverTrigger asChild>
        <Button variant="ghost" size="icon" aria-label="Notifications">
          <Bell className="size-4" />
        </Button>
      </PopoverTrigger>
      <PopoverContent align="end" className="w-80 p-0">
        <div className="border-b px-3 py-2 text-xs font-semibold">Notifications</div>
        <div className="px-3 py-6 text-center text-xs leading-relaxed text-muted-foreground">
          No notifications.
          <br />
          Alerts, cases and approvals have their own queues; notifications to Telegram, e-mail, Slack or Discord are set up under Integrations → Notifications.
        </div>
      </PopoverContent>
    </Popover>
  )
}

function ThemeToggle() {
  const { resolvedTheme, setTheme } = useTheme()
  const next = resolvedTheme === "dark" ? "light" : "dark"
  return (
    <Button variant="ghost" size="icon" aria-label={`Switch to ${next} theme`} onClick={() => setTheme(next)}>
      <Sun className="hidden size-4 dark:block" />
      <Moon className="size-4 dark:hidden" />
    </Button>
  )
}

function UserMenu() {
  const { me, logout } = useAuth()
  return (
    <DropdownMenu>
      <DropdownMenuTrigger asChild>
        <button
          type="button"
          aria-label="Account menu"
          className="flex size-8 items-center justify-center rounded-md border bg-muted text-[11px] font-semibold hover:border-border-strong"
        >
          {initials(me.user.full_name) || <UserRound className="size-4" />}
        </button>
      </DropdownMenuTrigger>
      <DropdownMenuContent align="end" className="w-64">
        <DropdownMenuLabel className="font-normal">
          <div className="truncate text-sm font-medium text-foreground">{me.user.full_name}</div>
          <div className="truncate text-xs text-muted-foreground">{me.user.email}</div>
          <div className="mt-1.5 flex flex-wrap gap-1">
            {me.user.roles.map((r) => (
              <span key={r.id} className="rounded-sm border px-1 py-px text-[10px] text-muted-foreground">{r.name}</span>
            ))}
          </div>
        </DropdownMenuLabel>
        <DropdownMenuSeparator />
        <DropdownMenuItem asChild>
          <Link href="/account"><UserRound className="size-4" /> Account &amp; security</Link>
        </DropdownMenuItem>
        <DropdownMenuItem onSelect={() => void logout()}>
          <LogOut className="size-4" /> Sign out
        </DropdownMenuItem>
      </DropdownMenuContent>
    </DropdownMenu>
  )
}

export function Topbar() {
  const [mobileOpen, setMobileOpen] = useState(false)
  return (
    <header className="sticky top-0 z-30 flex h-14 shrink-0 items-center gap-3 border-b bg-background/95 px-4 backdrop-blur supports-[backdrop-filter]:bg-background/80 lg:px-6">
      <Button variant="ghost" size="icon" className="lg:hidden" aria-label="Open navigation" onClick={() => setMobileOpen(true)}>
        <Menu className="size-4" />
      </Button>
      <Sheet open={mobileOpen} onOpenChange={setMobileOpen}>
        <SheetContent side="left" className="w-72 gap-0 bg-sidebar p-0">
          <SheetTitle className="sr-only">Navigation</SheetTitle>
          <div className="flex h-14 flex-col justify-center border-b border-sidebar-border px-4">
            <Logo className="h-5" />
            <OrgIdentity collapsed={false} />
          </div>
          <div className="overflow-y-auto">
            <SidebarNav onNavigate={() => setMobileOpen(false)} />
          </div>
        </SheetContent>
      </Sheet>
      <Breadcrumbs />
      <div className="ml-auto flex flex-1 items-center justify-end gap-1.5 md:flex-none">
        <PageSearch />
        <Notifications />
        <ThemeToggle />
        <UserMenu />
      </div>
    </header>
  )
}
