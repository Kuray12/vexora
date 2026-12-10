"use client"

import { useRouter } from "next/navigation"
import { Search } from "lucide-react"
import { useEffect, useState } from "react"

import {
  CommandDialog,
  CommandEmpty,
  CommandGroup,
  CommandInput,
  CommandItem,
  CommandList,
} from "@/components/ui/command"
import { useAuth } from "@/lib/auth"
import { visibleNavigation } from "@/lib/navigation"

/**
 * Jumps between the pages the user can access. Security data is searched on its
 * own pages (alerts, hunting); the label says exactly what this box does.
 */
export function PageSearch() {
  const [open, setOpen] = useState(false)
  const router = useRouter()
  const { permissions } = useAuth()
  const groups = visibleNavigation(permissions)

  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() === "k" && (e.metaKey || e.ctrlKey)) {
        e.preventDefault()
        setOpen((o) => !o)
      }
    }
    window.addEventListener("keydown", onKey)
    return () => window.removeEventListener("keydown", onKey)
  }, [])

  return (
    <>
      <button
        type="button"
        onClick={() => setOpen(true)}
        className="flex h-8 w-full max-w-72 items-center gap-2 rounded-md border bg-muted/60 px-2.5 text-xs text-muted-foreground transition-colors hover:border-border-strong hover:text-foreground"
      >
        <Search className="size-3.5" aria-hidden />
        <span className="truncate">Jump to page…</span>
        <kbd className="ml-auto hidden rounded border bg-background px-1.5 font-mono text-[10px] sm:inline">Ctrl K</kbd>
      </button>
      <CommandDialog open={open} onOpenChange={setOpen} title="Jump to page" description="Search the pages you can access">
        <CommandInput placeholder="Search pages…" />
        <CommandList>
          <CommandEmpty>No matching page.</CommandEmpty>
          {groups.map((g) => (
            <CommandGroup key={g.label} heading={g.label}>
              {g.items.map((item) => (
                <CommandItem
                  key={item.href}
                  value={`${g.label} ${item.label}`}
                  onSelect={() => {
                    setOpen(false)
                    router.push(item.href)
                  }}
                >
                  <item.icon className="size-4" aria-hidden />
                  <span>{item.label}</span>
                  {item.status === "planned" && (
                    <span className="ml-auto text-[10px] uppercase tracking-wide text-subtle">Planned · P{item.phase}</span>
                  )}
                </CommandItem>
              ))}
            </CommandGroup>
          ))}
          <CommandGroup heading="Account">
            <CommandItem value="Account settings password mfa sessions" onSelect={() => { setOpen(false); router.push("/account") }}>
              <span>Account &amp; security</span>
            </CommandItem>
          </CommandGroup>
        </CommandList>
      </CommandDialog>
    </>
  )
}
