"use client"

import { useSyncExternalStore, type ReactNode } from "react"

import { QuickCopilot } from "@/components/ai-intelligence/copilot/quick-copilot"
import { Sidebar } from "@/components/layout/sidebar"
import { Topbar } from "@/components/layout/topbar"

const STORAGE_KEY = "vexora.sidebar.collapsed"
const EVENT = "vexora:sidebar"

// Per-browser UI preference kept in localStorage (may be unavailable: private
// mode, blocked storage), exposed as an external store.
let memory = false // fallback when storage is unavailable

function readCollapsed(): boolean {
  try {
    const v = window.localStorage.getItem(STORAGE_KEY)
    return v === null ? memory : v === "1"
  } catch {
    return memory
  }
}

function subscribe(onChange: () => void) {
  window.addEventListener(EVENT, onChange)
  window.addEventListener("storage", onChange)
  return () => {
    window.removeEventListener(EVENT, onChange)
    window.removeEventListener("storage", onChange)
  }
}

function setCollapsed(value: boolean) {
  memory = value
  try {
    window.localStorage.setItem(STORAGE_KEY, value ? "1" : "0")
  } catch {
    // ignore: preference simply will not persist
  }
  window.dispatchEvent(new Event(EVENT))
}

export function AppShell({ children }: { children: ReactNode }) {
  const collapsed = useSyncExternalStore(subscribe, readCollapsed, () => false)
  return (
    <div className="flex min-h-svh">
      <Sidebar collapsed={collapsed} onToggle={() => setCollapsed(!collapsed)} />
      <div className="flex min-w-0 flex-1 flex-col">
        <Topbar />
        <main id="main" className="mx-auto w-full max-w-[1600px] flex-1 px-4 py-6 lg:px-6">
          {children}
        </main>
        <PlatformFooter />
      </div>
      <QuickCopilot />
    </div>
  )
}

export function PlatformFooter({ className }: { className?: string }) {
  return (
    <footer
      className={`flex shrink-0 items-center justify-center border-t px-4 py-3 text-center text-[11px] text-subtle lg:px-6 ${className ?? ""}`}
    >
      <span>
        VEXORA AI-CARES CIT · Powered by <a href="https://clarus-it.co.id/" target="_blank" rel="noopener noreferrer" className="font-medium text-muted-foreground underline-offset-2 hover:text-foreground hover:underline">Clarus-IT</a>
      </span>
    </footer>
  )
}
