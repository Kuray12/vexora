"use client"

import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { CalendarClock, Zap } from "lucide-react"

import { EmbeddedHeader, PageHeader } from "@/components/layout/page-header"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"

import { TasksView } from "../tasks/tasks-view"
import { OperationsView } from "./operations-view"

const TABS = [
  { key: "operations", label: "Autonomous Operations", icon: CalendarClock, view: OperationsView },
  { key: "tasks", label: "Scheduled AI Tasks", icon: Zap, view: TasksView },
] as const

/** Everything the AI runs on its own: scheduled orchestrations and scheduled agent questions. */
export function OperationsTabs() {
  const router = useRouter()
  const pathname = usePathname()
  const params = useSearchParams()
  const tab = TABS.find((t) => t.key === params.get("tab"))?.key ?? "operations"
  return (
    <>
      <PageHeader title="Autonomous Operations"
        description="Work the AI does on a schedule: orchestrated operations (hunts, sweeps, reports) and recurring questions to the SOC agents with notifications." />
      <Tabs value={tab} onValueChange={(v) => router.replace(`${pathname}?tab=${String(v)}`, { scroll: false })}>
        <div className="mb-5 border-b">
          <TabsList variant="line" className="h-10" data-testid="operations-tabs">
            {TABS.map((t) => <TabsTrigger key={t.key} value={t.key} className="px-3"><t.icon className="size-3.5" />{t.label}</TabsTrigger>)}
          </TabsList>
        </div>
        <EmbeddedHeader.Provider value>
          {TABS.map((t) => <TabsContent key={t.key} value={t.key}>{tab === t.key && <t.view />}</TabsContent>)}
        </EmbeddedHeader.Provider>
      </Tabs>
    </>
  )
}
