"use client"

import { usePathname, useRouter, useSearchParams } from "next/navigation"
import { Bot, Boxes, Store, Users } from "lucide-react"

import { EmbeddedHeader, PageHeader } from "@/components/layout/page-header"
import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs"
import { useAuth } from "@/lib/auth"

import { AgentsView } from "../agents/agents-view"
import { HubView } from "../hub/hub-view"
import { MarketplaceView } from "../marketplace/marketplace-view"
import { SkillsView } from "../skills/skills-view"

const TABS = [
  { key: "hub", label: "Agent Hub", icon: Users, anyOf: ["ai.settings"], view: HubView },
  { key: "workforce", label: "Agent Workforce", icon: Bot, anyOf: ["ai.read"], view: AgentsView },
  { key: "skills", label: "AI Skills", icon: Boxes, anyOf: ["skills.read"], view: SkillsView },
  { key: "marketplace", label: "Skill Marketplace", icon: Store, anyOf: ["skills.read"], view: MarketplaceView },
] as const

/** One place for the AI team: copilot agents, automation agents, skills and the marketplace. */
export function AISettingsView() {
  const { can } = useAuth()
  const router = useRouter()
  const pathname = usePathname()
  const params = useSearchParams()
  // AI configuration is for Super Admin, Administrator and Security Engineer (ai.settings).
  const tabs = can("ai.settings") ? TABS.filter((t) => t.anyOf.some((p) => can(p))) : []
  const tab = tabs.find((t) => t.key === params.get("tab"))?.key ?? tabs[0]?.key
  const go = (key: string) => {
    const q = new URLSearchParams({ tab: key })
    router.replace(`${pathname}?${q}`, { scroll: false })
  }
  if (!tab) return <PageHeader title="AI Settings" description="AI settings are available to Super Admin, Administrator and Security Engineer." />
  return (
    <>
      <PageHeader title="AI Settings"
        description="The AI team behind VEXORA: the copilot agents and their knowledge, the automation agents, the skills they apply and the marketplace to add more." />
      <Tabs value={tab} onValueChange={(v) => go(String(v))}>
        <div className="mb-5 border-b">
          <TabsList variant="line" className="h-10" data-testid="ai-settings-tabs">
            {tabs.map((t) => <TabsTrigger key={t.key} value={t.key} className="px-3"><t.icon className="size-3.5" />{t.label}</TabsTrigger>)}
          </TabsList>
        </div>
        <EmbeddedHeader.Provider value>
          {tabs.map((t) => (
            <TabsContent key={t.key} value={t.key}>{tab === t.key && <t.view />}</TabsContent>
          ))}
        </EmbeddedHeader.Provider>
      </Tabs>
    </>
  )
}
