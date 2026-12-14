"use client"

import { useParams } from "next/navigation"
import { Lock } from "lucide-react"

import { PageHeader } from "@/components/layout/page-header"
import { Badge } from "@/components/ui/badge"
import { Panel } from "@/components/ui/panel"
import { UnavailableState } from "@/components/ui/states"
import { useAuth } from "@/lib/auth"
import { findNavItem } from "@/lib/navigation"

/**
 * Landing page for modules that are planned but not implemented. It states
 * the delivering phase and prerequisites, and never shows sample data.
 */
export function PlannedModuleView() {
  const params = useParams<{ slug: string[] }>()
  const path = `/${(params.slug ?? []).join("/")}`
  const hit = findNavItem(path)
  const { can } = useAuth()

  if (!hit || hit.item.status !== "planned") {
    return (
      <div className="py-16">
        <UnavailableState title="Page not found" reason={`There is no page at ${path}.`} />
      </div>
    )
  }
  const { item, group } = hit
  if (!can(...item.anyOf)) {
    return (
      <div className="py-16 text-center">
        <Lock className="mx-auto size-5 text-muted-foreground" />
        <p className="mt-2 text-sm font-medium">Access denied</p>
        <p className="mt-1 text-xs text-muted-foreground">This module requires one of: {item.anyOf.join(", ")}</p>
      </div>
    )
  }
  return (
    <>
      <PageHeader title={item.label} description={group.label} meta={<Badge variant="planned">Not yet available · Phase {item.phase}</Badge>} />
      <Panel bodyClassName="p-0">
        <UnavailableState
          title={`${item.label} is not implemented in this release`}
          reason={item.summary}
          phase={item.phase}
          prerequisites={item.prerequisites}
          className="py-16"
        />
      </Panel>
      <p className="mt-3 text-[11px] text-subtle">
        Access to this module will be governed by: <span className="font-mono">{item.anyOf.join(" | ")}</span>
      </p>
    </>
  )
}
