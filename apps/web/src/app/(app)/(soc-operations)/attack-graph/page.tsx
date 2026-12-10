import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { AttackGraphView } from "./attack-graph-view"

export const metadata: Metadata = { title: "Attack Graph" }

export default function Page() {
  return <Suspense fallback={<LoadingState />}><AttackGraphView /></Suspense>
}
