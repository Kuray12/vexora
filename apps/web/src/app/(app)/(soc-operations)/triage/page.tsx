import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { TriageView } from "./triage-view"

export const metadata: Metadata = { title: "Auto Triage" }

export default function Page() {
  return (
    <Suspense fallback={<LoadingState />}>
      <TriageView />
    </Suspense>
  )
}
