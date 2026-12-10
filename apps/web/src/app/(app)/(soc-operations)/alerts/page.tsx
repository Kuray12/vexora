import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { AlertsView } from "./alerts-view"

export const metadata: Metadata = { title: "Alerts" }

export default function Page() {
  return (
    <Suspense fallback={<LoadingState />}>
      <AlertsView />
    </Suspense>
  )
}
