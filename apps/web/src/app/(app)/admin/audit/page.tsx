import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { AuditView } from "./audit-view"

export const metadata: Metadata = { title: "Audit Logs" }

export default function Page() {
  return (
    <Suspense fallback={<LoadingState />}>
      <AuditView />
    </Suspense>
  )
}
