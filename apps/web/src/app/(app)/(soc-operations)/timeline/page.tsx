import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { TimelineView } from "./timeline-view"

export const metadata: Metadata = { title: "Event Timeline" }

export default function Page() {
  return <Suspense fallback={<LoadingState />}><TimelineView /></Suspense>
}
