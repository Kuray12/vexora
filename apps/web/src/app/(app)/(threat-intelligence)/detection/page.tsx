import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { DetectionView } from "./detection-view"

export const metadata: Metadata = { title: "Detection Engineering" }

export default function Page() {
  return <Suspense fallback={<LoadingState />}><DetectionView /></Suspense>
}
