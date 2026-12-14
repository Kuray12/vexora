import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { BrandView } from "./brand-view"

export const metadata: Metadata = { title: "Brand Monitoring" }

export default function Page() {
  return (
    <Suspense fallback={<LoadingState />}>
      <BrandView />
    </Suspense>
  )
}
