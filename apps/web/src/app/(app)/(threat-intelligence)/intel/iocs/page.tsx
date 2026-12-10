import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { IocsView } from "./iocs-view"

export const metadata: Metadata = { title: "IOC Intelligence" }

export default function Page() {
  return <Suspense fallback={<LoadingState />}><IocsView /></Suspense>
}
