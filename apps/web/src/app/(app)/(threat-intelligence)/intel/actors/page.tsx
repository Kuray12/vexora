import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { ActorsView } from "./actors-view"

export const metadata: Metadata = { title: "Threat Actors" }

export default function Page() {
  return <Suspense fallback={<LoadingState />}><ActorsView /></Suspense>
}
