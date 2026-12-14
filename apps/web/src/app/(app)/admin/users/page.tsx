import type { Metadata } from "next"
import { Suspense } from "react"

import { LoadingState } from "@/components/ui/states"

import { UsersView } from "./users-view"

export const metadata: Metadata = { title: "Users" }

export default function Page() {
  return (
    <Suspense fallback={<LoadingState />}>
      <UsersView />
    </Suspense>
  )
}
