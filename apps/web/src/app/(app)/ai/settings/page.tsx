import type { Metadata } from "next"
import { Suspense } from "react"

import { AISettingsView } from "./settings-view"

export const metadata: Metadata = { title: "AI Settings" }

export default function Page() {
  return (
    <Suspense>
      <AISettingsView />
    </Suspense>
  )
}
