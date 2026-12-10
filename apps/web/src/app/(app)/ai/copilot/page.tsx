import type { Metadata } from "next"
import { Suspense } from "react"

import { CopilotView } from "./copilot-view"

export const metadata: Metadata = { title: "AI Copilot" }

export default function Page() {
  return (
    <Suspense>
      <CopilotView />
    </Suspense>
  )
}
