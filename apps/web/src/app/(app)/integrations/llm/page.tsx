import type { Metadata } from "next"
import { Suspense } from "react"

import { LlmProvidersView } from "./llm-providers-view"

export const metadata: Metadata = { title: "LLM Providers" }

export default function Page() {
  return (
    <Suspense>
      <LlmProvidersView />
    </Suspense>
  )
}
