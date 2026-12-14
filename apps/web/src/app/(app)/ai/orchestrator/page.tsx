import type { Metadata } from "next"

import { OrchestratorView } from "./orchestrator-view"

export const metadata: Metadata = { title: "AI SOC Orchestrator" }

export default function Page() {
  return <OrchestratorView />
}
