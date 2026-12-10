import type { Metadata } from "next"

import { RunDetailView } from "./run-detail-view"

export const metadata: Metadata = { title: "Orchestration run" }

export default function Page() {
  return <RunDetailView />
}
