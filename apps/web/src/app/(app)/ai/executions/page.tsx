import type { Metadata } from "next"

import { ExecutionsView } from "./executions-view"

export const metadata: Metadata = { title: "Execution History" }

export default function Page() {
  return <ExecutionsView />
}
