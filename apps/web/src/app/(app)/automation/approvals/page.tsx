import type { Metadata } from "next"

import { ApprovalsView } from "@/components/automation/response/actions-view"

export const metadata: Metadata = { title: "Approvals" }

export default function Page() {
  return <ApprovalsView />
}
