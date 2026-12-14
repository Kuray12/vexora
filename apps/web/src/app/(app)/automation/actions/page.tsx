import type { Metadata } from "next"

import { ActionsView } from "@/components/automation/response/actions-view"

export const metadata: Metadata = { title: "Response Actions" }

export default function Page() {
  return <ActionsView />
}
