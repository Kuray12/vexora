import type { Metadata } from "next"

import { PlaybooksView } from "@/components/automation/response/playbooks-view"

export const metadata: Metadata = { title: "Playbooks" }

export default function Page() {
  return <PlaybooksView />
}
