import type { Metadata } from "next"

import { InvestigationDetailView } from "./investigation-detail-view"

export const metadata: Metadata = { title: "Investigation" }

export default function Page() {
  return <InvestigationDetailView />
}
