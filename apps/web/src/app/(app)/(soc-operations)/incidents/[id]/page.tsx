import type { Metadata } from "next"

import { IncidentDetailView } from "./incident-detail-view"

export const metadata: Metadata = { title: "Incident" }

export default function Page() {
  return <IncidentDetailView />
}
