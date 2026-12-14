import type { Metadata } from "next"

import { ConnectorDetailView } from "./connector-detail-view"

export const metadata: Metadata = { title: "Connector" }

export default function Page() {
  return <ConnectorDetailView />
}
