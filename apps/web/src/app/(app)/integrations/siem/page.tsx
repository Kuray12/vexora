import type { Metadata } from "next"

import { ConnectorsView } from "./connectors-view"

export const metadata: Metadata = { title: "SIEM Connectors" }

export default function Page() {
  return <ConnectorsView />
}
