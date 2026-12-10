import type { Metadata } from "next"

import { ConnectorCatalog } from "@/components/integrations/connector-catalog"

export const metadata: Metadata = { title: "Threat Intelligence Sources" }

export default function Page() {
  return <ConnectorCatalog kind="threat_intel" />
}