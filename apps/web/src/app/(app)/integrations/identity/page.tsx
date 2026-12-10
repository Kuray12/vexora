import type { Metadata } from "next"

import { ConnectorCatalog } from "@/components/integrations/connector-catalog"

export const metadata: Metadata = { title: "Identity" }

export default function Page() {
  return <ConnectorCatalog kind="identity" />
}
