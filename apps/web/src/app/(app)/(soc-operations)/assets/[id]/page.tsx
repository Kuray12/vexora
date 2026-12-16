import type { Metadata } from "next"

import { AssetDetailView } from "./asset-detail-view"

export const metadata: Metadata = { title: "Asset" }

export default function Page() {
  return <AssetDetailView />
}
