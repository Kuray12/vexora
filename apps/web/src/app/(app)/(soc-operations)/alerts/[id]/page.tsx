import type { Metadata } from "next"

import { AlertDetailView } from "./alert-detail-view"

export const metadata: Metadata = { title: "Alert" }

export default function Page() {
  return <AlertDetailView />
}
