import type { Metadata } from "next"

import { SystemView } from "./system-view"

export const metadata: Metadata = { title: "System & Updates" }

export default function Page() {
  return <SystemView />
}
