import type { Metadata } from "next"

import { PlannedModuleView } from "./planned-module-view"

export const metadata: Metadata = { title: "Module status" }

export default function Page() {
  return <PlannedModuleView />
}
