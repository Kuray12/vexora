import type { Metadata } from "next"

import { SettingsView } from "./settings-view"

export const metadata: Metadata = { title: "General Settings" }

export default function Page() {
  return <SettingsView />
}
