import type { Metadata } from "next"

import { HuntingView } from "./hunting-view"

export const metadata: Metadata = { title: "Threat Hunting" }

export default function Page() {
  return <HuntingView />
}
