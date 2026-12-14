import type { Metadata } from "next"

import { SsoView } from "./sso-view"

export const metadata: Metadata = { title: "Single Sign-On" }

export default function Page() {
  return <SsoView />
}
