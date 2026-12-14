import type { Metadata } from "next"

import { RoleDetailView } from "./role-detail-view"

export const metadata: Metadata = { title: "Role" }

export default function Page() {
  return <RoleDetailView />
}
