import { redirect } from "next/navigation"

// The knowledge base lives in AI Settings → Agent Hub (per agent, plus the shared library).
export default function Page() {
  redirect("/ai/settings?tab=hub&knowledge=library")
}
