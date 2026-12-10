import { redirect } from "next/navigation"

// Moved into AI Settings.
export default async function Page({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const q = new URLSearchParams({ tab: "marketplace" })
  for (const [k, v] of Object.entries(await searchParams)) if (typeof v === "string" && k !== "tab") q.set(k, v)
  redirect(`/ai/settings?${q}`)
}
