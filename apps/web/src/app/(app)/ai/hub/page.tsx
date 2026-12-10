import { redirect } from "next/navigation"

// Moved into AI Settings (the ?knowledge= deep link is kept).
export default async function Page({ searchParams }: { searchParams: Promise<Record<string, string | string[] | undefined>> }) {
  const q = new URLSearchParams({ tab: "hub" })
  for (const [k, v] of Object.entries(await searchParams)) if (typeof v === "string" && k !== "tab") q.set(k, v)
  redirect(`/ai/settings?${q}`)
}
