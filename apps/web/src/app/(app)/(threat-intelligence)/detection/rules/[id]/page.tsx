import type { Metadata } from "next"

import { RuleEditor } from "./rule-editor"

export const metadata: Metadata = { title: "Detection rule" }

export default async function Page({ params }: { params: Promise<{ id: string }> }) {
  const { id } = await params
  return <RuleEditor id={id} />
}
