import type { Metadata } from "next"

import { NewsView } from "./news-view"

export const metadata: Metadata = { title: "Cyber News" }

export default function Page() {
  return <NewsView />
}
