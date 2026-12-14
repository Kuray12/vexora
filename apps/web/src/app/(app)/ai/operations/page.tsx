import type { Metadata } from "next"
import { Suspense } from "react"

import { OperationsTabs } from "./operations-tabs"

export const metadata: Metadata = { title: "Autonomous Operations" }

export default function Page() {
  return (
    <Suspense>
      <OperationsTabs />
    </Suspense>
  )
}
