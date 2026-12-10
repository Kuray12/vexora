import type { Metadata } from "next"

import { ResetFlow } from "./reset-flow"

export const metadata: Metadata = { title: "Reset password" }

export default function ResetPasswordPage() {
  return <ResetFlow />
}
