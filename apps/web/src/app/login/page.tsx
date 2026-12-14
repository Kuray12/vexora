import type { Metadata } from "next"

import { LoginFlow } from "./login-flow"

export const metadata: Metadata = { title: "Sign in" }

export default function LoginPage() {
  return <LoginFlow />
}
