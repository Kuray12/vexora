import { redirect } from "next/navigation"

// Moved into Autonomous Operations.
export default function Page() {
  redirect("/ai/operations?tab=tasks")
}
