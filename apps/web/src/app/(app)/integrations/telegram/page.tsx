import { redirect } from "next/navigation"

// The Telegram bot is part of Integrations → Notifications.
export default function Page() {
  redirect("/integrations/notifications?tab=telegram")
}
