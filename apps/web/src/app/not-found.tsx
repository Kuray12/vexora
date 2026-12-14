import Link from "next/link"

import { Logo } from "@/components/brand/logo"

export default function NotFound() {
  return (
    <div className="flex min-h-svh flex-col items-center justify-center gap-4 px-6 text-center">
      <Logo className="h-6" />
      <h1 className="text-lg font-semibold">Page not found</h1>
      <p className="text-sm text-muted-foreground">The page you requested does not exist.</p>
      <Link href="/dashboard" className="text-sm text-primary hover:underline">Go to dashboard</Link>
    </div>
  )
}
