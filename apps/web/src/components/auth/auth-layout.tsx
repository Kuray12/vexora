import type { ReactNode } from "react"
import { ShieldCheck, UserCheck, Waypoints } from "lucide-react"

import { CyberBackdrop } from "@/components/auth/cyber-backdrop"

const CAPABILITIES = [
  { icon: ShieldCheck, title: "Evidence-first triage" },
  { icon: Waypoints, title: "Correlated investigations" },
  { icon: UserCheck, title: "Human-approved response" },
] as const

/**
 * Centred layout used by sign-in and forced account steps. The page is always dark (the
 * `dark` class scopes the dark tokens to this subtree), whatever theme the user picked.
 */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="dark relative flex min-h-svh flex-col overflow-hidden bg-[#05070d] text-foreground">
      <CyberBackdrop />

      <main className="relative flex flex-1 flex-col items-center justify-center px-4 py-8">
        <div
          className="relative w-full max-w-[400px] rounded-xl border border-white/10 bg-[#0a0f1a]/90 p-7 shadow-2xl shadow-black/50 backdrop-blur sm:p-8"
          data-testid="auth-card"
        >
          {/* single accent: a light line on the top edge */}
          <span aria-hidden className="absolute inset-x-8 -top-px h-px bg-gradient-to-r from-transparent via-cyan-400 to-transparent" />
          <div className="mb-5 flex items-center justify-center gap-4" data-testid="auth-logos">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/brand/vexora-logo-dark.png"
              alt="VEXORA"
              width={365}
              height={94}
              className="h-7 w-auto"
              draggable={false}
            />
            <span aria-hidden className="h-9 w-px bg-white/15" />
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img
              src="/brand/clarus-logo.png"
              alt="Clarus IT"
              width={241}
              height={119}
              className="h-12 w-auto"
              draggable={false}
            />
          </div>
          {children}
        </div>

        <ul className="mt-8 flex flex-wrap justify-center gap-x-6 gap-y-2 text-xs text-slate-500">
          {CAPABILITIES.map(({ icon: Icon, title }) => (
            <li key={title} className="inline-flex items-center gap-1.5">
              <Icon className="size-3.5 text-cyan-400/80" aria-hidden />
              {title}
            </li>
          ))}
        </ul>
      </main>

      <footer className="relative px-6 pb-6 text-center text-[11px] text-slate-500">
        Powered by{" "}
        <a
          href="https://clarus-it.co.id/"
          target="_blank"
          rel="noopener noreferrer"
          className="font-medium text-slate-300 underline-offset-2 hover:text-white hover:underline"
        >
          Clarus-IT
        </a>
      </footer>
    </div>
  )
}
