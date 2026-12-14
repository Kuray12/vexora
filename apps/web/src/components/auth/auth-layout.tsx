import type { ReactNode } from "react"

import { Logo } from "@/components/brand/logo"

const CAPABILITIES = [
  ["Evidence-first triage", "Every AI assessment references the events that support it."],
  ["Correlated investigations", "Entities, attack graph and timeline reconstructed from real telemetry."],
  ["Human-approved response", "Disruptive actions run only after an authorised approval."],
] as const

/**
 * Split layout used by sign-in and forced account steps. The left panel states
 * what the platform does: no statistics, no testimonials.
 */
export function AuthLayout({ children }: { children: ReactNode }) {
  return (
    <div className="grid min-h-svh lg:grid-cols-[minmax(0,1fr)_minmax(0,560px)]">
      <aside className="relative hidden overflow-hidden border-r bg-[#060a13] lg:flex lg:flex-col lg:justify-between">
        {/* Subtle grid: structural, not decorative imagery. */}
        <div
          aria-hidden
          className="pointer-events-none absolute inset-0 opacity-[0.35]"
          style={{
            backgroundImage:
              "linear-gradient(to right, rgba(56,89,140,0.18) 1px, transparent 1px), linear-gradient(to bottom, rgba(56,89,140,0.18) 1px, transparent 1px)",
            backgroundSize: "48px 48px",
            maskImage: "radial-gradient(ellipse at 30% 40%, black 20%, transparent 75%)",
          }}
        />
        <div className="relative px-12 pt-12">
          {/* The left panel is always dark, so always use the dark-surface artwork. */}
          {/* eslint-disable-next-line @next/next/no-img-element */}
          <img src="/brand/vexora-logo-dark.png" alt="VEXORA" className="h-8 w-auto" draggable={false} />
        </div>
        <div className="relative max-w-xl px-12">
          <p className="text-[11px] font-semibold uppercase tracking-[0.14em] text-sky-300/80">AI-CARES CIT</p>
          <h1 className="mt-3 text-3xl font-semibold leading-tight tracking-tight text-white">
            Intelligence Without Boundaries.
          </h1>
          <p className="mt-4 text-sm leading-relaxed text-slate-400">
            An AI SOC Analyst L1 that works on top of your existing SIEM: it triages alerts,
            correlates events and prepares evidence-backed investigations for your analysts.
          </p>
          <dl className="mt-10 space-y-5">
            {CAPABILITIES.map(([title, body]) => (
              <div key={title} className="border-l border-slate-700/80 pl-4">
                <dt className="text-sm font-medium text-slate-200">{title}</dt>
                <dd className="mt-0.5 text-xs leading-relaxed text-slate-500">{body}</dd>
              </div>
            ))}
          </dl>
        </div>
        <div className="relative px-12 pb-10 text-[11px] text-slate-600">
          Access is restricted to authorised personnel. Activity is recorded in the audit log.
        </div>
      </aside>
      <main className="relative flex flex-col overflow-hidden bg-background">
        {/* soft brand wash + fine dot grid so the form does not float on a flat grey */}
        <div aria-hidden className="pointer-events-none absolute inset-0 bg-[radial-gradient(ellipse_80%_55%_at_50%_0%,color-mix(in_oklab,var(--primary)_12%,transparent),transparent_70%)]" />
        <div aria-hidden className="pointer-events-none absolute inset-0 opacity-60 [background-image:radial-gradient(color-mix(in_oklab,var(--foreground)_9%,transparent)_1px,transparent_1px)] [background-size:22px_22px] [mask-image:radial-gradient(ellipse_at_center,black_35%,transparent_75%)]" />
        <div className="relative flex h-16 items-center px-6 lg:hidden">
          <Logo className="h-6" />
        </div>
        <div className="relative flex flex-1 items-center justify-center px-6 py-10 sm:px-12">
          <div className="w-full max-w-[400px] rounded-2xl border bg-card p-7 shadow-[0_1px_2px_rgb(15_23_42/0.04),0_12px_32px_-8px_rgb(15_23_42/0.12)] sm:p-8 dark:shadow-none" data-testid="auth-card">
            {/* eslint-disable-next-line @next/next/no-img-element */}
            <img src="/brand/clarus-logo.png" alt="Clarus IT" width={241} height={119} className="mx-auto mb-5 h-12 w-auto" draggable={false} />
            {children}
          </div>
        </div>
        <footer className="relative px-6 pb-6 text-center text-[11px] text-subtle sm:px-12">
          Powered by <a href="https://clarus-it.co.id/" target="_blank" rel="noopener noreferrer" className="font-medium text-muted-foreground underline-offset-2 hover:text-foreground hover:underline">Clarus-IT</a>
        </footer>
      </main>
    </div>
  )
}
