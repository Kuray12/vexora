/* eslint-disable @next/next/no-img-element -- static brand raster, no optimisation needed */
import { cn } from "@/lib/utils"

/**
 * Supplied VEXORA artwork (extracted by brand/extract_logo.py, not redrawn).
 * Both theme variants are rendered and toggled with CSS so there is no
 * hydration flicker between server and client theme.
 */
export function Logo({
  variant = "full",
  className,
}: {
  variant?: "full" | "mark"
  className?: string
}) {
  const dark = variant === "full" ? "/brand/vexora-logo-dark.png" : "/brand/vexora-mark.png"
  const light = variant === "full" ? "/brand/vexora-logo-light.png" : "/brand/vexora-mark-light.png"
  return (
    <span className={cn("inline-flex items-center", className)}>
      <img src={dark} alt="VEXORA" className="hidden h-full w-auto dark:block" draggable={false} />
      <img src={light} alt="VEXORA" className="block h-full w-auto dark:hidden" draggable={false} />
    </span>
  )
}
