"use client"

import * as React from "react"
import { ChevronDown, ChevronUp } from "lucide-react"

import { cn } from "@/lib/utils"

const BASE =
  "h-8 w-full min-w-0 rounded-lg border border-input bg-transparent px-2.5 py-1 text-base transition-colors outline-none file:inline-flex file:h-6 file:border-0 file:bg-transparent file:text-sm file:font-medium file:text-foreground placeholder:text-muted-foreground focus-visible:border-ring focus-visible:ring-3 focus-visible:ring-ring/50 disabled:pointer-events-none disabled:cursor-not-allowed disabled:bg-input/50 disabled:opacity-50 aria-invalid:border-destructive aria-invalid:ring-3 aria-invalid:ring-destructive/20 md:text-sm dark:bg-input/30 dark:disabled:bg-input/80 dark:aria-invalid:border-destructive/50 dark:aria-invalid:ring-destructive/40"

// layout classes belong on the wrapper of a number input, everything else on the input
const LAYOUT = /^(?:[a-z0-9]+:)*(?:w-|min-w-|max-w-|flex-|basis-|self-|grow|shrink|col-span|order-|m[trblxy]?-|-m[trblxy]?-)/

function Input({ className, type, ...props }: React.ComponentProps<"input">) {
  if (type === "number") return <NumberInput className={className} {...props} />
  return <input type={type} data-slot="input" className={cn(BASE, className)} {...props} />
}

/** Number input with a stepper that matches the design system (the native spinner is hidden). */
function NumberInput({ className, ref, ...props }: Omit<React.ComponentProps<"input">, "type">) {
  const inner = React.useRef<HTMLInputElement | null>(null)
  const setRef = (el: HTMLInputElement | null) => {
    inner.current = el
    if (typeof ref === "function") ref(el)
    else if (ref) ref.current = el
  }
  const tokens = (className ?? "").split(/\s+/).filter(Boolean)
  const layout = tokens.filter((t) => LAYOUT.test(t)).join(" ")
  const rest = tokens.filter((t) => !LAYOUT.test(t)).join(" ")

  function step(dir: 1 | -1) {
    const el = inner.current
    if (!el || el.disabled || el.readOnly) return
    if (dir > 0) el.stepUp()
    else el.stepDown()
    el.dispatchEvent(new Event("input", { bubbles: true })) // lets React's onChange see it
    el.focus()
  }

  return (
    <div className={cn("group/num relative w-full min-w-0", layout)} data-slot="number-input">
      <input
        ref={setRef}
        type="number"
        data-slot="input"
        className={cn(BASE, "pr-7 tabular-nums [appearance:textfield] [&::-webkit-inner-spin-button]:appearance-none [&::-webkit-outer-spin-button]:appearance-none", rest, "w-full")}
        {...props}
      />
      <div
        className={cn(
          "absolute inset-y-px right-px flex w-6 flex-col overflow-hidden rounded-r-[7px] border-l border-input",
          "opacity-70 transition-opacity group-focus-within/num:opacity-100 group-hover/num:opacity-100",
          props.disabled && "pointer-events-none opacity-40",
        )}
      >
        <button type="button" tabIndex={-1} aria-label="Increase" onClick={() => step(1)}
          className="flex flex-1 items-center justify-center text-muted-foreground hover:bg-muted hover:text-foreground active:bg-accent">
          <ChevronUp className="size-3" strokeWidth={2.5} aria-hidden />
        </button>
        <span aria-hidden className="h-px bg-input" />
        <button type="button" tabIndex={-1} aria-label="Decrease" onClick={() => step(-1)}
          className="flex flex-1 items-center justify-center text-muted-foreground hover:bg-muted hover:text-foreground active:bg-accent">
          <ChevronDown className="size-3" strokeWidth={2.5} aria-hidden />
        </button>
      </div>
    </div>
  )
}

export { Input }
