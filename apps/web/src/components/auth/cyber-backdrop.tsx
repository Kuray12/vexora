/**
 * Background for the sign-in pages: a fine network grid that fades out from the centre,
 * a few light pulses travelling along its lines (traffic on a network) and one soft
 * spotlight above the form. Pure CSS, no images; motion stops under
 * `prefers-reduced-motion`.
 */

const GRID = 48 // px, must match the grid in globals.css (.auth-grid)

// Grid lines carrying a pulse: [axis, line index from the centre, duration s, delay s].
const PULSES = [
  ["h", -5, 7, 0],
  ["h", 3, 9, -3],
  ["h", 7, 8, -6],
  ["v", -9, 8, -1],
  ["v", -2, 10, -5],
  ["v", 6, 7, -2],
  ["v", 11, 9, -7],
] as const

export function CyberBackdrop() {
  return (
    <div aria-hidden className="pointer-events-none absolute inset-0 overflow-hidden">
      {/* grid and pulses fade out together towards the edges */}
      <div className="absolute inset-0 [mask-image:radial-gradient(ellipse_70%_60%_at_50%_45%,black_20%,transparent_75%)]">
        <div className="auth-grid absolute inset-0" />
        {PULSES.map(([axis, line, duration, delay]) =>
          axis === "h" ? (
            <span
              key={`${axis}${line}`}
              className="auth-pulse-h absolute left-0 h-px w-40 bg-gradient-to-r from-transparent via-cyan-300/80 to-transparent"
              style={{ top: `calc(50% + ${line * GRID}px)`, animationDuration: `${duration}s`, animationDelay: `${delay}s` }}
            />
          ) : (
            <span
              key={`${axis}${line}`}
              className="auth-pulse-v absolute top-0 h-40 w-px bg-gradient-to-b from-transparent via-cyan-300/80 to-transparent"
              style={{ left: `calc(50% + ${line * GRID}px)`, animationDuration: `${duration}s`, animationDelay: `${delay}s` }}
            />
          ),
        )}
      </div>

      {/* spotlight above the form */}
      <div className="absolute left-1/2 top-0 h-[60vh] w-[80vw] max-w-5xl -translate-x-1/2 bg-[radial-gradient(ellipse_at_top,rgba(34,211,238,0.16),transparent_65%)]" />
    </div>
  )
}
