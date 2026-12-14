import type { NextConfig } from "next"

const isDev = process.env.NODE_ENV !== "production"

// In containers the nginx gateway routes /api to the API (and sets a trustworthy
// X-Forwarded-For). This rewrite exists ONLY for `pnpm dev` without the gateway.
const devApi = process.env.VEXORA_DEV_API_URL ?? "http://127.0.0.1:8000"

const csp = [
  "default-src 'self'",
  // Next.js injects inline bootstrap scripts. A nonce-based CSP is a planned
  // hardening step (requires dynamic rendering of every page).
  `script-src 'self' 'unsafe-inline'${isDev ? " 'unsafe-eval'" : ""}`,
  "style-src 'self' 'unsafe-inline'",
  "img-src 'self' data: blob:",
  "font-src 'self'",
  "connect-src 'self'",
  "frame-ancestors 'none'",
  "base-uri 'self'",
  "form-action 'self'",
  "object-src 'none'",
].join("; ")

const nextConfig: NextConfig = {
  output: "standalone",
  poweredByHeader: false,
  cacheComponents: true,
  partialPrefetching: true,
  turbopack: {
    rules: {
      "*.css": {
        loaders: ["@tailwindcss/turbopack"],
        as: "*.css",
      },
    },
  },
  async headers() {
    return [
      {
        source: "/:path*",
        headers: [
          { key: "Content-Security-Policy", value: csp },
          { key: "X-Content-Type-Options", value: "nosniff" },
          { key: "X-Frame-Options", value: "DENY" },
          { key: "Referrer-Policy", value: "no-referrer" },
          { key: "Permissions-Policy", value: "camera=(), microphone=(), geolocation=()" },
        ],
      },
    ]
  },
  async rewrites() {
    if (!isDev) return []
    return [
      { source: "/api/:path*", destination: `${devApi}/api/:path*` },
      { source: "/health/:path*", destination: `${devApi}/health/:path*` },
    ]
  },
}

export default nextConfig
