import type { Metadata, Viewport } from "next"
import "@fontsource-variable/ibm-plex-sans"
import "@fontsource/ibm-plex-mono/400.css"
import "@fontsource/ibm-plex-mono/500.css"
import "@fontsource/ibm-plex-mono/600.css"

import { Providers } from "@/components/providers"

import "./globals.css"

export const metadata: Metadata = {
  title: { default: "VEXORA AI-CARES CIT", template: "%s · VEXORA" },
  description: "AI-powered SOC intelligence, investigation and response platform.",
  robots: { index: false, follow: false },
  icons: { icon: [{ url: "/icon.png", type: "image/png", sizes: "64x64" }], apple: "/brand/apple-touch-icon.png" },
}

export const viewport: Viewport = {
  themeColor: [
    { media: "(prefers-color-scheme: dark)", color: "#070b14" },
    { media: "(prefers-color-scheme: light)", color: "#f4f6fa" },
  ],
}

export default function RootLayout({ children }: { children: React.ReactNode }) {
  return (
    <html
      lang="en"
      className="dark h-full"
      suppressHydrationWarning
    >
      <body className="min-h-full">
        <Providers>{children}</Providers>
      </body>
    </html>
  )
}
