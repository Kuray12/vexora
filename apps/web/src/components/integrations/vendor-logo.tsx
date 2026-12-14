/**
 * Vendor logos for third-party integrations.
 *
 * Sources, in order:
 * 1. Official logo files in `public/vendor-logos/<vendor>.svg` listed in LOCAL_LOGOS
 *    (drop the vendor's press-kit SVG there and add its key below).
 * 2. Simple Icons (CC0 package, bundled: works offline). Brand marks remain trademarks of
 *    their owners and are shown only to identify the integrated product.
 * 3. A neutral monogram. We never draw imitations of a vendor's logo.
 */

import type { SimpleIcon } from "simple-icons"
import {
  siAnthropic, siDiscord, siElastic, siFirst, siFortinet, siGraylog, siHuawei, siMinio, siOllama, siPaloaltonetworks, siSplunk, siTelegram, siVirustotal,
} from "simple-icons"

import { cn } from "@/lib/utils"

const ICONS: Record<string, SimpleIcon> = {
  splunk: siSplunk,
  graylog: siGraylog,
  elastic: siElastic,
  paloalto: siPaloaltonetworks,
  fortinet: siFortinet,
  huawei: siHuawei,
  first: siFirst,
  anthropic: siAnthropic,
  ollama: siOllama,
  minio: siMinio,
  telegram: siTelegram,
  discord: siDiscord,
  virustotal: siVirustotal,
}

/**
 * Official logos shipped in public/vendor-logos (key -> file name): the avatar each vendor
 * publishes for its own GitHub organisation (128 px). Replace with a press-kit SVG any time.
 */
const LOCAL_LOGOS: Record<string, string> = {
  wazuh: "wazuh.png", qradar: "qradar.png", microsoft: "microsoft.png", crowdstrike: "crowdstrike.png",
  sentinelone: "sentinelone.png", acronis: "acronis.png", trellix: "trellix.png", misp: "misp.png",
  opencti: "opencti.png", abusech: "abusech.png", alienvault: "alienvault.png", abuseipdb: "abuseipdb.png",
  cisa: "cisa.png", nist: "nist.png", okta: "okta.png",
  velociraptor: "velociraptor.png",
}

const NAMES: Record<string, string> = {
  wazuh: "Wazuh", splunk: "Splunk", graylog: "Graylog", elastic: "Elastic", qradar: "IBM QRadar", microsoft: "Microsoft",
  crowdstrike: "CrowdStrike", sentinelone: "SentinelOne", acronis: "Acronis", trellix: "Trellix",
  paloalto: "Palo Alto Networks", fortinet: "Fortinet", huawei: "Huawei", misp: "MISP", opencti: "OpenCTI",
  abusech: "abuse.ch", alienvault: "AlienVault OTX", abuseipdb: "AbuseIPDB", cisa: "CISA", first: "FIRST",
  nist: "NIST", anthropic: "Anthropic", ollama: "Ollama", openai_compatible: "OpenAI-compatible",
  minio: "MinIO", s3: "S3", telegram: "Telegram", discord: "Discord", okta: "Okta", velociraptor: "Velociraptor",
  syslog: "Syslog (CEF / LEEF)", virustotal: "VirusTotal",
}

const MONOGRAM: Record<string, string> = {
  qradar: "QR", microsoft: "MS", crowdstrike: "CS", sentinelone: "S1", acronis: "AC", trellix: "TX",
  abusech: "ab", alienvault: "OTX", abuseipdb: "AI", openai_compatible: "API", opencti: "CTI", syslog: "SYS",
}

function luminance(hex: string) {
  const n = parseInt(hex, 16)
  const c = [(n >> 16) & 255, (n >> 8) & 255, n & 255].map((v) => {
    const x = v / 255
    return x <= 0.03928 ? x / 12.92 : ((x + 0.055) / 1.055) ** 2.4
  })
  return 0.2126 * c[0] + 0.7152 * c[1] + 0.0722 * c[2]
}

/** WCAG contrast of the brand colour against the light (#fff) and dark (#0c1220) card. */
function readable(hex: string) {
  const l = luminance(hex)
  const ratio = (a: number, b: number) => (Math.max(a, b) + 0.05) / (Math.min(a, b) + 0.05)
  return { light: ratio(l, 1) >= 3, dark: ratio(l, luminance("0c1220")) >= 3 }
}

export function vendorName(vendor: string) {
  return NAMES[vendor] ?? vendor
}

export function VendorLogo({ vendor, size = 32, className }: { vendor: string; size?: number; className?: string }) {
  const key = (vendor || "").toLowerCase()
  const box = { width: size, height: size }
  const label = `${vendorName(key)} logo`
  if (LOCAL_LOGOS[key]) {
    return (
      <span className={cn("inline-flex shrink-0 items-center justify-center overflow-hidden rounded-md border bg-white p-0.5", className)} style={box}>
        {/* eslint-disable-next-line @next/next/no-img-element */}
        <img src={`/vendor-logos/${LOCAL_LOGOS[key]}`} alt={label} className="max-h-full max-w-full object-contain" />
      </span>
    )
  }
  const icon = ICONS[key]
  if (icon) {
    const ok = readable(icon.hex)
    const vars = {
      "--brand-light": ok.light ? `#${icon.hex}` : "currentColor",
      "--brand-dark": ok.dark ? `#${icon.hex}` : "currentColor",
    } as React.CSSProperties
    return (
      <span className={cn("inline-flex shrink-0 items-center justify-center rounded-md border text-foreground", className)}
        style={{ ...box, ...vars, background: `#${icon.hex}12` }}>
        <svg role="img" aria-label={label} viewBox="0 0 24 24" width={size * 0.58} height={size * 0.58}
          className="fill-[var(--brand-light)] dark:fill-[var(--brand-dark)]">
          <title>{icon.title}</title>
          <path d={icon.path} />
        </svg>
      </span>
    )
  }
  const mono = MONOGRAM[key] ?? vendorName(key).replace(/[^A-Za-z0-9]/g, "").slice(0, 2)
  return (
    <span role="img" aria-label={label} title={vendorName(key)}
      className={cn("inline-flex shrink-0 items-center justify-center rounded-md border bg-muted font-semibold tracking-tight text-muted-foreground", className)}
      style={{ ...box, fontSize: Math.max(9, size * (mono.length > 2 ? 0.28 : 0.36)) }}>
      {mono}
    </span>
  )
}
