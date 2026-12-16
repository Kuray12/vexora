/**
 * Link targets that come from outside VEXORA (threat-intel feeds, news, rule libraries,
 * skill provenance, playbooks, VirusTotal) are only rendered when they are absolute
 * http(s) URLs. Anything else (javascript:, data:, vbscript:, relative or malformed
 * values) yields undefined, so the anchor renders without a link target.
 */
export function safeHref(url: string | null | undefined): string | undefined {
  if (typeof url !== "string" || !url.trim()) return undefined
  try {
    const u = new URL(url.trim())
    return u.protocol === "https:" || u.protocol === "http:" ? u.href : undefined
  } catch {
    return undefined
  }
}
