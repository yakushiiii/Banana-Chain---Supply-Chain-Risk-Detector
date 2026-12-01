import type { VulnerabilityFinding } from './api/scan'

export function advisoryLinks(finding: VulnerabilityFinding): string[] {
  const links = new Set<string>()
  for (const candidate of [finding.url, ...(finding.references ?? [])]) {
    if (!candidate) continue
    try {
      const url = new URL(candidate)
      if (['http:', 'https:'].includes(url.protocol) && !url.username && !url.password) links.add(url.href)
    } catch {
      // Ignore invalid or unsafe advisory links.
    }
  }
  return [...links]
}

export function upgradeLabel(finding: VulnerabilityFinding): string {
  if (finding.recommended_upgrade) return `Upgrade candidate: ${finding.recommended_upgrade}`
  if (finding.fixed_in?.length) return 'Review reported fixed versions'
  return 'No upgrade target reported'
}
