import type { ComponentRow } from './api/scan'
import { componentName, componentSeverity, summarizeComponents } from './scanPresentation.ts'

export type SeveritySlice = {
  band: string
  count: number
  percent: number
  color: string
  badgeClass: string
}

export type EcosystemBar = {
  ecosystem: string
  count: number
  percent: number
}

export type RiskyPackage = {
  key: string
  name: string
  version: string | null
  ecosystem: string
  severity: string
  vulnCount: number | null
  riskScore: number | null
  riskScoreEstimated: boolean
}

const SEVERITY_STYLE: Record<string, { color: string; badgeClass: string }> = {
  Critical: { color: '#ef4444', badgeClass: 'bg-red-100 text-red-800 ring-red-600/30' },
  High: { color: '#f97316', badgeClass: 'bg-orange-100 text-orange-800 ring-orange-600/30' },
  Medium: { color: '#facc15', badgeClass: 'bg-yellow-100 text-yellow-800 ring-yellow-600/30' },
  Low: { color: '#60a5fa', badgeClass: 'bg-blue-100 text-blue-800 ring-blue-600/30' },
  Negligible: { color: '#93c5fd', badgeClass: 'bg-blue-50 text-blue-700 ring-blue-400/30' },
  Unknown: { color: '#9ca3af', badgeClass: 'bg-gray-100 text-gray-700 ring-gray-400/30' },
  None: { color: '#22c55e', badgeClass: 'bg-green-100 text-green-800 ring-green-600/30' },
  'Not checked': { color: '#d1d5db', badgeClass: 'bg-gray-50 text-gray-500 ring-gray-300/30' },
}

const SEVERITY_ORDER = [
  'Critical',
  'High',
  'Medium',
  'Low',
  'Negligible',
  'Unknown',
  'None',
  'Not checked',
]

export function severityBadgeClass(band: string): string {
  return SEVERITY_STYLE[band]?.badgeClass ?? SEVERITY_STYLE.Unknown.badgeClass
}

export function severityChartData(components: ComponentRow[], vulnsOk: boolean): SeveritySlice[] {
  const total = components.length
  if (total === 0) return []

  const { counts } = summarizeComponents(components, vulnsOk)
  const slices: SeveritySlice[] = []

  for (const band of SEVERITY_ORDER) {
    const count = counts[band] ?? 0
    if (count <= 0) continue
    const style = SEVERITY_STYLE[band] ?? SEVERITY_STYLE.Unknown
    slices.push({
      band,
      count,
      percent: (count / total) * 100,
      color: style.color,
      badgeClass: style.badgeClass,
    })
  }

  for (const [band, count] of Object.entries(counts)) {
    if (SEVERITY_ORDER.includes(band) || count <= 0) continue
    slices.push({
      band,
      count,
      percent: (count / total) * 100,
      color: SEVERITY_STYLE.Unknown.color,
      badgeClass: SEVERITY_STYLE.Unknown.badgeClass,
    })
  }

  return slices
}

export type DonutSegment = SeveritySlice & {
  dashArray: string
  dashOffset: number
}

export function buildDonutSegments(
  slices: SeveritySlice[],
  circumference: number,
): DonutSegment[] {
  let offset = 0
  const segments: DonutSegment[] = []

  for (const slice of slices) {
    const length = (slice.percent / 100) * circumference
    const dashArray =
      slices.length === 1
        ? `${circumference} 0`
        : `${length} ${Math.max(0, circumference - length)}`
    segments.push({
      ...slice,
      dashArray,
      dashOffset: -offset,
    })
    offset += length
  }

  return segments
}

export function extractEcosystem(purl: string | null | undefined): string {
  if (!purl) return 'No PURL'
  const match = purl.trim().match(/^pkg:([A-Za-z0-9.+-]+)(?:\/|$)/i)
  return match ? match[1].toLowerCase() : 'No PURL'
}

export function ecosystemChartData(components: ComponentRow[], maxBars = 6): EcosystemBar[] {
  const total = components.length
  if (total === 0) return []

  const counts = new Map<string, number>()
  for (const component of components) {
    const eco = extractEcosystem(component.purl)
    counts.set(eco, (counts.get(eco) ?? 0) + 1)
  }

  const sorted = [...counts.entries()].sort((a, b) => {
    if (a[0] === 'No PURL' && b[0] !== 'No PURL') return 1
    if (b[0] === 'No PURL' && a[0] !== 'No PURL') return -1
    if (b[1] !== a[1]) return b[1] - a[1]
    return a[0].localeCompare(b[0])
  })

  if (sorted.length <= maxBars) {
    return sorted.map(([ecosystem, count]) => ({
      ecosystem,
      count,
      percent: (count / total) * 100,
    }))
  }

  const head = sorted.slice(0, maxBars - 1)
  const otherCount = sorted.slice(maxBars - 1).reduce((sum, [, count]) => sum + count, 0)
  const combined: [string, number][] = [...head, ['Other', otherCount]]

  return combined.map(([ecosystem, count]) => ({
    ecosystem,
    count,
    percent: (count / total) * 100,
  }))
}

export function topRiskyPackages(
  components: ComponentRow[],
  vulnsOk: boolean,
  limit = 5,
): RiskyPackage[] {
  if (!vulnsOk || components.length === 0 || limit <= 0) return []

  const candidates = components.filter((c) => {
    const severity = componentSeverity(c)
    if (severity === 'Not checked') return false
    const hasScore = c.risk_score != null && Number.isFinite(c.risk_score) && c.risk_score > 0
    const hasVulns = (c.vuln_count ?? 0) > 0
    return hasScore || hasVulns
  })

  return [...candidates]
    .sort((a, b) => {
      const scoreA = a.risk_score != null && Number.isFinite(a.risk_score) ? a.risk_score : -1
      const scoreB = b.risk_score != null && Number.isFinite(b.risk_score) ? b.risk_score : -1
      if (scoreB !== scoreA) return scoreB - scoreA
      if (b.rank !== a.rank) return b.rank - a.rank
      const vulnsA = a.vuln_count ?? -1
      const vulnsB = b.vuln_count ?? -1
      if (vulnsB !== vulnsA) return vulnsB - vulnsA
      return componentName(a).localeCompare(componentName(b))
    })
    .slice(0, limit)
    .map((c, index) => ({
      key: `${c.purl ?? componentName(c)}-${index}`,
      name: componentName(c),
      version: c.version,
      ecosystem: extractEcosystem(c.purl),
      severity: componentSeverity(c),
      vulnCount: c.vuln_count,
      riskScore: c.risk_score != null && Number.isFinite(c.risk_score) ? c.risk_score : null,
      riskScoreEstimated: Boolean(c.risk_score_estimated),
    }))
}
