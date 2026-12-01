import type { VulnerabilityFinding } from './api/scan'

export const FINDING_BANDS = ['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown', 'None'] as const
export type FindingBand = typeof FINDING_BANDS[number]
export type FindingFilters = { search: string; severity: string; fix: string; sort: string }
export type DistinctFinding = { key: string; finding: VulnerabilityFinding; matches: number; packageKey: string }
export type FindingGroup = {
  key: string; entries: DistinctFinding[]; name: string; advisory: string | null
  versions: string[]; aliases: string[]; severity: FindingBand; maxScore: number | null
  rawCount: number; fixLabel: string
}

export function findingBand(f: VulnerabilityFinding): FindingBand {
  const value = (f.severity_band ?? f.severity ?? '').toLowerCase()
  return FINDING_BANDS.find(b => b.toLowerCase() === value) ?? 'Unknown'
}

export function findingScore(f: VulnerabilityFinding): number | null {
  const value = f.normalized_cvss === undefined ? f.cvss : f.normalized_cvss
  return typeof value === 'number' && Number.isFinite(value) && value >= 0 && value <= 10 ? value : null
}

/** Preserve ecosystem, namespace, qualifiers and subpath when grouping versions. */
export function packageIdentity(f: VulnerabilityFinding): string | null {
  if (f.purl?.startsWith('pkg:')) {
    const suffixAt = f.purl.search(/[?#]/)
    const base = suffixAt < 0 ? f.purl : f.purl.slice(0, suffixAt)
    const suffix = suffixAt < 0 ? '' : f.purl.slice(suffixAt)
    const at = base.lastIndexOf('@')
    return (at > base.lastIndexOf('/') && at > 3 ? base.slice(0, at) : base) + suffix
  }
  // Without a PURL, don't combine different versions or infer an ecosystem.
  return f.name && f.version ? JSON.stringify(['name-version', f.name, f.version]) : null
}

function sorted(values: string[] | undefined): string[] {
  return [...new Set(values ?? [])].sort()
}

/** Deduplicate equivalent display records, retaining conflicting scores/fixes/details. */
export function distinctFindings(findings: VulnerabilityFinding[]): DistinctFinding[] {
  const rows = new Map<string, DistinctFinding>()
  findings.forEach((f, index) => {
    const identity = packageIdentity(f)
    const key = JSON.stringify([
      f.vuln_id && identity && f.version ? null : index,
      f.vuln_id, f.purl, f.name, f.version, sorted(f.aliases), f.severity, f.cvss,
      f.normalized_cvss === undefined ? ['absent'] : f.normalized_cvss, f.severity_band, f.cvss_estimated, sorted(f.fixed_in),
      f.fix_state, f.description, sorted(f.references), f.url,
      f.recommended_upgrade, f.remediation_message,
    ])
    const existing = rows.get(key)
    if (existing) existing.matches++
    else rows.set(key, { key, finding: f, matches: 1, packageKey: identity ?? `unknown:${index}` })
  })
  return [...rows.values()]
}

export function summarizeFindings(rows: DistinctFinding[]) {
  return {
    advisoryCount: new Set(rows.map(r => r.finding.vuln_id).filter(Boolean)).size,
    packageCount: new Set(rows.map(r => r.packageKey)).size,
    fixCount: rows.filter(r => !!r.finding.fixed_in?.length).length,
    rawCount: rows.reduce((sum, row) => sum + row.matches, 0),
  }
}

function groupFixLabel(entries: DistinctFinding[]): string {
  const fixes = entries.map(e => JSON.stringify(sorted(e.finding.fixed_in)))
  if (new Set(fixes).size > 1) return 'See per-version / advisory fixes'
  return sorted(entries[0].finding.fixed_in).join(', ') || 'None reported'
}

/** Filter individual matches before grouping so all visible versions satisfy the filters. */
export function findingGroups(rows: DistinctFinding[], filters: FindingFilters): FindingGroup[] {
  const query = filters.search.trim().toLowerCase()
  const grouped = new Map<string, DistinctFinding[]>()
  for (const entry of rows) {
    const f = entry.finding
    if (filters.severity !== 'all' && findingBand(f) !== filters.severity) continue
    if (filters.fix === 'reported' && !f.fixed_in?.length) continue
    if (filters.fix === 'unreported' && f.fixed_in?.length) continue
    if (query && ![f.name, f.version, f.purl, f.vuln_id, ...(f.aliases ?? []), ...(f.fixed_in ?? [])].some(v => v?.toLowerCase().includes(query))) continue
    const key = f.vuln_id ? JSON.stringify([f.vuln_id, entry.packageKey]) : entry.key
    const group = grouped.get(key)
    if (group) group.push(entry)
    else grouped.set(key, [entry])
  }
  const groups = [...grouped.entries()].map(([key, entries]): FindingGroup => {
    const scores = entries.map(e => findingScore(e.finding)).filter((s): s is number => s !== null)
    const severity = [...entries].sort((a, b) => FINDING_BANDS.indexOf(findingBand(a.finding)) - FINDING_BANDS.indexOf(findingBand(b.finding)))[0]
    return {
      key, entries, name: entries[0].finding.name ?? entries[0].finding.purl ?? 'Unknown component',
      advisory: entries[0].finding.vuln_id,
      versions: sorted(entries.map(e => e.finding.version ?? 'Unknown version')),
      aliases: sorted(entries.flatMap(e => e.finding.aliases ?? [])),
      severity: findingBand(severity.finding), maxScore: scores.length ? scores.reduce((max, score) => Math.max(max, score), 0) : null,
      rawCount: entries.reduce((sum, e) => sum + e.matches, 0), fixLabel: groupFixLabel(entries),
    }
  })
  return groups.sort((a, b) => {
    const nameOrder = a.name.localeCompare(b.name) || (a.advisory ?? '').localeCompare(b.advisory ?? '') || a.key.localeCompare(b.key)
    if (filters.sort === 'name') return nameOrder
    return (b.maxScore ?? -1) - (a.maxScore ?? -1) || FINDING_BANDS.indexOf(a.severity) - FINDING_BANDS.indexOf(b.severity) || nameOrder
  })
}
