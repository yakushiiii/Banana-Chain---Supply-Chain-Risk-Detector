import type { ScanResult } from './api/scan'
import { isPartial, summarizeComponents } from './scanPresentation.ts'
import { distinctFindings, FINDING_BANDS, findingBand } from './findingPresentation.ts'

const plural = (n: number, singular: string, multiple = `${singular}s`) => `${n} ${n === 1 ? singular : multiple}`

export function reportSummary(result: ScanResult): string {
  const partial = isPartial(result)
  const components = result.components.length
  const unassessed = summarizeComponents(result.components, !partial).unassessed
  const assessed = components - unassessed
  const sentences = [components === 0 ? 'No dependencies were detected.' : `${plural(components, 'component')} scanned, ${assessed} assessed.`]
  // Persisted scan summary counts associations, not unique CVE/advisory IDs.
  // Prefer these counts to raw Grype output, which may contain duplicates.
  const detailed = result.findings ?? (result.components.some(c => c.vulnerabilities !== undefined)
    ? result.components.flatMap(c => c.vulnerabilities ?? []) : undefined)
  const rows = detailed === undefined ? undefined : distinctFindings(detailed)
  const counts = new Map<string, number>()
  const bandName = (value: string) => FINDING_BANDS.find(b => b.toLowerCase() === value.toLowerCase()) ?? 'Unknown'
  if (result.summary?.vulnerabilities_by_band) {
    for (const [band, count] of Object.entries(result.summary.vulnerabilities_by_band)) {
      if (Number.isFinite(count) && count > 0) counts.set(bandName(band), (counts.get(bandName(band)) ?? 0) + count)
    }
  } else if (rows) {
    for (const { finding } of rows) counts.set(findingBand(finding), (counts.get(findingBand(finding)) ?? 0) + 1)
  }
  const total = [...counts.values()].reduce((a, b) => a + b, 0)
  if (total > 0) {
    const breakdown = FINDING_BANDS.filter(b => (counts.get(b) ?? 0) > 0).map(b => `${counts.get(b)} ${b.toLowerCase()}`)
    const worst = FINDING_BANDS.slice(0, 5).find(b => (counts.get(b) ?? 0) > 0)
    if (breakdown.length === 1) sentences.push(`${plural(total, `${FINDING_BANDS.find(b => counts.has(b))?.toLowerCase() ?? 'unknown'} vulnerability`, `${FINDING_BANDS.find(b => counts.has(b))?.toLowerCase() ?? 'unknown'} vulnerabilities`)} found.`)
    else sentences.push(`${plural(total, 'vulnerability', 'vulnerabilities')} found (${breakdown.join(', ')}).`)
    if (total > 1) sentences.push('Counts are package vulnerability matches, not necessarily unique advisories.')
    if (breakdown.length > 1 && worst) sentences.push(`Highest reported severity: ${worst.toLowerCase()}.`)
    if (!worst) sentences.push('Highest risk severity could not be determined.')
    // Only compare a fix numerator to a denominator measured on the same basis.
    if (rows) {
      const fixes = rows.filter(r => (r.finding.fixed_in ?? []).some(v => typeof v === 'string' && v.trim() !== '')).length
      sentences.push(rows.length === total ? `Fixes are reported for ${fixes} of ${total}.` : `Fixes are reported for ${fixes} of ${rows.length} distinct detailed findings.`)
    } else sentences.push('Reported fix details are unavailable.')
  } else if (partial) sentences.push('Vulnerability results are incomplete.')
  else if (components > 0 && assessed === 0) sentences.push('No components could be assessed for vulnerabilities.')
  else if (components > 0 && (!result.components.some(c => (c.vuln_count ?? 0) > 0) && !result.components.some(c => c.severity?.toLowerCase() === 'unknown' && c.assessment_status !== 'not_assessed'))) sentences.push('No known vulnerabilities were found in assessed components.')
  else if (components > 0) sentences.push('A complete vulnerability breakdown is unavailable.')
  if (components > 0) sentences.push(`${plural(unassessed, 'component')} could not be assessed.`)
  if (partial) sentences.push('The assessment was incomplete.')
  return sentences.join(' ')
}
