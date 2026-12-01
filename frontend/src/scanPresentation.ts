import type { ComponentRow, ScanResult, ScanStatus } from './api/scan'

export type ViewStatus = 'queued' | 'running' | 'done' | 'partial' | 'failed' | 'unavailable'

const PHASES: Record<string, string> = {
  cloning: 'Cloning repository',
  preparing: 'Preparing uploaded files',
  'detecting build system': 'Detecting build system',
  scanning: 'Generating SBOM',
  'saving SBOM': 'Saving SBOM',
  'checking files': 'Checking dependency manifests',
  analyzing: 'Matching vulnerabilities with Grype',
  scoring: 'Calculating risk scores',
  'saving results': 'Saving scan results',
  'persisting assessment': 'Saving assessment',
}

export function phaseLabel(phase: string | null): string {
  return phase ? PHASES[phase] ?? phase : 'Processing scan'
}

export function terminalStatus(status: ScanStatus): ViewStatus {
  if (status.status !== 'done') return status.status
  if (!status.result) return 'unavailable'
  return isPartial(status.result) ? 'partial' : 'done'
}

export function isPartial(result: ScanResult): boolean {
  return result.status === 'partial' || !result.vulns_ok
}

export function componentSeverity(component: ComponentRow): string {
  if (component.assessment_status === 'not_assessed' || component.vuln_count == null) return 'Not checked'
  return component.severity
}

export function scoreLabel(score: number | null | undefined, estimated = false): string {
  return score == null || !Number.isFinite(score) ? 'N/A' : `${score.toFixed(1)} / 10${estimated ? ' (estimated)' : ''}`
}

export function summarizeComponents(components: ComponentRow[], vulnsOk: boolean) {
  const counts: Record<string, number> = {}
  let vulnerable = 0
  let clear = 0
  let unassessed = 0
  let unknown = 0
  for (const component of components) {
    const severity = vulnsOk ? componentSeverity(component) : 'Not checked'
    counts[severity] = (counts[severity] ?? 0) + 1
    if (severity === 'Not checked') unassessed++
    else if (severity === 'Unknown') unknown++
    if (severity !== 'Not checked' && (component.vuln_count ?? 0) > 0) vulnerable++
    else if (severity === 'None' && component.vuln_count === 0) clear++
  }
  return { counts, vulnerable, clear, unassessed, unknown }
}

export type ComponentTab = 'assessed' | 'vulnerable' | 'unassessed' | 'all'

/** Only shorten known managed workspace paths; leave other names untouched. */
export function componentName(component: ComponentRow): string {
  if (component.type !== 'file') return component.name
  const path = component.name.replaceAll('\\', '/')
  return path.match(/(?:^|\/)banana-chain-workspaces\/scan-[^/]+\/repo\/(.+)$/)?.[1] ?? component.name
}

export function filterComponents(components: ComponentRow[], vulnsOk: boolean, tab: ComponentTab, severity: string, search: string) {
  const query = search.trim().toLowerCase()
  return components.filter(component => {
    const band = vulnsOk ? componentSeverity(component) : 'Not checked'
    const assessed = band !== 'Not checked'
    if (tab === 'assessed' && !assessed) return false
    if (tab === 'unassessed' && assessed) return false
    if (tab === 'vulnerable' && (!assessed || (component.vuln_count ?? 0) <= 0)) return false
    if (severity !== 'all' && band !== severity) return false
    return !query || [componentName(component), component.version, component.purl].some(value => value?.toLowerCase().includes(query))
  })
}

export function pageBounds(total: number, page: number, size: number) {
  const pages = Math.max(1, Math.ceil(total / size))
  const current = Math.max(1, Math.min(page, pages))
  return { pages, current, start: (current - 1) * size, end: Math.min(current * size, total) }
}

/** Color and label the displayed CVSS score without inventing an assessment. */
export function scoreBand(score: number | null | undefined): string | null {
  if (score == null || !Number.isFinite(score) || score < 0 || score > 10) return null
  if (score === 0) return 'None'
  if (score < 4) return 'Low'
  if (score < 7) return 'Medium'
  if (score < 9) return 'High'
  return 'Critical'
}

/** Shorten only full hexadecimal commit hashes; keep the original value for search and copy. */
export function shortVersion(version: string | null | undefined): string {
  if (!version) return 'N/A'
  return /^(?:[a-f0-9]{40}|[a-f0-9]{64})$/i.test(version) ? version.slice(0, 7) : version
}

export type ComponentView = {
  tab: ComponentTab
  filter: string
  search: string
  page: number
  expanded: string | null
}

export function initialComponentView(components: ComponentRow[], vulnsOk: boolean): ComponentView {
  return {
    tab: vulnsOk && components.some(c => componentSeverity(c) !== 'Not checked') ? 'assessed' : 'unassessed',
    filter: 'all', search: '', page: 1, expanded: null,
  }
}

/** A dashboard card represents the whole assessed set, not the current search or page. */
export function selectSummarySeverity(view: ComponentView, band: string): ComponentView {
  return {
    tab: 'assessed',
    filter: view.tab === 'assessed' && view.filter === band ? 'all' : band,
    search: '', page: 1, expanded: null,
  }
}
