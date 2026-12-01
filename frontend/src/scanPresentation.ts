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
