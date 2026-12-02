export type ComponentRow = {
  name: string
  version: string | null
  type: string
  purl: string | null
  vuln_count: number | null
  severity: string
  rank: number
  risk_score?: number | null
  risk_band?: string | null
  assessment_status?: 'assessed' | 'not_assessed'
  assessment_reason?: string | null
  risk_score_estimated?: boolean
  vulnerabilities?: VulnerabilityFinding[]
}

/** The complete CycloneDX document returned by Syft. */
export type CycloneDxBom = {
  bomFormat: 'CycloneDX'
  specVersion: string
  [field: string]: unknown
}

export type VulnerabilityFinding = {
  purl: string | null
  name: string | null
  version: string | null
  vuln_id: string | null
  aliases: string[]
  severity: string
  cvss: number | null
  normalized_cvss?: number | null
  severity_band?: string
  cvss_estimated?: boolean
  fixed_in: string[]
  fix_state?: string | null
  description?: string | null
  references?: string[]
  url?: string | null
  recommended_upgrade?: string | null
  remediation_message?: string
}

export type ScanFinding = {
  kind: string
  ecosystem?: string | null
  path?: string | null
  severity: string
  message: string
}

export type ScanSummary = {
  component_count: number
  assessed_count: number
  not_assessed_count: number
  vulnerabilities_by_band: Record<string, number>
  max_score: number | null
  findings_count: number
}

export type ScanResult = {
  scan_id?: string
  component_count: number
  vulns_ok: boolean
  components: ComponentRow[]
  sbom: CycloneDxBom
  status?: 'completed' | 'partial'
  error_message?: string | null
  findings?: VulnerabilityFinding[]
  scan_findings?: ScanFinding[]
  summary?: ScanSummary
}

/** Download the original SBOM instead of reconstructing it from result rows. */
export function downloadSbom(sbom: CycloneDxBom): void {
  const blob = new Blob([JSON.stringify(sbom, null, 2)], {
    type: 'application/vnd.cyclonedx+json',
  })
  const url = URL.createObjectURL(blob)
  const link = document.createElement('a')
  link.href = url
  link.download = 'bom.cdx.json'
  document.body.appendChild(link)
  link.click()
  link.remove()
  // Allow the browser to start the download before releasing the object URL.
  setTimeout(() => URL.revokeObjectURL(url), 1000)
}

export type ScanSubmission = {
  scan_id: string
  task_id: string
  status: 'queued'
}

export type ScanStatus = {
  task_id: string
  status: 'queued' | 'running' | 'done' | 'failed'
  phase?: string
  result?: ScanResult
  error?: string
}

export type BuildOptions = {
  captureBuildDeps?: boolean
  cpuLimit?: number
  memoryLimitMb?: number
  timeoutSeconds?: number
}

export async function scanRepo(
  input: ({ url: string } | { files: FileList }) & BuildOptions,
): Promise<ScanSubmission> {
  const form = new FormData()

  if ('url' in input) {
    form.append('url', input.url)
  } else {
    Array.from(input.files).forEach((f) => {
      form.append('files', f)
    })
  }
  
  if (input.captureBuildDeps) {
    form.append('capture_build_deps', 'true')
    if (input.cpuLimit !== undefined) form.append('cpu_limit', String(input.cpuLimit))
    if (input.memoryLimitMb !== undefined) form.append('memory_limit_mb', String(input.memoryLimitMb))
    if (input.timeoutSeconds !== undefined) form.append('timeout_seconds', String(input.timeoutSeconds))
  }

  const res = await fetch('/api/scan', {
    method: 'POST',
    body: form,
  })

  if (!res.ok) {
    const body = await res.json().catch(() => null)

    throw new Error(
      body?.detail ?? `Scan failed (${res.status})`,
    )
  }

  return res.json()
}

export async function getScanStatus(
  taskId: string,
): Promise<ScanStatus> {
  const res = await fetch(
    `/api/scan/${encodeURIComponent(taskId)}`,
    { signal: AbortSignal.timeout(15000), cache: 'no-store' },
  )

  if (!res.ok) {
    const body = await res.json().catch(() => null)

    throw new Error(
      body?.detail ??
        `Could not get scan status (${res.status})`,
    )
  }

  return res.json()
}