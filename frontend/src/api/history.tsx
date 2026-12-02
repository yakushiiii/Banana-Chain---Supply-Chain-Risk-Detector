import type { ScanResult, ScanSummary } from './scan'

export type ScanListItem = {
  scan_id: string
  status: string // queued | scanning | ... | completed | partial | failed
  repo_url: string
  created_at: string
  completed_at: string | null
  component_count: number
  summary: ScanSummary | null
  error_message: string | null
}

export type ScanListPage = {
  items: ScanListItem[]
  total: number
  limit: number
  offset: number
}

/** An HTTP error from the API, keeping the status so pages can tell 404 from 500. */
export class ApiError extends Error {
  status: number

  constructor(message: string, status: number) {
    super(message)
    this.status = status
  }
}

async function failure(res: Response, fallback: string): Promise<ApiError> {
  const body = await res.json().catch(() => null)
  const detail = typeof body?.detail === 'string' ? body.detail : null
  return new ApiError(detail ?? `${fallback} (${res.status})`, res.status)
}

export async function listScans(limit = 20, offset = 0, signal?: AbortSignal): Promise<ScanListPage> {
  const res = await fetch(`/api/scans?limit=${limit}&offset=${offset}`, { signal, cache: 'no-store' })
  if (!res.ok) throw await failure(res, 'Could not load scan history')
  return res.json()
}

/** The same shape a live scan returns, rebuilt from the saved scan. */
export async function getScanResult(scanId: string, signal?: AbortSignal): Promise<ScanResult> {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/result`, { signal, cache: 'no-store' })
  if (!res.ok) throw await failure(res, 'Could not load this scan')
  return res.json()
}