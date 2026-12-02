export async function deleteScan(scanId: string, request: typeof fetch = fetch): Promise<void> {
  const response = await request(`/api/scans/${encodeURIComponent(scanId)}`, { method: 'DELETE' })
  if (response.status === 204) return
  const body = await response.json().catch(() => null)
  throw new Error(typeof body?.detail === 'string' ? body.detail : `Could not delete scan (${response.status})`)
}

export const DELETE_CONFIRMATION = "Delete this scan? This can't be undone."
export const canDeleteScan = (status: string) => ['completed', 'succeeded', 'partial', 'failed'].includes(status)
export async function confirmScanDeletion(scanId: string, confirm: (message: string) => boolean, remove: (id: string) => Promise<void> = deleteScan): Promise<boolean> {
  if (!confirm(DELETE_CONFIRMATION)) return false
  await remove(scanId)
  return true
}
export function withoutScan<T extends { scan_id: string }>(scans: T[], id: string): T[] {
  return scans.filter(scan => scan.scan_id !== id)
}
