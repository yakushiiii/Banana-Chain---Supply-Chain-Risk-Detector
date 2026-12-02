import { useEffect, useState } from 'react'
import type { ScanResult } from './api/scan'
import { getScanResult } from './api/history'
import { reportSummary } from './scanReportText'

export default function ReportSummary({ result, live = false }: { result: ScanResult; live?: boolean }) {
  const [persisted, setPersisted] = useState<ScanResult | null>(null)
  const [loadFailed, setLoadFailed] = useState(false)
  const [copyStatus, setCopyStatus] = useState('')
  const id = result.scan_id
  useEffect(() => {
    if (!live || !id) return
    let active = true
    getScanResult(id).then(value => { if (active) setPersisted(value) })
      .catch(() => { if (active) setLoadFailed(true) })
    return () => { active = false }
  }, [live, id])
  // The live and reopened reports use the same persisted representation, so
  // raw scanner duplicates cannot change the report after reopening History.
  const pending = live && !!id && !persisted && !loadFailed
  const text = reportSummary(persisted ?? result)
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setCopyStatus('Copied summary.') }
    catch { setCopyStatus('Could not copy automatically. Select the summary text to copy it.') }
  }
  return <section aria-label="Scan summary" className="space-y-2 rounded-lg border border-gray-200 bg-gray-50 p-4">
    <div className="flex flex-wrap items-center justify-between gap-2">
      <h3 className="text-sm font-semibold text-gray-900">Scan summary</h3>
      <button type="button" disabled={pending} onClick={copy} className="rounded-md border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-100 disabled:opacity-50">Copy summary</button>
    </div>
    {pending ? <p role="status" className="text-sm text-gray-600">Loading saved scan summary…</p> : <p className="select-text text-sm text-gray-800">{text}</p>}
    {loadFailed && <p className="text-xs text-amber-800">Saved summary unavailable; showing the current scan data instead.</p>}
    {copyStatus && <p role="status" className="text-xs text-gray-600">{copyStatus}</p>}
  </section>
}
