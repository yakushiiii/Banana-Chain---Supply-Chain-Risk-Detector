import { useEffect, useState } from 'react'
import { ApiError, getScanResult, listScans, type ScanListItem } from './api/history'
import { scanPosture } from './api/Posture'
import PostureBadge from './api/PostureBadge'
import { downloadSbom, type ScanResult } from './api/scan'
import ResultsTable from './ResultsTable'
import ScanFindings from './ScanFindings'
import SecuritySummary from './SecuritySummary'
import {
  initialComponentView,
  isPartial,
  selectSummarySeverity,
} from './scanPresentation'

function formatDate(iso: string | null): string {
  if (!iso) return 'Unknown date'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString()
}

function SelectedScanDetails({
  result,
  repoUrl,
  createdAt,
}: {
  result: ScanResult
  repoUrl: string
  createdAt: string | null
}) {
  const vulnsOk = !isPartial(result)
  const [view, setView] = useState(() =>
    initialComponentView(result.components, vulnsOk),
  )

  return (
    <div className="rounded-xl border border-gray-200 bg-white p-6 shadow-xs space-y-5">
      <div className="flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3">
        <div>
          <h3 className="text-lg font-semibold text-gray-900">Scan Results</h3>
          <p className="mt-0.5 max-w-md truncate font-mono text-xs text-gray-500">
            Target: {repoUrl}
          </p>
          {createdAt && (
            <p className="mt-0.5 text-xs text-gray-500">
              Scanned: {formatDate(createdAt)}
            </p>
          )}
        </div>
        <button
          type="button"
          disabled={!result.sbom}
          onClick={() => downloadSbom(result.sbom)}
          className="rounded-lg bg-indigo-600 px-4 py-2 text-sm font-medium text-white hover:bg-indigo-700 disabled:cursor-not-allowed disabled:opacity-50 self-start"
        >
          Download CycloneDX JSON
        </button>
      </div>

      {isPartial(result) && (
        <p
          role="alert"
          className="rounded-md border border-yellow-200 bg-yellow-50 p-2.5 text-sm text-yellow-800"
        >
          {result.error_message ??
            'Vulnerability assessment was incomplete. The SBOM is still available.'}
        </p>
      )}

      <SecuritySummary
        components={result.components}
        vulnsOk={vulnsOk}
        summary={result.summary}
        selectedSeverity={view.tab === 'assessed' ? view.filter : 'all'}
        onSelectSeverity={(band) =>
          setView((old) => selectSummarySeverity(old, band))
        }
      />

      <ResultsTable
        components={result.components}
        vulnsOk={vulnsOk}
        view={view}
        setView={setView}
      />

      <ScanFindings result={result} />
    </div>
  )
}

export default function HistoryPage() {
  const [scans, setScans] = useState<ScanListItem[]>([])
  const [loading, setLoading] = useState(true)
  const [error, setError] = useState<string | null>(null)
  const [openingId, setOpeningId] = useState<string | null>(null)
  const [openError, setOpenError] = useState<string | null>(null)
  const [selected, setSelected] = useState<{
    result: ScanResult
    repoUrl: string
    createdAt: string | null
  } | null>(null)

  const load = (signal?: AbortSignal) => {
    setLoading(true)
    setError(null)
    listScans(20, 0, signal)
      .then((data) => setScans(data.items))
      .catch((err: unknown) => {
        if ((err as Error).name === 'AbortError') return
        setError(err instanceof Error ? err.message : 'Could not load scan history')
      })
      .finally(() => setLoading(false))
  }

  useEffect(() => {
    const controller = new AbortController()
    load(controller.signal)
    return () => controller.abort()
  }, [])

  const handleOpen = async (scan: ScanListItem) => {
    setOpeningId(scan.scan_id)
    setOpenError(null)
    try {
      const result = await getScanResult(scan.scan_id)
      setSelected({
        result,
        repoUrl: scan.repo_url,
        createdAt: scan.created_at,
      })
    } catch (err) {
      if (err instanceof ApiError && err.status === 404) {
        setOpenError('This scan result is no longer available.')
      } else {
        setOpenError(err instanceof Error ? err.message : 'Could not load this scan')
      }
    } finally {
      setOpeningId(null)
    }
  }

  return (
    <div className="space-y-6">
      <div className="rounded-xl border border-gray-200 bg-white p-6 shadow-xs space-y-4">
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-lg font-semibold text-gray-900">Scan History</h2>
            <p className="mt-0.5 text-sm text-gray-500">
              Select a past scan to display its summary, components, and findings below.
            </p>
          </div>
          <button
            type="button"
            onClick={() => load()}
            disabled={loading}
            className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 disabled:opacity-50"
          >
            Refresh
          </button>
        </div>

        {loading && (
          <div className="rounded-lg border border-gray-200 bg-gray-50 p-8 text-center text-sm text-gray-500">
            Loading scan history…
          </div>
        )}

        {!loading && error && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-4 text-sm text-red-800 flex items-center justify-between gap-4">
            <span>{error}</span>
            <button
              type="button"
              onClick={() => load()}
              className="shrink-0 rounded-md bg-red-100 px-3 py-1.5 text-xs font-medium text-red-800 hover:bg-red-200"
            >
              Try Again
            </button>
          </div>
        )}

        {!loading && !error && scans.length === 0 && (
          <div className="rounded-lg border border-dashed border-gray-300 bg-gray-50 p-8 text-center">
            <p className="text-sm font-medium text-gray-900">No past scans yet</p>
            <p className="mt-1 text-xs text-gray-500">
              Run a GitHub or file upload scan to see it appear here.
            </p>
          </div>
        )}

        {!loading && !error && scans.length > 0 && (
          <ul className="divide-y divide-gray-200 rounded-lg border border-gray-200">
            {scans.map((scan) => {
              const posture = scanPosture(scan)
              const isOpening = openingId === scan.scan_id
              const isSelected = selected?.result.scan_id === scan.scan_id
              const canOpen = scan.status === 'completed' || scan.status === 'partial'

              return (
                <li
                  key={scan.scan_id}
                  className={`px-4 py-3.5 flex flex-col sm:flex-row sm:items-center sm:justify-between gap-3 ${
                    isSelected ? 'bg-indigo-50/50' : 'bg-white'
                  }`}
                >
                  <div className="min-w-0">
                    <p className="truncate font-mono text-sm font-medium text-gray-900">
                      {scan.repo_url}
                    </p>
                    <p className="mt-0.5 text-xs text-gray-500">
                      {formatDate(scan.created_at)} · {scan.component_count} component
                      {scan.component_count === 1 ? '' : 's'}
                    </p>
                    {scan.error_message && scan.status === 'failed' && (
                      <p className="mt-0.5 text-xs text-red-600">{scan.error_message}</p>
                    )}
                  </div>

                  <div className="flex items-center gap-3 shrink-0">
                    {posture ? (
                      <PostureBadge posture={posture} />
                    ) : (
                      <span className="rounded-full bg-gray-100 px-2.5 py-0.5 text-xs font-medium text-gray-700 ring-1 ring-inset ring-gray-400/30">
                        {scan.status}
                      </span>
                    )}
                    <button
                      type="button"
                      onClick={() => handleOpen(scan)}
                      disabled={!canOpen || openingId !== null}
                      className="rounded-lg border border-gray-300 bg-white px-3 py-1.5 text-xs font-medium text-gray-700 hover:bg-gray-50 disabled:cursor-not-allowed disabled:opacity-50"
                    >
                      {isOpening ? 'Loading…' : isSelected ? 'Reload' : 'View Scan'}
                    </button>
                  </div>
                </li>
              )
            })}
          </ul>
        )}

        {openError && (
          <div className="rounded-lg border border-red-200 bg-red-50 p-3 text-sm text-red-800">
            {openError}
          </div>
        )}
      </div>

      {selected && (
        <SelectedScanDetails
          key={selected.result.scan_id ?? selected.repoUrl}
          result={selected.result}
          repoUrl={selected.repoUrl}
          createdAt={selected.createdAt}
        />
      )}
    </div>
  )
}