import { Fragment, useMemo, useState } from 'react'
import type { ScanResult } from './api/scan'
import { distinctFindings, FINDING_BANDS, findingBand, findingGroups, findingScore, summarizeFindings } from './findingPresentation'
import type { FindingFilters } from './findingPresentation'
import { isPartial, pageBounds, scoreLabel, shortVersion } from './scanPresentation'
import VulnerabilityDetails from './VulnerabilityDetails'

const DEFAULT_FILTERS: FindingFilters = { search: '', severity: 'all', fix: 'all', sort: 'risk' }
const BADGE: Record<string, string> = {
  Critical: 'bg-red-100 text-red-800 ring-red-600/30',
  High: 'bg-orange-100 text-orange-800 ring-orange-600/30',
  Medium: 'bg-yellow-100 text-yellow-800 ring-yellow-600/30',
  Low: 'bg-blue-100 text-blue-800 ring-blue-600/30',
  Negligible: 'bg-blue-50 text-blue-700 ring-blue-400/30',
  Unknown: 'bg-gray-100 text-gray-700 ring-gray-400/30',
  None: 'bg-gray-100 text-gray-700 ring-gray-400/30',
}

export default function ScanFindings({ result }: { result: ScanResult }) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const [filters, setFilters] = useState(DEFAULT_FILTERS)
  const [page, setPage] = useState(1)
  const [pageSize, setPageSize] = useState(10)
  const [open, setOpen] = useState(true)
  const rows = useMemo(() => distinctFindings(result.findings ?? []), [result.findings])
  const groups = useMemo(() => findingGroups(rows, filters), [rows, filters])
  const summary = summarizeFindings(rows)
  const totalGroups = useMemo(() => findingGroups(rows, DEFAULT_FILTERS).length, [rows])
  const { pages, current, start, end } = pageBounds(groups.length, page, pageSize)
  const changeFilters = (changes: Partial<FindingFilters>) => {
    setFilters(old => ({ ...old, ...changes }))
    setPage(1)
    setExpanded(null)
  }
  const changePage = (next: number) => { setPage(next); setExpanded(null) }
  const fileFindings = result.scan_findings ?? []
  return (
    <div className="space-y-4">
      <section aria-label="Vulnerability findings" className="rounded-lg border border-gray-200">
        <button type="button" aria-expanded={open} aria-controls="vulnerability-findings-body" onClick={() => setOpen(!open)} className="flex w-full items-center justify-between gap-3 p-3 text-left hover:bg-gray-50">
          <span>
            <span className="block text-base font-semibold text-gray-900">Vulnerability findings</span>
            <span className="mt-1 block text-xs text-gray-500">{result.findings == null ? 'Detailed vulnerability data unavailable' : `${summary.advisoryCount} advisory IDs · ${totalGroups} package/advisory groups · ${rows.length} distinct findings`}</span>
          </span>
          <span className="shrink-0 text-sm text-indigo-700">{open ? 'Hide ▲' : 'Show ▼'}</span>
        </button>
        {isPartial(result) && <p className="mx-3 mb-3 rounded border border-yellow-200 bg-yellow-50 p-2 text-xs text-yellow-800">Vulnerability assessment is incomplete; the findings shown may be incomplete.</p>}
        {open && <div id="vulnerability-findings-body" className="space-y-3 border-t border-gray-200 p-3">
          {rows.length === 0 ? (
            <p className="text-sm text-gray-600">{isPartial(result) ? 'Vulnerability results are unavailable or incomplete.' : result.findings == null ? 'Detailed vulnerability data is unavailable.' : 'No vulnerability matches were returned.'}</p>
          ) : <>
            <div className="grid grid-cols-2 gap-2 sm:grid-cols-3">
              {[
                ['Unique advisory IDs', summary.advisoryCount],
                ['Affected package identities', summary.packageCount],
                ['Findings with reported fixes', summary.fixCount],
              ].map(([label, value]) => <div key={label} className="rounded-md border border-gray-200 p-2.5">
                <p className="text-xs text-gray-500">{label}</p><p className="text-xl font-semibold text-gray-900">{value}</p>
              </div>)}
            </div>
            <p className="text-xs text-gray-500">{summary.rawCount} raw Grype matches · {rows.length} distinct display findings. Identical matches are combined; affected versions and their fixes are preserved. Reports may include unmapped advisories.</p>
            <div className="flex flex-wrap gap-2" aria-label="Vulnerability severity filter">
              {['all', ...FINDING_BANDS].map(band => {
                const count = band === 'all' ? rows.length : rows.filter(r => findingBand(r.finding) === band).length
                return <button key={band} type="button" aria-pressed={filters.severity === band} onClick={() => changeFilters({ severity: band })}
                  className={`rounded-md border px-2.5 py-1.5 text-xs font-medium ${filters.severity === band ? 'border-indigo-600 bg-indigo-50 text-indigo-700' : 'border-gray-200 text-gray-600 hover:bg-gray-50'}`}>
                  {band === 'all' ? 'All' : band} ({count})
                </button>
              })}
            </div>
            <div className="flex flex-wrap items-center gap-3">
              <input type="search" aria-label="Search vulnerability findings" value={filters.search} onChange={e => changeFilters({ search: e.target.value })} placeholder="Search package, CVE or advisory…" className="min-w-40 flex-1 rounded-lg border border-gray-300 px-3 py-2 text-sm" />
              <label className="flex items-center gap-2 text-sm text-gray-700">Fix
                <select value={filters.fix} onChange={e => changeFilters({ fix: e.target.value })} className="rounded-lg border border-gray-300 px-2 py-1.5 text-sm">
                  <option value="all">All</option><option value="reported">Reported fix</option><option value="unreported">No reported fix</option>
                </select>
              </label>
              <label className="flex items-center gap-2 text-sm text-gray-700">Sort
                <select value={filters.sort} onChange={e => changeFilters({ sort: e.target.value })} className="rounded-lg border border-gray-300 px-2 py-1.5 text-sm">
                  <option value="risk">Highest CVSS</option><option value="name">Package name</option>
                </select>
              </label>
              <label className="flex items-center gap-2 text-sm text-gray-700">Per page
                <select value={pageSize} onChange={e => { setPageSize(Number(e.target.value)); changePage(1) }} className="rounded-lg border border-gray-300 px-2 py-1.5 text-sm">
                  {[10, 25, 50].map(size => <option key={size} value={size}>{size}</option>)}
                </select>
              </label>
            </div>
            <p aria-live="polite" className="text-xs text-gray-600">Showing {groups.length ? start + 1 : 0}–{end} of {groups.length} matching groups ({totalGroups} total)</p>
            <div className="overflow-x-auto rounded-lg border border-gray-200">
              <table className="min-w-full divide-y divide-gray-200 text-left text-sm">
                <thead className="bg-gray-50 text-gray-600"><tr>
                  <th scope="col" className="p-2">Component / advisory</th><th scope="col" className="p-2">Severity</th><th scope="col" className="p-2">Highest CVSS</th><th scope="col" className="p-2">Reported fixes</th>
                </tr></thead>
                <tbody className="divide-y divide-gray-100">
                  {groups.slice(start, end).map(group => {
                    const isExpanded = expanded === group.key
                    const candidate = group.entries[0].finding.recommended_upgrade
                    const commonCandidate = candidate && group.entries.every(e => e.finding.recommended_upgrade === candidate) ? candidate : null
                    const estimated = group.maxScore !== null && group.entries.filter(e => findingScore(e.finding) === group.maxScore).every(e => e.finding.cvss_estimated)
                    return <Fragment key={group.key}><tr>
                      <td className="max-w-64 break-words p-2">
                        <p className="font-medium text-gray-900" title={group.entries[0].finding.purl ?? undefined}>{group.name}</p>
                        <p className="text-xs text-gray-500">{group.versions.length === 1 ? shortVersion(group.versions[0]) : `${group.versions.length} affected versions`} · {group.advisory ?? 'Unknown advisory'}</p>
                        {!!group.aliases.length && <p className="text-xs text-gray-500">{group.aliases.join(', ')}</p>}
                        {group.rawCount > group.entries.length && <p className="text-xs text-gray-500">{group.rawCount} raw matches</p>}
                        <button type="button" aria-expanded={isExpanded} onClick={() => setExpanded(isExpanded ? null : group.key)} className="mt-1 text-xs font-medium text-indigo-700 underline">{isExpanded ? 'Hide details' : 'View details'}</button>
                      </td>
                      <td className="p-2"><span className={`rounded-full px-2 py-0.5 text-xs font-medium ring-1 ring-inset ${BADGE[group.severity]}`}>{group.severity}</span></td>
                      <td className="p-2">{scoreLabel(group.maxScore, estimated)}</td>
                      <td className="max-w-40 break-words p-2">{group.fixLabel}{commonCandidate && <p className="mt-1 text-xs text-indigo-700">Upgrade candidate: {commonCandidate}</p>}</td>
                    </tr>
                    {isExpanded && <tr><td colSpan={4} className="space-y-2 bg-gray-50 px-4 py-3">
                      {group.entries.map(entry => <div key={entry.key}>
                        <p className="break-all text-sm font-semibold text-gray-900">Installed version: {entry.finding.version ?? 'Unknown'}{entry.matches > 1 ? ` · ${entry.matches} raw matches` : ''}</p>
                        {group.entries.length === 1 ? <VulnerabilityDetails finding={entry.finding} /> : <details className="rounded border border-gray-200 bg-white p-2">
                          <summary className="cursor-pointer text-sm text-indigo-700">{entry.finding.fixed_in?.length ? `Reported fixes: ${entry.finding.fixed_in.join(', ')}` : 'No reported fix'} · View remediation</summary>
                          <VulnerabilityDetails finding={entry.finding} />
                        </details>}
                      </div>)}
                    </td></tr>}
                    </Fragment>
                  })}
                  {groups.length === 0 && <tr><td colSpan={4} className="p-6 text-center text-gray-500">No findings match these filters. <button type="button" className="text-indigo-700 underline" onClick={() => changeFilters(DEFAULT_FILTERS)}>Clear filters</button></td></tr>}
                </tbody>
              </table>
            </div>
            <div className="flex items-center justify-between gap-2 text-sm">
              <button type="button" disabled={current === 1} onClick={() => changePage(current - 1)} className="rounded border border-gray-300 px-3 py-1.5 disabled:opacity-40">Previous</button>
              <span className="text-gray-600">Page {current} of {pages}</span>
              <button type="button" disabled={current === pages} onClick={() => changePage(current + 1)} className="rounded border border-gray-300 px-3 py-1.5 disabled:opacity-40">Next</button>
            </div>
          </>}
        </div>}
      </section>
      {fileFindings.length > 0 && <section aria-label="Scan findings">
        <h3 className="text-base font-semibold text-gray-900">Scan findings</h3>
        <ul className="mt-2 space-y-2">
          {fileFindings.map((f, i) => <li key={`${f.kind}-${f.path}-${i}`} className="rounded border border-yellow-200 bg-yellow-50 p-3 text-sm text-gray-800">
            <p className="font-medium capitalize">{f.kind.replaceAll('_', ' ')} · {f.severity}</p>
            <p>{f.message}</p>
            {f.path && <p className="break-all font-mono text-xs">{f.path}</p>}
          </li>)}
        </ul>
      </section>}
    </div>
  )
}
