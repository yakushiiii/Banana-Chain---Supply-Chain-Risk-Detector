import { Fragment, useMemo, useState } from 'react'
import type { Dispatch, SetStateAction } from 'react'
import type { ComponentRow } from './api/scan'
import { componentName, componentSeverity, filterComponents, pageBounds, scoreLabel, shortVersion, summarizeComponents } from './scanPresentation'
import type { ComponentTab, ComponentView } from './scanPresentation'
import VulnerabilityDetails from './VulnerabilityDetails'

type SortKey = 'name' | 'vuln_count' | 'severity' | 'risk_score'

const FILTERS = ['Critical', 'High', 'Medium', 'Low', 'Negligible', 'Unknown', 'None', 'Not checked']

const BADGE: Record<string, string> = {
  Critical: 'bg-red-100 text-red-800 ring-red-600/30',
  High: 'bg-orange-100 text-orange-800 ring-orange-600/30',
  Medium: 'bg-yellow-100 text-yellow-800 ring-yellow-600/30',
  Low: 'bg-blue-100 text-blue-800 ring-blue-600/30',
  Negligible: 'bg-blue-50 text-blue-700 ring-blue-400/30',
  Unknown: 'bg-gray-100 text-gray-700 ring-gray-400/30',
  None: 'bg-green-100 text-green-800 ring-green-600/30',
  'Not checked': 'bg-gray-50 text-gray-500 ring-gray-300/30',
}

function VersionCell({ version }: { version: string | null }) {
  const [copyStatus, setCopyStatus] = useState('')
  const label = shortVersion(version)
  if (!version || label === version) return <span>{label}</span>
  const copy = async () => {
    try {
      await navigator.clipboard.writeText(version)
      setCopyStatus('Copied')
    } catch {
      setCopyStatus('Select the full hash to copy manually.')
    }
  }
  return <details>
    <summary title={version} className="cursor-pointer font-mono text-xs underline decoration-dotted focus-visible:outline-2 focus-visible:outline-indigo-600">{label}</summary>
    <p className="mt-1 break-all font-mono text-xs select-all">{version}</p>
    <button type="button" aria-label="Copy full commit hash" onClick={copy} className="mt-1 rounded border border-gray-300 px-2 py-0.5 text-xs hover:bg-gray-100">Copy</button>
    <p role="status" className="text-xs">{copyStatus}</p>
  </details>
}

export default function ResultsTable({ components, vulnsOk = true, view, setView }: {
  components: ComponentRow[]; vulnsOk?: boolean; view: ComponentView; setView: Dispatch<SetStateAction<ComponentView>>
}) {
  const { filter, tab, search, page, expanded } = view
  const [pageSize, setPageSize] = useState(10)
  const updateView = (changes: Partial<ComponentView>) => setView(old => ({ ...old, ...changes }))
  const changeFilters = (changes: Partial<ComponentView>) => updateView({ ...changes, page: 1, expanded: null })
  const { vulnerable, unassessed } = summarizeComponents(components, vulnsOk)
  const tabs: { id: ComponentTab; label: string; count: number }[] = [
    { id: 'assessed', label: 'Assessed', count: components.length - unassessed },
    { id: 'vulnerable', label: 'Vulnerable', count: vulnerable },
    { id: 'unassessed', label: 'Not assessed', count: unassessed },
    { id: 'all', label: 'All', count: components.length },
  ]
  const resetPage = () => changeFilters({})
  const [sortKey, setSortKey] = useState<SortKey>('severity')
  const [desc, setDesc] = useState(true)

  const rows = useMemo(() => {
    const normalized = components.map((c) => !vulnsOk || componentSeverity(c) === 'Not checked'
      ? { ...c, severity: 'Not checked', vuln_count: null, risk_score: null, rank: -2 } : c)
    const shown = filterComponents(normalized, vulnsOk, tab, filter, search)
    const value = (c: ComponentRow) =>
      sortKey === 'name' ? componentName(c).toLowerCase() : sortKey === 'vuln_count' ? (c.vuln_count ?? -1) : sortKey === 'risk_score' ? (c.risk_score ?? -1) : c.rank
    return [...shown].sort((a, b) => {
      const x = value(a)
      const y = value(b)
      if (x < y) return desc ? 1 : -1
      if (x > y) return desc ? -1 : 1
      return sortKey === 'severity' && desc ? (b.vuln_count ?? -1) - (a.vuln_count ?? -1) : 0
    })
  }, [components, filter, sortKey, desc, vulnsOk, tab, search])

  const { pages, current, start, end } = pageBounds(rows.length, page, pageSize)

  const clickHeader = (key: SortKey) => {
    resetPage()
    if (key === sortKey) {
      setDesc(!desc)
    } else {
      setSortKey(key)
      setDesc(key !== 'name') // numbers start worst-first, names start A-Z
    }
  }

  const arrow = (key: SortKey) => (key === sortKey ? (desc ? ' ▼' : ' ▲') : '')

  return (
    <div id="scan-components" className="mt-4">
      <h3 className="text-base font-semibold text-gray-900">Components</h3>
      <div className="mt-2 flex flex-wrap gap-2" aria-label="Component assessment filter">
        {tabs.map(t => <button key={t.id} type="button" aria-pressed={tab === t.id}
          onClick={() => changeFilters({ tab: t.id, filter: 'all' })}
          className={`rounded-md border px-3 py-2 text-sm font-medium ${tab === t.id ? 'border-indigo-600 bg-indigo-50 text-indigo-700' : 'border-gray-200 text-gray-600 hover:bg-gray-50'}`}>
          {t.label} ({t.count})
        </button>)}
      </div>
      {tab === 'assessed' && unassessed > 0 && <p className="mt-2 text-xs text-gray-500">{unassessed} unassessed components hidden. Select Not assessed or All to view them.</p>}
      <div className="mt-3 flex flex-wrap items-center gap-3">
        <input type="search" aria-label="Search components" placeholder="Search name, version or package ID…" value={search}
          onChange={e => changeFilters({ search: e.target.value })} className="min-w-40 flex-1 rounded-lg border border-gray-300 px-3 py-2 text-sm" />
        <label className="flex items-center gap-2 text-sm text-gray-700">
          Severity
          <select value={filter} onChange={e => changeFilters({ filter: e.target.value })} className="rounded-lg border border-gray-300 px-2 py-1.5 text-sm">
            <option value="all">All</option>
            {FILTERS.filter(f => tab === 'all' || (tab === 'unassessed' ? f === 'Not checked' : f !== 'Not checked' && (tab !== 'vulnerable' || f !== 'None'))).map(f => <option key={f} value={f}>{f}</option>)}
          </select>
        </label>
        <label className="flex items-center gap-2 text-sm text-gray-700">
          Per page
          <select value={pageSize} onChange={e => { setPageSize(Number(e.target.value)); resetPage() }} className="rounded-lg border border-gray-300 px-2 py-1.5 text-sm">
            {[10, 25, 50].map(size => <option key={size} value={size}>{size}</option>)}
          </select>
        </label>
      </div>
      <p className="mt-2 text-xs text-gray-600" aria-live="polite">Showing {rows.length ? start + 1 : 0}–{end} of {rows.length} matching components ({components.length} total)</p>

      <div className="mt-3 overflow-x-auto rounded-lg border border-gray-200">
        <table className="min-w-full divide-y divide-gray-200 text-sm">
          <thead className="bg-gray-50 text-left text-gray-600">
            <tr>
              <th className="cursor-pointer px-3 py-2 font-medium" onClick={() => clickHeader('name')}>
                Name{arrow('name')}
              </th>
              <th className="px-3 py-2 font-medium">Version</th>
              <th className="px-3 py-2 font-medium">Type</th>
              <th className="cursor-pointer px-3 py-2 font-medium" onClick={() => clickHeader('vuln_count')}>
                Vulnerabilities{arrow('vuln_count')}
              </th>
              <th className="cursor-pointer px-3 py-2 font-medium" onClick={() => clickHeader('severity')}>
                Severity{arrow('severity')}
              </th>
              <th className="cursor-pointer px-3 py-2 font-medium" onClick={() => clickHeader('risk_score')}>
                Risk score{arrow('risk_score')}
              </th>
            </tr>
          </thead>
          <tbody className="divide-y divide-gray-100 bg-white">
            {rows.slice(start, end).map((c, i) => {
              const key = `${c.purl ?? c.name}-${start + i}`
              const isExpanded = expanded === key
              return <Fragment key={key}>
              <tr>
                <td className="max-w-64 break-words px-3 py-2 font-medium text-gray-900" title={c.purl ?? componentName(c)}>
                  {componentName(c)}
                </td>
                <td className="max-w-40 break-all px-3 py-2 text-gray-600"><VersionCell key={c.version ?? ''} version={c.version} /></td>
                <td className="px-3 py-2 text-gray-600">{c.type}</td>
                <td className="px-3 py-2 text-gray-900">
                  {c.vuln_count ?? 'N/A'}
                  {vulnsOk && (c.vuln_count ?? 0) > 0 && (c.vulnerabilities?.length ? (
                    <button type="button" aria-expanded={isExpanded} onClick={() => updateView({ expanded: isExpanded ? null : key })} className="mt-1 block cursor-pointer text-xs font-medium text-indigo-700 underline">
                      {isExpanded ? 'Hide details' : 'View details'}
                    </button>
                  ) : <p className="text-xs text-gray-500">Details unavailable</p>)}
                </td>
                <td className="px-3 py-2">
                  <span
                    className={`rounded-full px-2.5 py-0.5 text-xs font-medium ring-1 ring-inset ${BADGE[c.severity] ?? BADGE.Unknown}`}
                  >
                    {c.severity}
                  </span>
                </td>
                <td className="px-3 py-2 text-gray-900">
                  {scoreLabel(c.risk_score, c.risk_score_estimated)}
                  {c.assessment_reason && <p className="mt-1 text-xs text-gray-500">{c.assessment_reason}</p>}
                </td>
              </tr>
              {isExpanded && !!c.vulnerabilities?.length && <tr><td colSpan={6} className="bg-gray-50 px-4 py-3">
                <p className="mb-2 text-sm font-semibold text-gray-900">Vulnerability details · {componentName(c)}</p>
                <div className="space-y-2">{c.vulnerabilities.map((finding, index) => <VulnerabilityDetails key={`${finding.vuln_id}-${index}`} finding={finding} />)}</div>
              </td></tr>}
              </Fragment>
            })}
            {rows.length === 0 && (
              <tr>
                <td colSpan={6} className="px-3 py-6 text-center text-gray-500">
                  {components.length === 0 ? "No dependencies detected." : "No components match this view. Try another tab or clear your filters."}
                </td>
              </tr>
            )}
          </tbody>
        </table>
      </div>
      {pages > 1 && <div className="mt-3 flex items-center justify-between gap-2 text-sm">
        <button type="button" disabled={current === 1} onClick={() => updateView({ page: current - 1, expanded: null })} className="rounded border border-gray-300 px-3 py-1.5 disabled:opacity-40">Previous</button>
        <span className="text-gray-600">Page {current} of {pages}</span>
        <button type="button" disabled={current === pages} onClick={() => updateView({ page: current + 1, expanded: null })} className="rounded border border-gray-300 px-3 py-1.5 disabled:opacity-40">Next</button>
      </div>}
    </div>
  )
}