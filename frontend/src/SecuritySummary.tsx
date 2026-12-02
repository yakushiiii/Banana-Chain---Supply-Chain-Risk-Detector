import type { ComponentRow, ScanSummary } from './api/scan'
import RiskVisualizations from './RiskVisualizations'
import { scoreBand, scoreLabel, summarizeComponents } from './scanPresentation'

type SecuritySummaryProps = {
  components: ComponentRow[]
  vulnsOk: boolean
  summary?: ScanSummary
  selectedSeverity: string
  onSelectSeverity: (band: string) => void
}

export default function SecuritySummary({ components, vulnsOk, summary, selectedSeverity, onSelectSeverity }: SecuritySummaryProps) {
  const { counts, vulnerable, clear, unassessed, unknown } = summarizeComponents(components, vulnsOk)
  const bands = [
    ['Critical', 'bg-red-500', 'text-red-700'],
    ['High', 'bg-orange-500', 'text-orange-700'],
    ['Medium', 'bg-yellow-400', 'text-yellow-700'],
    ['Low', 'bg-blue-400', 'text-blue-700'],
    ['Negligible', 'bg-blue-300', 'text-blue-700'],
    ['Unknown', 'bg-gray-400', 'text-gray-700'],
    ['None', 'bg-green-500', 'text-green-700'],
    ['Not checked', 'bg-gray-200', 'text-gray-700'],
  ]
  const worst = bands.slice(0, 5).find(([band]) => (counts[band] ?? 0) > 0)?.[0]
  const posture = !vulnsOk ? 'Assessment incomplete' : components.length === 0 ? 'No dependencies detected'
    : worst ? `${worst} risk detected` : vulnerable > 0 || unknown > 0 ? 'Vulnerabilities or unknown severity detected'
    : unassessed > 0 ? 'Some components not assessed' : 'No known vulnerabilities detected'
  const knownScores = components.flatMap((c) => c.risk_score == null || c.assessment_status === 'not_assessed' ? [] : [c.risk_score])
  const maxScore = vulnsOk ? summary?.max_score ?? (knownScores.length ? knownScores.reduce((a, b) => Math.max(a, b)) : null) : null
  const highestBand = scoreBand(maxScore)
  const highestColor = bands.find(([band]) => band === highestBand)?.[2] ?? 'text-gray-900'
  const assessed = components.length - unassessed
  const coverage = components.length ? assessed / components.length * 100 : 0
  const fileCount = components.filter(c => c.type === 'file').length
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-200 bg-gray-50 px-4 py-3">
        <p className="text-sm font-medium text-gray-600">Security Posture</p>
        <p className="font-semibold text-gray-900">{posture}</p>
        <p className="mt-1 text-xs text-gray-600">
          {vulnerable} flagged · {clear} with no known vulnerabilities · {unassessed} not assessed
          {unknown > 0 && ` · ${unknown} with unknown severity`}
        </p>
        <p className="mt-1 text-xs text-gray-500">A scan is not a guarantee that a project is secure.</p>
      </div>
      <div className="grid grid-cols-2 gap-3">
        <div className="rounded-lg border border-gray-200 bg-white p-3">
          <p className="text-xs text-gray-500">Total components</p><p className="text-2xl font-bold">{components.length}</p>
          {fileCount > 0 && <p className="text-xs text-gray-500">Includes {fileCount} detected {fileCount === 1 ? 'file' : 'files'}</p>}
        </div>
        <div className="rounded-lg border border-gray-200 bg-white p-3">
          <p className="text-xs text-gray-500">Highest assessed risk</p>
          <p className={`text-2xl font-bold ${highestColor}`}>{scoreLabel(maxScore)}</p>
          {highestBand && <p className={`text-xs font-medium ${highestColor}`}>{highestBand === 'None' ? 'No scored risk detected' : highestBand}</p>}
          {maxScore != null && components.some(c => c.risk_score === maxScore && c.risk_score_estimated) && <p className="text-xs text-gray-500">Estimated</p>}
        </div>
      </div>
      <section aria-label="Severity breakdown">
        <h3 className="mb-2 text-sm font-semibold text-gray-900">Component severity breakdown</h3>
        <div className="grid grid-cols-3 gap-2 sm:grid-cols-6">
          {bands.slice(0, 6).map(([band, , color]) => {
            const selected = selectedSeverity === band
            return <button key={band} type="button" aria-pressed={selected} aria-controls="scan-components"
              aria-label={`Filter components by ${band} severity (${counts[band] ?? 0})`}
              disabled={assessed === 0} onClick={() => onSelectSeverity(band)}
              className={`rounded-md border p-2 text-center transition-colors focus-visible:outline-2 focus-visible:outline-indigo-600 disabled:cursor-default ${selected ? 'border-indigo-600 bg-indigo-50 ring-1 ring-indigo-600' : 'border-gray-200 bg-white enabled:cursor-pointer enabled:hover:border-indigo-400 enabled:hover:bg-gray-50'}`}>
              <span className={`block text-xs font-medium ${color}`}>{band}</span>
              <span className={`block text-lg font-bold ${color}`}>{counts[band] ?? 0}</span>
            </button>
          })}
        </div>
        {assessed > 0 && <p className="mt-1.5 text-xs text-gray-500">Select a severity to filter the components below; select it again to clear.</p>}
      </section>
      <section aria-label="Assessment coverage" className="rounded-lg border border-gray-200 p-3 space-y-2">
        <div className="flex flex-wrap items-center justify-between gap-2">
          <h3 className="text-sm font-semibold text-gray-900">Assessment coverage</h3>
          <p className="text-xs text-gray-600">{assessed} of {components.length} assessed{components.length > 0 && ` (${coverage.toFixed(1)}%)`}</p>
        </div>
        {components.length > 0 && <div className="flex h-2.5 w-full overflow-hidden rounded-full bg-gray-200" aria-hidden="true">
          <div className="bg-indigo-500" title={`${assessed} assessed`} style={{ width: `${coverage}%` }} />
          <div className="bg-gray-300" title={`${unassessed} not assessed`} style={{ width: `${100 - coverage}%` }} />
        </div>}
        <div className="grid grid-cols-3 divide-x divide-gray-200 py-2 text-center">
          <div className="px-1 sm:px-3"><p className="text-xl font-semibold text-red-700">{vulnerable}</p><p className="text-xs text-gray-600">Flagged</p></div>
          <div className="px-1 sm:px-3"><p className="text-xl font-semibold text-green-700">{clear}</p><p className="text-xs text-gray-600">No known vulnerabilities</p></div>
          <div className="px-1 sm:px-3"><p className="text-xl font-semibold text-gray-700">{unassessed}</p><p className="text-xs text-gray-600">Not assessed</p></div>
        </div>
        <p className="text-xs text-gray-500">Unknown severity is shown in the severity breakdown, not counted as a clean result.</p>
      </section>
      <RiskVisualizations components={components} vulnsOk={vulnsOk} />
      {summary && <p className="text-xs text-gray-600">Matched vulnerability associations: {Object.values(summary.vulnerabilities_by_band).reduce((a, b) => a + b, 0)} · Scan findings: {summary.findings_count}</p>}
    </div>
  )
}
