import type { ComponentRow, ScanSummary } from './api/scan'
import { scoreLabel, summarizeComponents } from './scanPresentation'

type SecuritySummaryProps = {
  components: ComponentRow[]
  vulnsOk: boolean
  summary?: ScanSummary
}

export default function SecuritySummary({ components, vulnsOk, summary }: SecuritySummaryProps) {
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
  return (
    <div className="space-y-4">
      <div className="rounded-lg border border-gray-200 bg-gray-50 px-4 py-3">
        <p className="text-sm font-medium text-gray-600">Security Posture</p>
        <p className="font-semibold text-gray-900">{posture}</p>
        <p className="mt-1 text-xs text-gray-600">
          {vulnerable} flagged · {clear} with no known vulnerabilities · {unassessed} not assessed
          {unknown > 0 && ` · ${unknown} with unknown severity`}
        </p>
        <p className="mt-1 text-xs text-gray-600">Highest component risk score: {scoreLabel(maxScore, components.some((c) => c.risk_score === maxScore && c.risk_score_estimated))}</p>
        <p className="mt-1 text-xs text-gray-500">A scan is not a guarantee that a project is secure.</p>
      </div>
      <div className="grid grid-cols-2 gap-3 sm:grid-cols-4">
        <div className="rounded-lg border border-gray-200 bg-white p-3 text-center">
          <p className="text-xs text-gray-500">Total packages</p><p className="text-2xl font-bold">{components.length}</p>
        </div>
        {bands.map(([band, , color]) => (
          <div key={band} className="rounded-lg border border-gray-200 bg-white p-3 text-center">
            <p className={`text-xs font-medium ${color}`}>{band === 'None' ? 'No known vulnerabilities' : band}</p>
            <p className={`text-xl font-bold ${color}`}>{band === 'None' ? clear : counts[band] ?? 0}</p>
          </div>
        ))}
      </div>
      {components.length > 0 && (
        <div className="space-y-1.5">
          <p className="text-xs text-gray-600">Component severity breakdown</p>
          <div className="flex h-2 w-full overflow-hidden rounded-full bg-gray-200" aria-hidden="true">
            {bands.map(([band, color]) => <div key={band} className={color} title={`${counts[band] ?? 0} ${band}`} style={{width: `${(counts[band] ?? 0) / components.length * 100}%`}} />)}
          </div>
        </div>
      )}
      {summary && <p className="text-xs text-gray-600">Matched vulnerability associations: {Object.values(summary.vulnerabilities_by_band).reduce((a, b) => a + b, 0)} · Scan findings: {summary.findings_count}</p>}
    </div>
  )
}
