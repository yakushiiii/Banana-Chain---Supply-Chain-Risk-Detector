import type { ComponentRow } from './api/scan'
import { scoreLabel, shortVersion } from './scanPresentation'
import {
  buildDonutSegments,
  ecosystemChartData,
  severityBadgeClass,
  severityChartData,
  topRiskyPackages,
} from './visualizationPresentation'

type RiskVisualizationsProps = {
  components: ComponentRow[]
  vulnsOk: boolean
}

const DONUT_RADIUS = 38
const DONUT_CIRCUMFERENCE = 2 * Math.PI * DONUT_RADIUS

export default function RiskVisualizations({ components, vulnsOk }: RiskVisualizationsProps) {
  const severitySlices = severityChartData(components, vulnsOk)
  const donutSegments = buildDonutSegments(severitySlices, DONUT_CIRCUMFERENCE)
  const ecosystemBars = ecosystemChartData(components)
  const riskyPackages = topRiskyPackages(components, vulnsOk, 5)
  const maxEcosystemCount = ecosystemBars.reduce((max, item) => Math.max(max, item.count), 0)

  const hasUnknownSeverity =
    vulnsOk &&
    components.some(
      (c) => c.assessment_status !== 'not_assessed' && c.vuln_count != null && c.severity === 'Unknown',
    )

  return (
    <section aria-label="Risk visualizations" className="grid grid-cols-1 gap-4 lg:grid-cols-3">
      {/* Severity Distribution Donut */}
      <div className="rounded-lg border border-gray-200 bg-white p-4">
        <h3 className="text-sm font-semibold text-gray-900">Severity distribution</h3>
        {components.length === 0 ? (
          <p className="mt-4 text-xs text-gray-500">No components to chart.</p>
        ) : (
          <div className="mt-3 flex flex-col items-center gap-4 sm:flex-row sm:items-start">
            <svg
              viewBox="0 0 100 100"
              className="h-28 w-28 shrink-0"
              role="img"
              aria-label={`Component severity chart across ${components.length} components`}
            >
              <circle
                cx="50"
                cy="50"
                r={DONUT_RADIUS}
                fill="none"
                stroke="#f3f4f6"
                strokeWidth="14"
              />
              {donutSegments.map((segment) => (
                <circle
                  key={segment.band}
                  cx="50"
                  cy="50"
                  r={DONUT_RADIUS}
                  fill="none"
                  stroke={segment.color}
                  strokeWidth="14"
                  strokeDasharray={segment.dashArray}
                  strokeDashoffset={segment.dashOffset}
                  transform="rotate(-90 50 50)"
                >
                  <title>
                    {segment.band}: {segment.count} ({segment.percent.toFixed(1)}%)
                  </title>
                </circle>
              ))}
              <text
                x="50"
                y="48"
                textAnchor="middle"
                className="fill-gray-900 text-base font-bold"
              >
                {components.length}
              </text>
              <text x="50" y="60" textAnchor="middle" className="fill-gray-500 text-[8px]">
                {vulnsOk ? 'total' : 'unchecked'}
              </text>
            </svg>

            <ul className="w-full space-y-1.5 text-xs">
              {severitySlices.map((slice) => (
                <li key={slice.band} className="flex items-center justify-between gap-2">
                  <span className="flex items-center gap-1.5 text-gray-700">
                    <span
                      className="inline-block h-2.5 w-2.5 shrink-0 rounded-full"
                      style={{ backgroundColor: slice.color }}
                      aria-hidden="true"
                    />
                    {slice.band}
                  </span>
                  <span className="font-medium text-gray-900">
                    {slice.count}{' '}
                    <span className="font-normal text-gray-500">
                      ({slice.percent.toFixed(0)}%)
                    </span>
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>

      {/* Components by Ecosystem Bar Chart */}
      <div className="rounded-lg border border-gray-200 bg-white p-4">
        <h3 className="text-sm font-semibold text-gray-900">Components by ecosystem</h3>
        {ecosystemBars.length === 0 ? (
          <p className="mt-4 text-xs text-gray-500">No components to group by ecosystem.</p>
        ) : (
          <ul className="mt-3 space-y-2.5 text-xs">
            {ecosystemBars.map((bar) => {
              const barWidth = maxEcosystemCount > 0 ? (bar.count / maxEcosystemCount) * 100 : 0
              const isNoPurl = bar.ecosystem === 'No PURL'
              return (
                <li key={bar.ecosystem} className="space-y-1">
                  <div className="flex items-center justify-between gap-2">
                    <span className="font-medium text-gray-800">{bar.ecosystem}</span>
                    <span className="text-gray-600">
                      {bar.count} ({bar.percent.toFixed(0)}%)
                    </span>
                  </div>
                  <div className="h-2 w-full overflow-hidden rounded-full bg-gray-100">
                    <div
                      className={`h-full rounded-full ${isNoPurl ? 'bg-gray-400' : 'bg-indigo-500'}`}
                      style={{ width: `${Math.max(barWidth, 3)}%` }}
                      title={`${bar.ecosystem}: ${bar.count} (${bar.percent.toFixed(1)}%)`}
                    />
                  </div>
                </li>
              )
            })}
          </ul>
        )}
      </div>

      {/* Top 5 Riskiest Packages */}
      <div className="rounded-lg border border-gray-200 bg-white p-4">
        <h3 className="text-sm font-semibold text-gray-900">Top 5 riskiest packages</h3>
        {!vulnsOk ? (
          <p className="mt-4 text-xs text-gray-500">
            Risk ranking is unavailable because vulnerability scanning did not complete.
          </p>
        ) : components.length === 0 ? (
          <p className="mt-4 text-xs text-gray-500">No dependencies detected.</p>
        ) : riskyPackages.length === 0 ? (
          <div className="mt-4 space-y-1 text-xs text-gray-500">
            <p>No vulnerable or scored-risk packages detected.</p>
            {hasUnknownSeverity && (
              <p>Components without a reported vulnerability count or risk score are not ranked.</p>
            )}
          </div>
        ) : (
          <ol className="mt-3 space-y-2 text-xs">
            {riskyPackages.map((pkg, idx) => (
              <li
                key={pkg.key}
                className="flex items-start justify-between gap-2 rounded-md border border-gray-100 bg-gray-50 px-2.5 py-2"
              >
                <div className="min-w-0">
                  <p className="truncate font-medium text-gray-900" title={pkg.name}>
                    {idx + 1}. {pkg.name}
                  </p>
                  <p className="mt-0.5 text-gray-500">
                    {shortVersion(pkg.version)}
                    {pkg.ecosystem !== 'No PURL' && ` · ${pkg.ecosystem}`}
                    {pkg.vulnCount != null &&
                      ` · ${pkg.vulnCount} ${pkg.vulnCount === 1 ? 'vuln' : 'vulns'}`}
                  </p>
                </div>
                <div className="flex shrink-0 flex-col items-end gap-1">
                  <span
                    className={`rounded-full px-2 py-0.5 text-[11px] font-medium ring-1 ring-inset ${severityBadgeClass(pkg.severity)}`}
                  >
                    {pkg.severity}
                  </span>
                  <span className="font-medium text-gray-700">
                    {scoreLabel(pkg.riskScore, pkg.riskScoreEstimated)}
                  </span>
                </div>
              </li>
            ))}
          </ol>
        )}
      </div>
    </section>
  )
}
