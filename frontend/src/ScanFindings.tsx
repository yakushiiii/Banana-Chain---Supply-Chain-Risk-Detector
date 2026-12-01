import { Fragment, useState } from 'react'
import type { ScanResult } from './api/scan'
import { isPartial, scoreLabel } from './scanPresentation'
import VulnerabilityDetails from './VulnerabilityDetails'

export default function ScanFindings({ result }: { result: ScanResult }) {
  const [expanded, setExpanded] = useState<string | null>(null)
  const findings = result.findings ?? []
  const fileFindings = result.scan_findings ?? []
  return (
    <div className="space-y-4">
      <section aria-label="Vulnerability findings">
        <h3 className="text-base font-semibold text-gray-900">Vulnerability findings</h3>
        <p className="mt-1 text-xs text-gray-500">Grype-reported matches; raw reports may include duplicate or unmapped advisories.</p>
        {findings.length === 0 ? (
          <p className="mt-2 text-sm text-gray-600">{isPartial(result) ? 'Vulnerability results are unavailable or incomplete.' : result.findings == null ? 'Detailed vulnerability data is unavailable.' : 'No vulnerability matches were returned.'}</p>
        ) : (
          <div className="mt-2 overflow-x-auto rounded-lg border border-gray-200">
            <table className="min-w-full divide-y divide-gray-200 text-left text-sm">
              <thead className="bg-gray-50 text-gray-600"><tr>
                <th className="p-2">Advisory</th><th className="p-2">Component</th><th className="p-2">Severity</th><th className="p-2">CVSS</th><th className="p-2">Fixed versions</th>
              </tr></thead>
              <tbody className="divide-y divide-gray-100">
                {findings.map((f, i) => {
                  const key = `${f.vuln_id}-${f.purl}-${i}`
                  const isExpanded = expanded === key
                  return <Fragment key={key}><tr>
                  <td className="p-2 font-medium">{f.vuln_id ?? 'Unknown'}{f.aliases?.length > 0 && <p className="text-xs text-gray-500">{f.aliases.join(', ')}</p>}</td>
                  <td className="p-2" title={f.purl ?? ''}>{f.name ?? 'Unknown'} {f.version ?? ''}</td>
                  <td className="p-2 capitalize">{f.severity_band ?? f.severity}</td>
                  <td className="p-2">{scoreLabel(f.normalized_cvss === undefined ? f.cvss : f.normalized_cvss, f.cvss_estimated)}</td>
                  <td className="p-2">
                    <p>{f.fixed_in?.length ? f.fixed_in.join(', ') : 'None reported'}</p>
                    <button type="button" aria-expanded={isExpanded} onClick={() => setExpanded(isExpanded ? null : key)} className="mt-1 cursor-pointer text-xs font-medium text-indigo-700 underline">
                      {isExpanded ? 'Hide remediation' : f.recommended_upgrade ? `Upgrade candidate: ${f.recommended_upgrade}` : 'View remediation'}
                    </button>
                  </td>
                </tr>
                {isExpanded && <tr><td colSpan={5} className="bg-gray-50 px-4 py-3"><VulnerabilityDetails finding={f} /></td></tr>}
                </Fragment>})}
              </tbody>
            </table>
          </div>
        )}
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
