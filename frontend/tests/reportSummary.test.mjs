import assert from 'node:assert/strict'
import { test } from 'node:test'
import { reportSummary } from '../src/scanReportText.ts'
const base = { name: 'demo', version: '1', type: 'library', purl: 'pkg:npm/demo@1', vuln_count: 0, severity: 'None', rank: 0 }
const finding = { purl: base.purl, name: base.name, version: base.version, vuln_id: 'CVE-example', severity: 'Critical', cvss: 9, aliases: [], fixed_in: ['2'] }
const result = (components, findings = [], extra = {}) => ({ components, component_count: components.length, findings, vulns_ok: true, ...extra })
test('singular critical match, reported fix and coverage', () => {
  assert.equal(reportSummary(result([{ ...base, vuln_count: 1, severity: 'Critical' }], [finding])), '1 component scanned, 1 assessed. 1 critical vulnerability found. Fixes are reported for 1 of 1. 0 components could not be assessed.')
})
test('clean assessment never hides unchecked components', () => {
  const text = reportSummary(result([base, { ...base, vuln_count: null, assessment_status: 'not_assessed' }]))
  assert.match(text, /2 components scanned, 1 assessed/); assert.match(text, /No known vulnerabilities/); assert.match(text, /1 component could not be assessed/)
})
test('partial and empty results use explicit wording', () => {
  assert.match(reportSummary(result([], [])), /No dependencies were detected/)
  const text = reportSummary(result([base], [], { status: 'partial', vulns_ok: false }))
  assert.match(text, /1 component scanned, 0 assessed/); assert.match(text, /assessment was incomplete/); assert.doesNotMatch(text, /No known vulnerabilities/)
})
test('duplicate findings and mixed severity are handled deterministically', () => {
  const other = { ...finding, vuln_id: 'CVE-other', severity: 'High', fixed_in: [] }
  const text = reportSummary(result([{ ...base, vuln_count: 2, severity: 'Critical' }], [finding, finding, other]))
  assert.match(text, /2 vulnerabilities found \(1 critical, 1 high\)/); assert.match(text, /Highest reported severity: critical/); assert.match(text, /Fixes are reported for 1 of 2/)
})
test('persisted association count is not confused with detailed fix denominator', () => {
  const text = reportSummary(result([base], [finding], { summary: { vulnerabilities_by_band: { critical: 2 } } }))
  assert.match(text, /2 critical vulnerabilities found/); assert.match(text, /1 of 1 distinct detailed findings/)
})
