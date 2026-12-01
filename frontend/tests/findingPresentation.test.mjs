import assert from 'node:assert/strict'
import { test } from 'node:test'
import { distinctFindings, findingGroups, findingScore, packageIdentity, summarizeFindings } from '../src/findingPresentation.ts'
import { pageBounds } from '../src/scanPresentation.ts'

const base = { name: 'brace-expansion', version: '1.1.12', purl: 'pkg:npm/brace-expansion@1.1.12', vuln_id: 'GHSA-example', aliases: ['CVE-EXAMPLE'], severity: 'Medium', cvss: 5.3, fixed_in: ['1.1.16'], recommended_upgrade: '1.1.16' }
const other = { ...base, version: '2.0.2', purl: 'pkg:npm/brace-expansion@2.0.2', fixed_in: ['2.1.2'], recommended_upgrade: '2.1.2' }
const critical = { ...base, name: 'proxy-addr', version: '2.0.7', purl: 'pkg:npm/proxy-addr@2.0.7', vuln_id: 'GHSA-other', aliases: ['CVE-OTHER'], severity: 'Critical', cvss: 9.1, fixed_in: ['2.0.8'], recommended_upgrade: '2.0.8' }
const filters = { search: '', severity: 'all', fix: 'all', sort: 'risk' }

test('identical records are combined without mutating the raw data', () => {
  const input = [critical, { ...critical }, base, other]
  const snapshot = JSON.stringify(input)
  const rows = distinctFindings(input)
  assert.equal(rows.length, 3)
  assert.equal(rows[0].matches, 2)
  assert.deepEqual(summarizeFindings(rows), { advisoryCount: 2, packageCount: 2, fixCount: 3, rawCount: 4 })
  assert.equal(JSON.stringify(input), snapshot)
})
test('affected versions share a group but retain separate fixes', () => {
  const [group] = findingGroups(distinctFindings([base, other]), filters)
  assert.deepEqual(group.versions, ['1.1.12', '2.0.2'])
  assert.deepEqual(group.entries.map(e => e.finding.recommended_upgrade), ['1.1.16', '2.1.2'])
  assert.match(group.fixLabel, /per-version/)
})
test('conflicting remediation data and unknown advisories are never collapsed', () => {
  const rows = distinctFindings([base, { ...base, fixed_in: ['1.1.17'] }, { ...base, vuln_id: null }, { ...base, vuln_id: null }])
  assert.equal(rows.length, 4)
  assert.equal(findingGroups(rows, filters).length, 3)
  assert.equal(distinctFindings([{ ...base, normalized_cvss: null }, base]).length, 2)
})
test('package identities preserve namespaces, ecosystems, qualifiers and subpaths', () => {
  assert.equal(packageIdentity({ ...base, purl: 'pkg:npm/%40scope/lib@1.0?arch=x#sub' }), 'pkg:npm/%40scope/lib?arch=x#sub')
  assert.equal(packageIdentity({ ...base, purl: 'pkg:npm/@scope/lib' }), 'pkg:npm/@scope/lib')
  assert.equal(findingGroups(distinctFindings([base, { ...base, purl: 'pkg:pypi/brace-expansion@1.1.12' }, { ...base, purl: null }, { ...other, purl: null }]), filters).length, 4)
  assert.equal(findingGroups(distinctFindings([base, { ...base, vuln_id: 'different' }]), filters).length, 2)
})
test('search and severity and reported-fix filters combine at the individual finding level', () => {
  const noFix = { ...other, fixed_in: [], recommended_upgrade: null }
  const rows = distinctFindings([base, noFix, critical])
  assert.equal(findingGroups(rows, { ...filters, search: ' cve-example ', severity: 'Medium', fix: 'reported' })[0].entries.length, 1)
  assert.deepEqual(findingGroups(rows, { ...filters, search: '2.0.2', fix: 'unreported' })[0].versions, ['2.0.2'])
  assert.equal(findingGroups(rows, { ...filters, search: 'CVE-EXAMPLE', severity: 'Critical' }).length, 0)
})
test('highest CVSS is sorted first, unknown scores last, with name sorting available', () => {
  const unknown = { ...base, name: 'aaa', purl: 'pkg:npm/aaa@1.1.12', normalized_cvss: null, severity: 'Unknown' }
  const rows = distinctFindings([base, unknown, critical])
  assert.deepEqual(findingGroups(rows, filters).map(g => g.name), ['proxy-addr', 'brace-expansion', 'aaa'])
  assert.deepEqual(findingGroups(rows, { ...filters, sort: 'name' }).map(g => g.name), ['aaa', 'brace-expansion', 'proxy-addr'])
  assert.equal(findingScore(unknown), null)
  assert.equal(findingScore({ ...base, cvss: 11 }), null)
  assert.equal(findingScore({ ...base, cvss: 0 }), 0)
})
test('long result sets paginate groups without losing findings', () => {
  const rows = distinctFindings(Array.from({ length: 27 }, (_, i) => ({ ...base, vuln_id: `GHSA-${i}` })))
  const groups = findingGroups(rows, filters)
  const { start, end, pages } = pageBounds(groups.length, 3, 10)
  assert.equal(pages, 3)
  assert.equal(groups.slice(start, end).length, 7)
  assert.equal(findingGroups([], filters).length, 0)
})
