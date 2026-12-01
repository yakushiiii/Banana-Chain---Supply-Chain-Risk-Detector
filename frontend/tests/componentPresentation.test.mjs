import assert from 'node:assert/strict'
import { test } from 'node:test'
import { componentName, filterComponents, initialComponentView, pageBounds, scoreBand, selectSummarySeverity, shortVersion } from '../src/scanPresentation.ts'

const clear = { name: 'requests', version: '2.32', type: 'library', purl: 'pkg:pypi/requests@2.32', vuln_count: 0, severity: 'None', rank: -1 }
const risky = { ...clear, name: 'demo', version: '1.0', purl: 'pkg:npm/demo@1.0', vuln_count: 1, severity: 'Critical', rank: 5 }
const unknown = { ...risky, name: 'unknown', severity: 'Unknown' }
const file = { ...clear, name: '/tmp/banana-chain-workspaces/scan-uuid-random/repo/docs/requirements.txt', type: 'file', version: null, purl: null, vuln_count: null, assessment_status: 'not_assessed' }
const rows = [clear, risky, unknown, file]

test('assessment tabs keep hidden components accessible', () => {
  assert.deepEqual(filterComponents(rows, true, 'assessed', 'all', ''), [clear, risky, unknown])
  assert.deepEqual(filterComponents(rows, true, 'vulnerable', 'all', ''), [risky, unknown])
  assert.deepEqual(filterComponents(rows, true, 'unassessed', 'all', ''), [file])
  assert.deepEqual(filterComponents(rows, true, 'all', 'all', ''), rows)
})
test('partial scans only show components as unassessed', () => {
  assert.deepEqual(filterComponents(rows, false, 'assessed', 'all', ''), [])
  assert.deepEqual(filterComponents(rows, false, 'vulnerable', 'all', ''), [])
  assert.deepEqual(filterComponents(rows, false, 'unassessed', 'Not checked', ''), rows)
})
test('search combines with severity and assessment tab', () => {
  assert.deepEqual(filterComponents(rows, true, 'assessed', 'Critical', ' PKG:NPM '), [risky])
  assert.deepEqual(filterComponents(rows, true, 'assessed', 'all', '2.32'), [clear])
  assert.deepEqual(filterComponents(rows, true, 'unassessed', 'all', 'docs/requirements'), [file])
  assert.deepEqual(filterComponents(rows, true, 'assessed', 'High', 'demo'), [])
})
test('workspace path shortening does not alter package names or raw data', () => {
  assert.equal(componentName(file), 'docs/requirements.txt')
  assert.equal(componentName({ ...file, name: file.name.replaceAll('/', '\\') }), 'docs/requirements.txt')
  assert.equal(componentName({ ...file, name: '/some/other/repo/file.txt' }), '/some/other/repo/file.txt')
  assert.equal(componentName({ ...file, type: 'library' }), file.name)
  assert.ok(file.name.startsWith('/tmp/'))
})
test('pagination handles empty, first, last and out of range pages', () => {
  assert.deepEqual(pageBounds(0, 1, 10), { pages: 1, current: 1, start: 0, end: 0 })
  assert.deepEqual(pageBounds(23, 1, 10), { pages: 3, current: 1, start: 0, end: 10 })
  assert.deepEqual(pageBounds(23, 99, 10), { pages: 3, current: 3, start: 20, end: 23 })
  assert.deepEqual(pageBounds(23, 2, 25), { pages: 1, current: 1, start: 0, end: 23 })
})

test('highest score bands use CVSS thresholds and preserve unknown scores', () => {
  for (const [value, expected] of [[null, null], [undefined, null], [NaN, null], [-1, null], [11, null], [0, 'None'], [0.1, 'Low'], [3.9, 'Low'], [4, 'Medium'], [6.9, 'Medium'], [7, 'High'], [8.9, 'High'], [9, 'Critical'], [10, 'Critical']]) {
    assert.equal(scoreBand(value), expected)
  }
})
test('only complete hexadecimal hashes are shortened for display', () => {
  const hash = '9c091bb21b7c1c1d1991bb908d89e4e9dddfe3e0'
  assert.equal(shortVersion(hash), '9c091bb')
  assert.equal(shortVersion('A'.repeat(64)), 'AAAAAAA')
  for (const value of ['v7.0.0', 'master', 'abc1234', 'a'.repeat(39), 'not-a-hash-' + 'a'.repeat(40)]) assert.equal(shortVersion(value), value)
  assert.equal(shortVersion(null), 'N/A')
  assert.deepEqual(filterComponents([{ ...clear, version: hash }], true, 'assessed', 'all', hash.slice(-12)).map(c => c.version), [hash])
})
test('summary severity cards reset conflicting table state and toggle off', () => {
  const old = { tab: 'unassessed', filter: 'Not checked', search: 'docs', page: 3, expanded: 'some-row' }
  const next = selectSummarySeverity(old, 'Critical')
  assert.deepEqual(next, { tab: 'assessed', filter: 'Critical', search: '', page: 1, expanded: null })
  assert.deepEqual(filterComponents(rows, true, next.tab, next.filter, next.search), [risky])
  assert.equal(selectSummarySeverity(next, 'Critical').filter, 'all')
  assert.equal(selectSummarySeverity(next, 'Unknown').filter, 'Unknown')
  assert.equal(old.search, 'docs')
})
test('new component views default to assessed unless nothing was assessed', () => {
  assert.equal(initialComponentView(rows, true).tab, 'assessed')
  assert.equal(initialComponentView(rows, false).tab, 'unassessed')
  assert.equal(initialComponentView([file], true).tab, 'unassessed')
  assert.equal(initialComponentView([], true).tab, 'unassessed')
})
