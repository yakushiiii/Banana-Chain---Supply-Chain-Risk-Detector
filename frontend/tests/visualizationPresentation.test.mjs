import assert from 'node:assert/strict'
import { test } from 'node:test'
import {
  buildDonutSegments,
  ecosystemChartData,
  extractEcosystem,
  severityChartData,
  topRiskyPackages,
} from '../src/visualizationPresentation.ts'

const makeRow = (overrides = {}) => ({
  name: 'demo',
  version: '1.0.0',
  type: 'library',
  purl: 'pkg:pypi/demo@1.0.0',
  vuln_count: 0,
  severity: 'None',
  rank: -1,
  risk_score: 0,
  assessment_status: 'assessed',
  ...overrides,
})

test('severityChartData computes percentages and keeps Unknown and Not checked distinct from None', () => {
  const components = [
    makeRow({ name: 'a', severity: 'Critical', vuln_count: 2, rank: 5, risk_score: 9.8 }),
    makeRow({ name: 'b', severity: 'High', vuln_count: 1, rank: 4, risk_score: 7.5 }),
    makeRow({ name: 'c', severity: 'Unknown', vuln_count: 1, rank: 0, risk_score: null }),
    makeRow({ name: 'd', severity: 'None', vuln_count: 0, rank: -1, risk_score: 0 }),
    makeRow({ name: 'e', purl: null, vuln_count: null, severity: 'Not checked', assessment_status: 'not_assessed', risk_score: null }),
  ]

  const slices = severityChartData(components, true)
  assert.deepEqual(
    slices.map((s) => [s.band, s.count, s.percent]),
    [
      ['Critical', 1, 20],
      ['High', 1, 20],
      ['Unknown', 1, 20],
      ['None', 1, 20],
      ['Not checked', 1, 20],
    ],
  )
})

test('severityChartData marks all components Not checked on partial scans and handles empty scans', () => {
  assert.deepEqual(severityChartData([], true), [])

  const slices = severityChartData(
    [makeRow({ severity: 'None', vuln_count: 0 }), makeRow({ name: 'b', severity: 'Critical', vuln_count: 1 })],
    false,
  )
  assert.equal(slices.length, 1)
  assert.equal(slices[0].band, 'Not checked')
  assert.equal(slices[0].count, 2)
  assert.equal(slices[0].percent, 100)
})

test('extractEcosystem parses purl types and handles missing or invalid purls', () => {
  assert.equal(extractEcosystem('pkg:pypi/requests@2.32.0'), 'pypi')
  assert.equal(extractEcosystem('pkg:npm/%40scope/pkg@1.0.0'), 'npm')
  assert.equal(extractEcosystem('pkg:golang/github.com/gin-gonic/gin@v1.9.1'), 'golang')
  assert.equal(extractEcosystem('pkg:deb/debian/libssl3@3.0.2'), 'deb')
  assert.equal(extractEcosystem(null), 'No PURL')
  assert.equal(extractEcosystem('not-a-purl'), 'No PURL')
})

test('ecosystemChartData groups by ecosystem, puts No PURL last, and collapses overflow into Other', () => {
  assert.deepEqual(ecosystemChartData([]), [])

  const components = [
    makeRow({ purl: 'pkg:pypi/a@1' }),
    makeRow({ purl: 'pkg:pypi/b@1' }),
    makeRow({ purl: 'pkg:npm/c@1' }),
    makeRow({ purl: 'pkg:golang/d@1' }),
    makeRow({ purl: null }),
  ]
  assert.deepEqual(
    ecosystemChartData(components).map((b) => [b.ecosystem, b.count]),
    [
      ['pypi', 2],
      ['golang', 1],
      ['npm', 1],
      ['No PURL', 1],
    ],
  )

  const many = [
    makeRow({ purl: 'pkg:pypi/1@1' }),
    makeRow({ purl: 'pkg:pypi/2@1' }),
    makeRow({ purl: 'pkg:npm/3@1' }),
    makeRow({ purl: 'pkg:golang/4@1' }),
    makeRow({ purl: 'pkg:cargo/5@1' }),
    makeRow({ purl: 'pkg:deb/6@1' }),
    makeRow({ purl: 'pkg:gem/7@1' }),
  ]
  const capped = ecosystemChartData(many, 4)
  assert.deepEqual(
    capped.map((b) => [b.ecosystem, b.count]),
    [
      ['pypi', 2],
      ['cargo', 1],
      ['deb', 1],
      ['Other', 3],
    ],
  )
})

test('topRiskyPackages ranks by risk score, excludes clean/unassessed items, and respects partial scans', () => {
  const components = [
    makeRow({ name: 'clean-pkg', severity: 'None', vuln_count: 0, risk_score: 0 }),
    makeRow({ name: 'unchecked-pkg', severity: 'Critical', vuln_count: 9, risk_score: 9.9, assessment_status: 'not_assessed' }),
    makeRow({ name: 'p1', severity: 'High', vuln_count: 2, rank: 4, risk_score: 7.5 }),
    makeRow({ name: 'p2', severity: 'Critical', vuln_count: 1, rank: 5, risk_score: 9.8 }),
    makeRow({ name: 'p3', severity: 'Medium', vuln_count: 3, rank: 3, risk_score: 5.3 }),
    makeRow({ name: 'p4', severity: 'High', vuln_count: 4, rank: 4, risk_score: 8.1 }),
    makeRow({ name: 'p5', severity: 'Low', vuln_count: 1, rank: 2, risk_score: 3.1 }),
    makeRow({ name: 'p6-unknown-score', severity: 'Unknown', vuln_count: 2, rank: 0, risk_score: null }),
  ]

  assert.deepEqual(topRiskyPackages([], true), [])
  assert.deepEqual(topRiskyPackages(components, false), [])

  const top5 = topRiskyPackages(components, true, 5)
  assert.deepEqual(
    top5.map((p) => p.name),
    ['p2', 'p4', 'p1', 'p3', 'p5'],
  )

  const withUnknown = topRiskyPackages(components, true, 6)
  assert.equal(withUnknown[5].name, 'p6-unknown-score')
  assert.equal(withUnknown[5].riskScore, null)
})

test('buildDonutSegments handles single-slice full circles and multi-slice offsets', () => {
  const single = buildDonutSegments(severityChartData([makeRow()], true), 100)
  assert.equal(single.length, 1)
  assert.equal(single[0].dashArray, '100 0')
  assert.equal(single[0].dashOffset, -0)

  const two = buildDonutSegments(
    severityChartData(
      [makeRow({ severity: 'Critical', vuln_count: 1 }), makeRow({ severity: 'None', vuln_count: 0 })],
      true,
    ),
    100,
  )
  assert.equal(two.length, 2)
  assert.equal(two[0].dashArray, '50 50')
  assert.equal(two[0].dashOffset, -0)
  assert.equal(two[1].dashArray, '50 50')
  assert.equal(two[1].dashOffset, -50)
})
