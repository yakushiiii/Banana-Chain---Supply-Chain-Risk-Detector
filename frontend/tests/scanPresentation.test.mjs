import assert from 'node:assert/strict'
import { test } from 'node:test'
import { componentSeverity, isPartial, phaseLabel, scoreLabel, summarizeComponents, terminalStatus } from '../src/scanPresentation.ts'

const row = { name: 'demo', version: '1', type: 'library', purl: null, vuln_count: 0, severity: 'None', rank: -1 }
const result = { component_count: 1, vulns_ok: true, components: [row], sbom: { bomFormat: 'CycloneDX', specVersion: '1.6' } }
const status = (state, payload) => ({ task_id: 'test', status: state, result: payload })

test('queued, running and failed scan states are preserved', () => {
  for (const state of ['queued', 'running', 'failed']) assert.equal(terminalStatus(status(state)), state)
})
test('completed and partial results have distinct terminal states', () => {
  assert.equal(terminalStatus(status('done', result)), 'done')
  assert.equal(terminalStatus(status('done', {...result, vulns_ok: false})), 'partial')
  assert.equal(isPartial({...result, status: 'partial'}), true)
  assert.equal(terminalStatus(status('done')), 'unavailable')
})
test('stage labels match the worker', () => {
  assert.equal(phaseLabel('analyzing'), 'Matching vulnerabilities with Grype')
  assert.equal(phaseLabel('checking files'), 'Checking dependency manifests')
  assert.equal(phaseLabel(null), 'Processing scan')
})
test('null risk is not presented as zero and estimated scores are marked', () => {
  assert.equal(scoreLabel(null), 'N/A')
  assert.equal(scoreLabel(undefined), 'N/A')
  assert.equal(scoreLabel(0), '0.0 / 10')
  assert.equal(scoreLabel(9.5, true), '9.5 / 10 (estimated)')
})
test('unassessed and unknown severities are not counted as clear', () => {
  const unassessed = {...row, assessment_status: 'not_assessed', vuln_count: null}
  const unknown = {...row, vuln_count: 1, severity: 'Unknown'}
  assert.equal(componentSeverity(unassessed), 'Not checked')
  const totals = summarizeComponents([row, unassessed, unknown], true)
  assert.equal(totals.clear, 1)
  assert.equal(totals.unassessed, 1)
  assert.equal(totals.unknown, 1)
  assert.equal(totals.vulnerable, 1)
})
test('partial scans never present a clean component count', () => {
  const totals = summarizeComponents([row], false)
  assert.equal(totals.clear, 0)
  assert.equal(totals.unassessed, 1)
})
test('empty repository is not treated as clean or vulnerable', () => {
  const totals = summarizeComponents([], true)
  assert.equal(totals.clear + totals.vulnerable + totals.unassessed, 0)
})
