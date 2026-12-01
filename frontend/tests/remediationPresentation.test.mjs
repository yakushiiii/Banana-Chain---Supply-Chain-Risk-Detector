import assert from 'node:assert/strict'
import { test } from 'node:test'
import { advisoryLinks, upgradeLabel } from '../src/remediationPresentation.ts'

test('only safe advisory links are rendered and duplicates removed', () => {
  assert.deepEqual(advisoryLinks({url: 'https://example.org/a', references: ['https://example.org/a', 'javascript:alert(1)', 'https://user:pass@example.org/a', 'invalid']}), ['https://example.org/a'])
})
test('upgrade candidate is displayed only when supplied', () => {
  assert.equal(upgradeLabel({recommended_upgrade: '2.0', fixed_in: ['2.0']}), 'Upgrade candidate: 2.0')
  assert.equal(upgradeLabel({fixed_in: ['2.0', '1.5']}), 'Review reported fixed versions')
  assert.equal(upgradeLabel({fixed_in: []}), 'No upgrade target reported')
})
