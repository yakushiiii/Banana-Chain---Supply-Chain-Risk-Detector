import assert from 'node:assert/strict'
import { test } from 'node:test'
import { canDeleteScan, confirmScanDeletion, deleteScan, withoutScan } from '../src/api/deleteScan.ts'
test('DELETE sends encoded ID and accepts a bodyless 204', async () => {
  await deleteScan('a/b', async (url, options) => {
    assert.equal(url, '/api/scans/a%2Fb'); assert.equal(options.method, 'DELETE')
    return new Response(null, { status: 204 })
  })
})
test('cancel never invokes DELETE', async () => {
  assert.equal(await confirmScanDeletion('a', () => false, async () => assert.fail('unexpected request')), false)
})
test('successful confirmation removes only the target and failure leaves history intact', async () => {
  const original = [{ scan_id: 'a' }, { scan_id: 'b' }]
  let scans = original
  if (await confirmScanDeletion('a', () => true, async id => assert.equal(id, 'a'))) scans = withoutScan(scans, 'a')
  assert.deepEqual(scans, [{ scan_id: 'b' }]); assert.equal(original.length, 2)
  await assert.rejects(async () => { if (await confirmScanDeletion('b', () => true, async () => { throw Error('offline') })) scans = withoutScan(scans, 'b') }, /offline/)
  assert.deepEqual(scans, [{ scan_id: 'b' }])
})
test('404 and 409 show backend details; active statuses cannot be deleted in UI', async () => {
  for (const status of [404, 409]) await assert.rejects(deleteScan('x', async () => new Response(JSON.stringify({ detail: `Error ${status}` }), { status })), new RegExp(`Error ${status}`))
  for (const status of ['queued', 'running', 'scanning', 'cloning', 'normalizing', 'persisting', 'unexpected']) assert.equal(canDeleteScan(status), false)
  for (const status of ['completed', 'partial', 'failed', 'succeeded']) assert.equal(canDeleteScan(status), true)
})
