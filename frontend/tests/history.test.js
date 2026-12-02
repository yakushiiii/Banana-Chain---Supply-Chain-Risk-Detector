import assert from 'node:assert/strict'
import { afterEach, describe, it } from 'node:test'

const originalFetch = globalThis.fetch

afterEach(() => {
  globalThis.fetch = originalFetch
})

function mockFetch(body, status = 200) {
  globalThis.fetch = async () =>
    new Response(JSON.stringify(body), {
      status,
      headers: { 'Content-Type': 'application/json' },
    })
}

async function listScans(limit = 20, offset = 0) {
  const res = await fetch(`/api/scans?limit=${limit}&offset=${offset}`, { cache: 'no-store' })
  if (!res.ok) {
    const body = await res.json().catch(() => null)
    throw new Error(body?.detail ?? `Could not load scan history (${res.status})`)
  }
  return res.json()
}

async function getScanResult(scanId) {
  const res = await fetch(`/api/scans/${encodeURIComponent(scanId)}/result`, { cache: 'no-store' })
  if (!res.ok) {
    const body = await res.json().catch(() => null)
    throw new Error(body?.detail ?? `Could not load this scan (${res.status})`)
  }
  return res.json()
}

describe('history API contract', () => {
  it('returns past scans and opens a scan result', async () => {
    const scanId = '11111111-1111-1111-1111-111111111111'
    mockFetch({
      items: [
        {
          scan_id: scanId,
          status: 'completed',
          repo_url: 'https://github.com/psf/requests',
          created_at: '2026-12-01T09:00:00Z',
          completed_at: '2026-12-01T09:01:00Z',
          component_count: 1,
          summary: {
            component_count: 1,
            vulnerabilities_by_band: { critical: 1 },
          },
          error_message: null,
        },
      ],
      total: 1,
      limit: 20,
      offset: 0,
    })

    const page = await listScans()
    assert.equal(page.items.length, 1)
    assert.equal(page.items[0].repo_url, 'https://github.com/psf/requests')
    assert.equal(page.items[0].component_count, 1)

    mockFetch({
      scan_id: scanId,
      status: 'completed',
      vulns_ok: true,
      component_count: 1,
      components: [{ name: 'urllib3', version: '1.26.0', severity: 'Critical' }],
    })

    const result = await getScanResult(scanId)
    assert.equal(result.scan_id, scanId)
    assert.equal(result.components[0].name, 'urllib3')
  })

  it('handles an empty scan list', async () => {
    mockFetch({ items: [], total: 0, limit: 20, offset: 0 })

    const page = await listScans()
    assert.deepEqual(page.items, [])
    assert.equal(page.total, 0)
  })

  it('throws on server error so the error state renders', async () => {
    mockFetch({ detail: 'Database unavailable' }, 500)

    await assert.rejects(() => listScans(), /Database unavailable/)
  })
})