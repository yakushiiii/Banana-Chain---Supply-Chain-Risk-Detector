import { useEffect, useMemo, useState } from 'react'

export type Route = { page: 'home' } | { page: 'history' } | { page: 'scan'; id: string }

const UUID = /^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$/i

/** '#history' -> history, '#scan/<uuid>' -> that scan, anything else -> the scan form. */
export function parseRoute(hash: string): Route {
  const path = hash.replace(/^#\/?/, '')
  if (path === 'history') return { page: 'history' }
  const match = path.match(/^scan\/(.+)$/)
  if (match && UUID.test(match[1])) return { page: 'scan', id: match[1] }
  return { page: 'home' }
}

/** Current route, kept in sync with the address bar and the browser's back button. */
export function useRoute(): Route {
  const [hash, setHash] = useState(() => window.location.hash)

  useEffect(() => {
    const onChange = () => setHash(window.location.hash)
    window.addEventListener('hashchange', onChange)
    return () => window.removeEventListener('hashchange', onChange)
  }, [])

  return useMemo(() => parseRoute(hash), [hash])
}