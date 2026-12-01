import { useCallback, useEffect, useRef, useState } from 'react'

export class ApiError extends Error {
  constructor(status, message, needsCode = false) { super(message); this.status = status; this.needsCode = needsCode }
}

let onSignedOut = () => {}
export const setSignedOutHandler = (fn) => { onSignedOut = fn }

function detailText(detail) {
  if (typeof detail === 'string') return detail
  if (Array.isArray(detail)) return detail.map((d) => `${(d.loc || []).slice(1).join('.')}: ${d.msg}`).join('; ')
  return ''
}

/** Call the API. The session is an HttpOnly cookie, so scripts never hold a token. */
export async function api(path, { method = 'GET', body } = {}) {
  let res
  try {
    res = await fetch(`/api/v1${path}`, {
      method,
      credentials: 'same-origin',
      headers: { 'X-CogniSecure': '1', ...(body ? { 'Content-Type': 'application/json' } : {}) },
      body: body ? JSON.stringify(body) : undefined,
    })
  } catch {
    throw new ApiError(0, 'Cannot reach the CogniSecure server.')
  }
  const data = await res.json().catch(() => null)
  if (!res.ok) {
    if (res.status === 401 && path !== '/auth/token' && path !== '/auth/me') onSignedOut()
    throw new ApiError(res.status, detailText(data?.detail) || `Request failed (${res.status})`, res.headers.has('X-MFA-Required'))
  }
  return data
}

/** Load `path` now and every `ms`. `path` may be null to wait. */
export function useApi(path, ms = 5000) {
  const [state, set] = useState({ data: null, error: null })
  const latest = useRef(0)
  const load = useCallback(async () => {
    if (!path) return
    const id = ++latest.current
    try {
      const data = await api(path)
      if (id === latest.current) set({ data, error: null })
    } catch (e) {
      // keep showing the last data, with the error beside it
      if (id === latest.current) set((s) => ({ ...s, error: e.message }))
    }
  }, [path])
  useEffect(() => {
    set({ data: null, error: null })
    load()
    const t = ms ? setInterval(() => document.hidden || load(), ms) : null
    return () => { latest.current++; if (t) clearInterval(t) }
  }, [load, ms])
  return { ...state, reload: load }
}

/** Newest events first, over WebSocket. Reports whether the stream is live, and reconnects. */
export function useEvents(max = 200) {
  const [events, setEvents] = useState([])
  const [live, setLive] = useState(false)
  useEffect(() => {
    let ws, timer, closed = false, last = 0, delay = 1000
    const open = () => {
      ws = new WebSocket(`${location.protocol === 'https:' ? 'wss' : 'ws'}://${location.host}/ws/events`)
      ws.onopen = () => { setLive(true); delay = 1000; last = 0; setEvents([]) }
      ws.onmessage = (m) => {
        const fresh = JSON.parse(m.data).filter((e) => e.seq > last)
        if (!fresh.length) return
        last = fresh.at(-1).seq
        setEvents((old) => [...fresh.reverse(), ...old].slice(0, max))
      }
      ws.onclose = () => {
        setLive(false)
        if (closed) return
        api('/auth/me').catch((e) => e.status === 401 && onSignedOut())
        timer = setTimeout(open, delay)
        delay = Math.min(delay * 2, 30000)
      }
    }
    open()
    return () => { closed = true; clearTimeout(timer); ws.close() }
  }, [max])
  return { events, live }
}

export function useWidth(ref) {
  const [width, setWidth] = useState(0)
  useEffect(() => {
    if (!ref.current) return undefined
    const ro = new ResizeObserver(([e]) => setWidth(e.contentRect.width))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [ref])
  return width
}

export const num = (n, d = 0) => (n == null ? '—' : Number(n).toLocaleString(undefined, { maximumFractionDigits: d }))
export const pct = (n, d = 1) => (n == null ? '—' : `${(n * 100).toFixed(d)}%`)
export const when = (ts) => (ts ? new Date(ts * 1000).toLocaleString([], { hour12: false }) : '—')
export const words = (s) => (s || '').replace(/_/g, ' ').toLowerCase().replace(/^\w/, (c) => c.toUpperCase())
export function bytes(n) {
  if (n == null) return '—'
  const units = ['B', 'KB', 'MB', 'GB', 'TB']
  let i = 0
  while (n >= 1024 && i < 4) { n /= 1024; i++ }
  return `${num(n, i ? 1 : 0)} ${units[i]}`
}
