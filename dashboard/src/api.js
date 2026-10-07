import { useEffect, useRef, useState } from 'react'

export async function api(path, opts = {}) {
  const res = await fetch(`/api/v1${path}`, {
    headers: { 'Content-Type': 'application/json' },
    ...opts,
    body: opts.body ? JSON.stringify(opts.body) : undefined,
  })
  if (!res.ok) throw new Error(`${res.status} ${await res.text()}`)
  return res.json()
}

/** Poll an endpoint every `ms`; returns [data, error]. */
export function usePoll(path, ms = 2000, initial = null) {
  const [data, setData] = useState(initial)
  const [err, setErr] = useState(null)
  useEffect(() => {
    let alive = true
    const tick = () =>
      api(path)
        .then((d) => alive && (setData(d), setErr(null)))
        .catch((e) => alive && setErr(e.message))
    tick()
    const id = setInterval(tick, ms)
    return () => {
      alive = false
      clearInterval(id)
    }
  }, [path, ms])
  return [data, err]
}

/** Live event stream over WebSocket with REST polling fallback.
 *  Benign flows vastly outnumber threats, so each category keeps its own ring buffer. */
const isThreat = (e) => e.type === 'flow' && e.label !== 'BENIGN' && e.label !== 'RULE_MATCH'
const isZT = (e) => e.type?.startsWith('zt') || e.type === 'campaign'

export function useEvents(max = 300) {
  const [events, setEvents] = useState({ all: [], threats: [], zt: [] })
  const last = useRef(0)
  useEffect(() => {
    let ws, poll, closed = false
    const push = (batch) => {
      batch = (batch || []).filter((e) => e.seq > last.current)
      if (!batch.length) return
      last.current = batch[batch.length - 1].seq
      const rev = batch.slice().reverse()
      setEvents((p) => ({
        all: [...rev, ...p.all].slice(0, max),
        threats: [...rev.filter((e) => isThreat(e) || e.type === 'campaign'), ...p.threats].slice(0, max),
        zt: [...rev.filter(isZT), ...p.zt].slice(0, max),
      }))
    }
    const startPolling = () => {
      if (poll) return
      poll = setInterval(() => api(`/events?since=${last.current}&limit=500`).then(push).catch(() => {}), 1500)
    }
    try {
      const proto = location.protocol === 'https:' ? 'wss' : 'ws'
      ws = new WebSocket(`${proto}://${location.host}/ws/events`)
      ws.onmessage = (m) => push(JSON.parse(m.data))
      ws.onerror = startPolling
      ws.onclose = () => !closed && startPolling()
    } catch {
      startPolling()
    }
    return () => {
      closed = true
      ws && ws.close()
      poll && clearInterval(poll)
    }
  }, [max])
  return events
}

export function useSize(ref) {
  const [size, setSize] = useState({ width: 600, height: 300 })
  useEffect(() => {
    if (!ref.current) return
    const ro = new ResizeObserver(([e]) => setSize({ width: e.contentRect.width, height: e.contentRect.height }))
    ro.observe(ref.current)
    return () => ro.disconnect()
  }, [ref])
  return size
}

export const fmt = (n, d = 0) =>
  n === null || n === undefined ? '—' : Number(n).toLocaleString(undefined, { maximumFractionDigits: d, minimumFractionDigits: d })
export const pct = (n, d = 1) => (n === null || n === undefined ? '—' : `${(n * 100).toFixed(d)}%`)
export const time = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString([], { hour12: false }) : '')
