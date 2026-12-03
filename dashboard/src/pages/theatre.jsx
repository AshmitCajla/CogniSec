import { useEffect, useRef, useState } from 'react'
import { useApi, words } from '../api'
import { GatewayTopology } from './analytics'

/* Live Attack Theatre: a full-screen presenter view, readable from across a room.
 * Everything comes from /api/v1/theatre and /api/v1/analytics, polled; nothing is staged or faked. */

const clock = (ts) => (ts ? new Date(ts * 1000).toLocaleTimeString([], { hour12: false }) : '')

function useNow(ms = 1000) {
  const [now, setNow] = useState(Date.now())
  useEffect(() => { const t = setInterval(() => setNow(Date.now()), ms); return () => clearInterval(t) }, [ms])
  return now
}

/** Packets per second from the kernel's cumulative drop counter, between two polls. */
function useRate(total, at) {
  const last = useRef(null)
  const [rate, setRate] = useState(null)
  useEffect(() => {
    if (total == null || at == null) return
    const prev = last.current
    if (prev && at > prev.at) setRate(Math.max(0, (total - prev.total) / (at - prev.at)))
    last.current = { total, at }
  }, [total, at])
  return rate
}

function detail(s) {
  switch (s.name) {
    case 'Detected': return s.state === 'done' && `${s.detector === 'ai' ? 'AI model' : `Rule: ${words(s.by)}`} · score ${Math.round((s.score || 0) * 100)}`
    case 'Approved': return s.state === 'done' ? (s.by ? '' : 'by an analyst') : s.state === 'refused' ? `refused by ${s.by}` : s.state === 'skipped' ? 'no approval needed' : ''
    case 'Awaiting approval': return s.state === 'now' ? 'waiting for a person' : s.state === 'skipped' ? 'not asked' : ''
    case 'Kernel rule enforced': return s.rule_id ? `${s.rule_id}${s.state === 'simulated' ? ' · recorded, not in a kernel'
      : s.state === 'failed' ? ' · NOT confirmed' : s.state === 'expired' ? ' · expired' : s.packets != null ? ` · ${s.packets.toLocaleString()} packets dropped` : ''}${s.ended ? ` · ${s.ended} ${clock(s.ended_at)}` : ''}` : ''
    case 'Undone': return s.result && !['undone', 'rolled_back'].includes(s.result) ? words(s.result) : s.state === 'done' ? 'rule removed by an analyst' : ''
    case 'Recovered': return s.state === 'done' ? 'traffic flows again' : ''
    default: return ''
  }
}

function StageRail({ stages }) {
  return (
    <ol className="rail" aria-label="Incident stages">
      {stages.map((s, i) => (
        <li key={s.name} className={`st ${s.state}`} aria-current={s.state === 'now' ? 'step' : undefined}
          aria-label={`${s.name}: ${s.state.replace('_', ' ')}${detail(s) ? `, ${detail(s)}` : ''}`}>
          <span className="dot" aria-hidden="true">{s.state === 'done' || s.state === 'simulated' ? '✓' : s.state === 'failed' || s.state === 'refused' ? '✕' : i + 1}</span>
          <span className="nm">{s.name === 'Approved' && s.state === 'done' && s.by ? `Approved by ${s.by}`
            : s.name === 'Kernel rule enforced' && s.state === 'simulated' ? 'Rule simulated (no kernel)' : s.name}</span>
          <span className="tm">{clock(s.ts)}</span>
          <span className="dt">{detail(s)}</span>
        </li>))}
    </ol>
  )
}

export function Theatre() {
  const t = useApi('/theatre', 2000)
  const topo = useApi('/analytics?hours=1&edges=30&devices=1&sources=1', 5000)
  const now = useNow()
  const [pick, setPick] = useState(null)
  const d = t.data
  const rate = useRate(d?.kernel.available ? d.kernel.packets_total : null, d?.generated)
  const stale = !d || now / 1000 - d.generated > 8
  const inc = d && (d.incidents.find((x) => x.attacker === pick) || d.incidents[0])
  useEffect(() => { document.title = 'Live Attack Theatre · CogniSecure' }, [])
  const m = d?.mode
  return (
    <div className="theatre">
      <header className="banner" role="banner">
        <b>DEMO MODE</b>
        {m && <span>Gateway: {m.suspended ? 'emergency stop' : m.enforcing ? 'enforcing in the Linux kernel' : 'simulation, nothing is blocked'} · Automation: {m.safety}{' '}
          · AI: {m.ai_acts_alone ? `may act alone${m.ai_scope.length ? ` for ${m.ai_scope.join(', ')}` : ''}` : 'recommendations only'}</span>}
        <span className="grow" />
        <span className={`live ${stale ? 'off' : ''}`} role="status">{stale ? (d ? 'Reconnecting…' : 'Connecting…') : `Live · ${new Date(now).toLocaleTimeString([], { hour12: false })}`}</span>
        <button className="ghost" onClick={() => document.documentElement.requestFullscreen?.().catch(() => {})}>Full screen</button>
        <a className="ghost button" href="#/overview">Exit</a>
      </header>
      {!d ? <p className="waiting">{t.error || 'Loading…'}</p> : !inc ? (
        <main className="quiet"><h1>No attack in the last 30 minutes</h1><p>Start the attack; it appears here as soon as the gateway sees it.</p></main>
      ) : (
        <main className="stage">
          <section className="hero" aria-label="Current incident">
            <div className="who">
              <span className="k">Attacker</span>
              <span className="ip" data-testid="attacker">{inc.attacker}</span>
              <span className="k">→ target {inc.target || '—'}</span>
            </div>
            <div className="what">
              <span className={`sev ${inc.severity}`}>{words(inc.label)}</span>
              {inc.ai_alone && <span className="ai-badge">AI acted alone (scoped)</span>}
              <span className="k">{inc.threats} detections</span>
            </div>
            <div className="meter" aria-label="Packets dropped per second">
              <span className="big">{d.kernel.available ? (rate == null ? '…' : Math.round(rate).toLocaleString()) : '—'}</span>
              <span className="k">{d.kernel.available ? `packets dropped / s · ${d.kernel.packets_total.toLocaleString()} total` : 'packets dropped / s: no kernel counter (simulation)'}</span>
            </div>
          </section>
          <StageRail stages={inc.stages} />
          <p className="why" aria-label="Why it was blocked"><b>Why:</b> {inc.explanation}</p>
          <section className="map" aria-label="Topology">
            {topo.data && <GatewayTopology data={topo.data.topology} />}
          </section>
          {d.incidents.length > 1 && (
            <nav className="others" aria-label="Other incidents">{d.incidents.map((x) => (
              <button key={x.attacker} className={x === inc ? '' : 'ghost'} aria-pressed={x === inc} onClick={() => setPick(x.attacker)}>
                {x.attacker} · {words(x.label)} · {x.current}</button>))}</nav>)}
        </main>)}
    </div>
  )
}
