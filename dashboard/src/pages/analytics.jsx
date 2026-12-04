import * as d3 from 'd3'
import { useEffect, useMemo, useRef, useState } from 'react'
import { num, useApi, useWidth, words } from '../api'
import { Card, Load, Tile } from '../ui'

const WINDOWS = [[1, 'Last hour'], [6, 'Last 6 hours'], [24, 'Last 24 hours'], [168, 'Last 7 days']]

const tickFormat = (step) => d3.timeFormat(step >= 21600 ? '%d %b %H:%M' : '%H:%M')

/* --------------------------------------------------------------------------- time heatmap */
/** Rows (attack types or sources) by time. One hue, square-root scale; the count is in the tooltip. */
export function TimeHeatmap({ cells, rows, buckets, step, rowLabel, name }) {
  const ref = useRef(null)
  const width = useWidth(ref)
  const [at, setAt] = useState(null)
  const get = useMemo(() => new Map(cells.map((c) => [`${c.row}|${c.t}`, c.count])), [cells])
  if (!rows.length) return <p className="muted pad">No threats in this window.</p>
  const m = { t: 6, r: 8, b: 26, l: Math.min(170, Math.max(90, d3.max(rows, (r) => rowLabel(r).length) * 7.2)) }
  const cell = 24
  const H = m.t + rows.length * cell + m.b
  const x = d3.scaleBand().domain(buckets).range([m.l, Math.max(m.l + 1, width - m.r)]).paddingInner(0.08)
  const y = d3.scaleBand().domain(rows).range([m.t, m.t + rows.length * cell]).paddingInner(0.08)
  const max = d3.max(cells, (c) => c.count) || 1
  const shade = (v) => `${14 + Math.sqrt(v / max) * 76}%`
  const clock = tickFormat(step)
  const every = Math.ceil(buckets.length / Math.max(2, Math.floor((width - m.l) / 70)))
  const total = d3.sum(cells, (c) => c.count)
  return (
    <div ref={ref} className="chart">
      {width > 0 && (
        <svg width={width} height={H} role="img" onMouseLeave={() => setAt(null)}
          aria-label={`${name}: ${total} threats across ${rows.length} rows and ${buckets.length} time slots. Busiest: ${
            cells.length ? (() => { const c = d3.greatest(cells, (d) => d.count); return `${rowLabel(c.row)} at ${clock(new Date(c.t * 1000))}, ${c.count}` })() : 'none'}.`}>
          {rows.map((r) => (
            <g key={r}>
              <text className="axis" x={m.l - 8} y={y(r) + y.bandwidth() / 2} dy="0.32em" textAnchor="end">{rowLabel(r)}</text>
              {buckets.map((t) => {
                const v = get.get(`${r}|${t}`) || 0
                return <rect key={t} className={v ? 'heat-cell hot' : 'heat-cell'} x={x(t)} y={y(r)} width={x.bandwidth()} height={y.bandwidth()}
                  rx="3" style={v ? { '--heat': shade(v) } : undefined} onMouseEnter={() => setAt({ r, t, v })} />
              })}
            </g>))}
          {buckets.map((t, i) => i % every === 0 && (
            <text key={t} className="axis" x={x(t)} y={H - 8}>{clock(new Date(t * 1000))}</text>))}
        </svg>)}
      {at && (
        <div className="tooltip" role="status" style={{ left: Math.max(0, Math.min(x(at.t) + 12, width - 200)), top: y(at.r) + cell }}>
          <b>{rowLabel(at.r)}</b>
          <div>{clock(new Date(at.t * 1000))}–{clock(new Date((at.t + step) * 1000))}</div>
          <div>{at.v ? `${num(at.v)} threat${at.v === 1 ? '' : 's'}` : 'No threats'}</div>
        </div>)}
      <p className="legend muted"><span>Fewer</span><span className="heat-scale" aria-hidden="true" /><span>More (most: {num(max)} in one slot)</span></p>
    </div>
  )
}

/* -------------------------------------------------------------------------- gateway topology */
const STATE_TEXT = { blocked: 'Blocked at the gateway', pending: 'Block waiting for approval', threat: 'Threat seen, allowed', allowed: 'Allowed' }

function columnLayout(nodes, x0, colW, top) {
  const zones = d3.groups(nodes, (n) => n.zone).sort((a, b) => d3.ascending(a[0], b[0]))
  const pos = new Map(), boxes = []
  let y = top
  for (const [zone, ns] of zones) {
    const perRow = Math.max(1, Math.floor((colW - 24) / 30))
    const h = 40 + Math.ceil(ns.length / perRow) * 30
    boxes.push({ zone, x: x0, y, w: colW, h, count: ns.length })
    ns.forEach((n, k) => pos.set(n.id, { ...n, x: x0 + 22 + (k % perRow) * 30, y: y + 46 + Math.floor(k / perRow) * 30 }))
    y += h + 14
  }
  return { pos, boxes, bottom: y }
}

/** Devices outside the gateway on the left, protected networks on the right. Every connection is drawn
 * through the gateway. A blocked connection stops at the gateway with a bar; allowed ones continue. */
export function GatewayTopology({ data }) {
  const ref = useRef(null)
  const width = useWidth(ref)
  const [focus, setFocus] = useState(null)
  const [tip, setTip] = useState(null)
  const layout = useMemo(() => {
    if (!width) return null
    const outside = data.nodes.filter((n) => n.side === 'outside'), inside = data.nodes.filter((n) => n.side === 'inside')
    if (width < 640) {        // phones: outside above, the gateway, protected networks below
      const top = columnLayout(outside, 0, width, 0)
      const gw = { x: width / 2, y: top.bottom + 50 }
      const bottom = columnLayout(inside, 0, width, gw.y + 92)
      return { vertical: true, pos: new Map([...top.pos, ...bottom.pos]), boxes: [...top.boxes, ...bottom.boxes],
        height: bottom.bottom, gw }
    }
    const colW = Math.max(150, Math.min(300, (width - 160) / 2))
    const left = columnLayout(outside, 0, colW, 0)
    const right = columnLayout(inside, width - colW, colW, 0)
    const height = Math.max(220, left.bottom, right.bottom)
    return { pos: new Map([...left.pos, ...right.pos]), boxes: [...left.boxes, ...right.boxes], height,
      gw: { x: width / 2, y: height / 2 } }
  }, [data, width])
  if (!data.nodes.length) return <p className="muted pad">No connections in this window.</p>
  const w = d3.scaleSqrt().domain([1, d3.max(data.links, (l) => l.flows) || 1]).range([1.2, 5])
  const order = { allowed: 0, threat: 1, pending: 2, blocked: 3 }
  return (
    <div ref={ref} className="chart">
      {layout && (
        <svg width={width} height={layout.height} role="group"
          aria-label={`Gateway topology: ${data.nodes.length} devices, ${data.links.length} connections, ${
            data.links.filter((l) => l.state === 'blocked').length} blocked at the gateway.`}>
          {layout.boxes.map((b) => (
            <g key={`${b.x}-${b.zone}`}><rect className="segment" x={b.x} y={b.y} width={b.w} height={b.h} rx="8" />
              <text className="segment-label" x={b.x + 12} y={b.y + 22}>{b.zone} ({b.count})</text></g>))}
          {[...data.links].sort((a, b) => order[a.state] - order[b.state]).map((l) => {
            const s = layout.pos.get(l.source), t = layout.pos.get(l.target), g = layout.gw
            if (!s || !t) return null
            const dim = focus && l.source !== focus && l.target !== focus
            const v = layout.vertical
            const into = v ? [g.x, g.y - 30] : [g.x - 26, g.y], out = v ? [g.x, g.y + 30] : [g.x + 26, g.y]
            const curve = (a, b) => (v ? `M${a[0]},${a[1]} C${a[0]},${(a[1] + b[1]) / 2} ${b[0]},${(a[1] + b[1]) / 2} ${b[0]},${b[1]}`
              : `M${a[0]},${a[1]} C${(a[0] + b[0]) / 2},${a[1]} ${(a[0] + b[0]) / 2},${b[1]} ${b[0]},${b[1]}`)
            const inner = (p) => (v ? p.y > g.y : p.x > g.x)
            const hairpin = inner(s) && inner(t)    // both inside: east-west through the gateway
            const inbound = hairpin ? curve([s.x, s.y], out) : curve([s.x, s.y], into)
            const onward = curve(out, [t.x, t.y])
            return (
              <g key={`${l.source}>${l.target}`} className={`flow ${l.state}`} opacity={dim ? 0.07 : 1} strokeWidth={w(Math.max(1, l.flows))}>
                <path d={inbound} />
                {l.state !== 'blocked' && <path d={onward} />}
              </g>)
          })}
          <g className="gateway" transform={`translate(${layout.gw.x},${layout.gw.y})`}>
            <rect x="-26" y="-30" width="52" height="60" rx="10" />
            <path d="M0 -18 -11 -13v6c0 6 4.6 10.6 11 12 6.4-1.4 11-6 11-12v-6z" className="gateway-shield" />
            {data.links.some((l) => l.state === 'blocked') && (layout.vertical
              ? <line className="block-bar" x1="-22" x2="22" y1="-34" y2="-34" />
              : <line className="block-bar" x1="-30" x2="-30" y1="-22" y2="22" />)}
            <text className="segment-label" y="46" textAnchor="middle">{data.gateway.label}</text>
            <text className="axis" y="61" textAnchor="middle">{data.gateway.enforcing ? 'enforcing' : 'not enforcing (simulation)'}</text>
          </g>
          {[...layout.pos.values()].map((n) => (
            <g key={n.id} role="button" tabIndex={0} className="node" transform={`translate(${n.x},${n.y})`}
              aria-label={`${n.id} in ${n.zone}: ${n.status}${n.rule ? `, ${n.rule.toLowerCase()} rule` : ''}`}
              onClick={() => setFocus((f) => (f === n.id ? null : n.id))}
              onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), setFocus((f) => (f === n.id ? null : n.id)))}
              onMouseEnter={() => setTip(n)} onMouseLeave={() => setTip(null)} onFocus={() => setTip(n)} onBlur={() => setTip(null)}>
              <circle r="13" fill="transparent" />
              <circle r="8" className={`host ${n.rule ? 'isolated' : ''} ${n.id === focus ? 'selected' : ''}`} />
              {n.threat > 0.5 && !n.rule && <text className="alert-mark" dy="0.35em" textAnchor="middle">!</text>}
            </g>))}
        </svg>)}
      {tip && layout && (
        <div className="tooltip" style={{ left: Math.max(0, Math.min(tip.x + 14, width - 200)), top: tip.y + 14 }}>
          <b>{tip.id}</b><div>{tip.zone}</div><div>{words(tip.status)}{tip.rule ? ` (${tip.rule.toLowerCase()} rule)` : ''}</div>
          {data.links.filter((l) => l.source === tip.id || l.target === tip.id).slice(0, 4).map((l) => (
            <div key={`${l.source}>${l.target}`}>{l.source === tip.id ? `→ ${l.target}` : `← ${l.source}`}: {STATE_TEXT[l.state].toLowerCase()}</div>))}
        </div>)}
      <p className="legend muted">
        <span><span className="key-flow blocked" /> Blocked at the gateway</span>
        <span><span className="key-flow pending" /> Waiting for approval</span>
        <span><span className="key-flow threat" /> Threat, allowed</span>
        <span><span className="key-flow allowed" /> Allowed</span>
        <span><span className="key-host isolated" /> Has a block rule</span>
        <span>Select a device to highlight its connections</span>
      </p>
    </div>
  )
}

/* ---------------------------------------------------------------------------- risk timeline */
/** One small chart per device on a shared 0-100 scale, so devices can be compared at a glance. */
export function RiskTimelines({ series, buckets, step }) {
  const ref = useRef(null)
  const width = useWidth(ref)
  const [at, setAt] = useState(null)
  if (!series.length) return <p className="muted pad">No device has raised a threat in this window.</p>
  const H = 74, m = { l: 150, r: 46, t: 6, b: 6 }
  const x = d3.scalePoint().domain(buckets).range([m.l, Math.max(m.l + 1, width - m.r)])
  const y = d3.scaleLinear().domain([0, 100]).range([H - m.b, m.t])
  const line = d3.line().x((p) => x(p.t)).y((p) => y(p.risk)).curve(d3.curveMonotoneX)
  const area = d3.area().x((p) => x(p.t)).y0(y(0)).y1((p) => y(p.risk)).curve(d3.curveMonotoneX)
  const clock = tickFormat(step)
  const every = Math.ceil(buckets.length / Math.max(2, Math.floor((width - m.l - m.r) / 70)))
  return (
    <div ref={ref} className="chart risk-list">
      {width > 0 && series.map((s, row) => {
        const last = s.points.at(-1)
        return (
          <svg key={s.ip} width={width} height={H} role="img" onMouseLeave={() => setAt(null)}
            onMouseMove={(e) => {
              const px = e.nativeEvent.offsetX
              const i = d3.minIndex(buckets, (t) => Math.abs(x(t) - px))
              setAt({ row, i })
            }}
            aria-label={`Risk of ${s.ip}: peak ${s.peak} of 100, now ${last.risk}, ${s.alerts} threats in this window.`}>
            <line className="gridline" x1={m.l} x2={width - m.r} y1={y(60)} y2={y(60)} strokeDasharray="3 3" />
            <line className="gridline" x1={m.l} x2={width - m.r} y1={y(0)} y2={y(0)} />
            <text className="segment-label" x={0} y={24}>{s.ip}</text>
            <text className="axis" x={0} y={42}>peak {num(s.peak)} · {num(s.alerts)} threats</text>
            <path className={`risk-area ${s.peak >= 60 ? 'high' : ''}`} d={area(s.points)} />
            <path className={`risk-line ${s.peak >= 60 ? 'high' : ''}`} d={line(s.points)} />
            <text className="axis" x={width - m.r + 6} y={y(last.risk)} dy="0.32em">{num(last.risk)}</text>
            {at?.row === row && (() => {
              const p = s.points[at.i]
              return <g><line className="cursor" x1={x(p.t)} x2={x(p.t)} y1={m.t} y2={H - m.b} /><circle className="risk-dot" cx={x(p.t)} cy={y(p.risk)} r="3.5" />
                <text className="axis" x={Math.min(x(p.t) + 6, width - m.r - 120)} y={m.t + 10}>{clock(new Date(p.t * 1000))}: risk {num(p.risk)}, {p.alerts} threats</text></g>
            })()}
          </svg>)
      })}
      <svg width={width} height={20} aria-hidden="true">
        {buckets.map((t, i) => i % every === 0 && <text key={t} className="axis" x={x(t)} y={14} textAnchor="middle">{clock(new Date(t * 1000))}</text>)}
      </svg>
      <p className="legend muted"><span><span className="key-dash" /> 60: high risk</span>
        <span>Risk is the highest threat score in each time slot (0–100), fading by 20% per slot when nothing new happens.</span></p>
    </div>
  )
}

/* ------------------------------------------------------------------------------------ page */
export function Analytics() {
  const [hours, setHours] = useState(24)
  const a = useApi(`/analytics?hours=${hours}&edges=60`, 10000)
  const [by, setBy] = useState('type')
  const view = useRef(null)
  const [theatre, setTheatre] = useState(false)
  const [fullscreenError, setFullscreenError] = useState('')

  useEffect(() => {
    const update = () => setTheatre(document.fullscreenElement === view.current)
    document.addEventListener('fullscreenchange', update)
    return () => document.removeEventListener('fullscreenchange', update)
  }, [])

  async function toggleTheatre() {
    setFullscreenError('')
    try {
      if (document.fullscreenElement === view.current) await document.exitFullscreen()
      else await view.current.requestFullscreen()
    } catch {
      setFullscreenError('Full-screen mode is unavailable in this browser window.')
    }
  }

  return (
    <section className="analytics-view" ref={view}>
      {theatre && <h2>Threat analytics</h2>}
      <div className="toolbar">
        <label className="inline">Time window{' '}
          <select value={hours} onChange={(e) => setHours(Number(e.target.value))} aria-label="Time window">
            {WINDOWS.map(([h, t]) => <option key={h} value={h}>{t}</option>)}
          </select>
        </label>
        {a.data && <span className="muted">{num(a.data.records)} flow records from the audit log{a.data.truncated ? ' (newest 10,000 only)' : ''}. Updated every 10 seconds.</span>}
        {document.fullscreenEnabled && <button className="ghost" onClick={toggleTheatre}>
          {theatre ? 'Exit full screen' : 'Full screen'}
        </button>}
      </div>
      {fullscreenError && <p className="notice" role="status">{fullscreenError}</p>}
      <Load of={a}>{(d) => (
        <>
          <div className="tiles">
            <Tile label="Threats in window" value={num(d.summary.threats)} sub={`from ${num(d.summary.sources)} ${d.summary.sources === 1 ? 'source' : 'sources'}`} />
            <Tile label={d.topology.gateway.enforcing ? 'Connections blocked at the gateway' : 'Simulated blocked connections'}
              value={num(d.summary.blocked_links)} kind={d.summary.blocked_links ? 'good' : undefined} />
            <Tile label="Highest device risk" value={`${num(d.summary.peak_risk)} / 100`} kind={d.summary.peak_risk >= 60 ? 'critical' : d.summary.peak_risk ? 'warning' : 'good'} />
          </div>
          <div className="grid">
            <Card className="span-12" title="Threat heatmap" sub={by === 'type' ? 'Attack type by time' : 'Busiest sources by time'}
              actions={<div className="seg" role="group" aria-label="Heatmap rows">
                <button className={by === 'type' ? '' : 'ghost'} aria-pressed={by === 'type'} onClick={() => setBy('type')}>By attack type</button>
                <button className={by === 'source' ? '' : 'ghost'} aria-pressed={by === 'source'} onClick={() => setBy('source')}>By source</button></div>}>
              {by === 'type'
                ? <TimeHeatmap name="Threats by attack type and time" cells={d.heatmap.by_type} rows={d.heatmap.types} buckets={d.buckets} step={d.bucket_seconds} rowLabel={words} />
                : <TimeHeatmap name="Threats by source and time" cells={d.heatmap.by_source} rows={d.heatmap.sources} buckets={d.buckets} step={d.bucket_seconds} rowLabel={(r) => r} />}
            </Card>
            <Card className="span-12" title="Gateway topology" sub="Devices, the gateway and the protected networks, from observed flows: the 60 riskiest and busiest connections. Blocked connections stop at the gateway.">
              <GatewayTopology data={d.topology} />
            </Card>
            <Card className="span-12" title="Device risk timeline" sub="The riskiest source devices in this window">
              <RiskTimelines series={d.risk} buckets={d.buckets} step={d.bucket_seconds} />
            </Card>
          </div>
        </>)}
      </Load>
    </section>
  )
}
