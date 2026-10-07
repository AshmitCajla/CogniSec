import * as d3 from 'd3'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useSize } from '../api'
import { ATTACKS, CLASS_COLORS, SEGMENT_COLORS, label } from '../theme'

/* ------------------------------------------------------------------ Threat timeline */
export function Timeline({ data }) {
  const ref = useRef(null)
  const { width } = useSize(ref)
  const height = 220
  const m = { t: 10, r: 12, b: 24, l: 36 }
  const [hover, setHover] = useState(null)
  const series = useMemo(() => {
    if (!data?.length) return null
    const keys = ATTACKS.filter((k) => data.some((d) => d[k] > 0))
    return { keys, stack: d3.stack().keys(keys)(data) }
  }, [data])
  if (!data) return <div ref={ref} className="chart-empty">Waiting for data…</div>
  const x = d3.scaleTime().domain(d3.extent(data, (d) => new Date(d.minute * 1000))).range([m.l, width - m.r])
  const ymax = d3.max(series.stack.at(-1) ?? [], (d) => d[1]) || 1
  const y = d3.scaleLinear().domain([0, ymax]).nice().range([height - m.b, m.t])
  const area = d3.area().x((d) => x(new Date(d.data.minute * 1000))).y0((d) => y(d[0])).y1((d) => y(d[1])).curve(d3.curveMonotoneX)
  const benignLine = d3.line().x((d) => x(new Date(d.minute * 1000))).y((d) => y(Math.min(d.BENIGN, ymax))).curve(d3.curveMonotoneX)
  const onMove = (e) => {
    const [mx] = d3.pointer(e)
    const t = x.invert(mx) / 1000
    const i = d3.bisector((d) => d.minute).center(data, t)
    setHover(data[i])
  }
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <svg width={width} height={height} onMouseMove={onMove} onMouseLeave={() => setHover(null)}>
        {y.ticks(4).map((t) => (
          <g key={t}>
            <line x1={m.l} x2={width - m.r} y1={y(t)} y2={y(t)} className="grid" />
            <text x={m.l - 6} y={y(t)} dy="0.32em" textAnchor="end" className="axis">{t}</text>
          </g>
        ))}
        {x.ticks(6).map((t) => (
          <text key={+t} x={x(t)} y={height - 6} textAnchor="middle" className="axis">{d3.timeFormat('%H:%M')(t)}</text>
        ))}
        {series.stack.map((s) => <path key={s.key} d={area(s)} fill={CLASS_COLORS[s.key]} fillOpacity={0.85} />)}
        <path d={benignLine(data)} fill="none" stroke="#94a3b8" strokeDasharray="3 3" strokeWidth={1.2} />
        {hover && <line x1={x(new Date(hover.minute * 1000))} x2={x(new Date(hover.minute * 1000))} y1={m.t} y2={height - m.b} stroke="#e2e8f0" strokeOpacity={0.4} />}
      </svg>
      {hover && (
        <div className="tooltip" style={{ left: Math.min(x(new Date(hover.minute * 1000)) + 10, width - 180), top: 8 }}>
          <b>{d3.timeFormat('%H:%M')(new Date(hover.minute * 1000))}</b>
          <div>benign flows: {hover.BENIGN}</div>
          {ATTACKS.filter((k) => hover[k]).map((k) => (
            <div key={k}><span className="dot" style={{ background: CLASS_COLORS[k] }} />{label(k)}: {hover[k]}</div>
          ))}
        </div>
      )}
      <div className="legend">
        <span><span className="dash" /> benign (clipped)</span>
        {series.keys.map((k) => <span key={k}><span className="dot" style={{ background: CLASS_COLORS[k] }} />{label(k)}</span>)}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ Segment × attack heatmap */
export function Heatmap({ data }) {
  const ref = useRef(null)
  const { width } = useSize(ref)
  const segments = Object.keys(SEGMENT_COLORS)
  const cols = ATTACKS
  const m = { t: 8, r: 8, b: 74, l: 64 }
  const cw = Math.max(18, (width - m.l - m.r) / cols.length)
  const ch = 22
  const height = m.t + ch * segments.length + m.b
  const map = new Map((data || []).map((d) => [`${d.segment}|${d.label}`, d.count]))
  const max = d3.max(data || [], (d) => d.count) || 1
  const color = d3.scaleSequentialSqrt(d3.interpolateInferno).domain([0, max * 1.15])
  const [hover, setHover] = useState(null)
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <svg width={width} height={height}>
        {segments.map((s, i) => (
          <text key={s} x={m.l - 6} y={m.t + i * ch + ch / 2} dy="0.32em" textAnchor="end" className="axis">{s}</text>
        ))}
        {cols.map((c, j) => (
          <text key={c} transform={`translate(${m.l + j * cw + cw / 2},${m.t + segments.length * ch + 6}) rotate(40)`} className="axis">{label(c)}</text>
        ))}
        {segments.map((s, i) => cols.map((c, j) => {
          const v = map.get(`${s}|${c}`) || 0
          return (
            <rect key={s + c} x={m.l + j * cw + 1} y={m.t + i * ch + 1} width={cw - 2} height={ch - 2} rx={3}
              fill={v ? color(v) : '#111827'} onMouseEnter={() => setHover({ s, c, v, x: m.l + j * cw, y: m.t + i * ch })}
              onMouseLeave={() => setHover(null)} />
          )
        }))}
      </svg>
      {hover && <div className="tooltip" style={{ left: Math.min(hover.x, width - 170), top: hover.y + 26 }}>{hover.s} · {label(hover.c)}: <b>{hover.v}</b></div>}
    </div>
  )
}

/* ------------------------------------------------------------------ Network topology (force graph) */
export function Topology({ data, onSelect }) {
  const ref = useRef(null)
  const svgRef = useRef(null)
  const { width } = useSize(ref)
  const height = 420
  const sim = useRef(null)
  const pos = useRef(new Map())
  const [, force] = useState(0)
  const [hover, setHover] = useState(null)

  useEffect(() => {
    if (!data) return
    const nodes = data.nodes.map((n) => ({ ...n, ...(pos.current.get(n.id) || {}) }))
    const links = data.links.map((l) => ({ ...l }))
    sim.current?.stop()
    // cluster by segment so the picture reads like a network map
    const segs = Object.keys(SEGMENT_COLORS)
    const angle = (s) => (segs.indexOf(s) / segs.length) * 2 * Math.PI
    sim.current = d3.forceSimulation(nodes)
      .force('link', d3.forceLink(links).id((d) => d.id).distance(40).strength(0.3))
      .force('charge', d3.forceManyBody().strength(-40))
      .force('x', d3.forceX((d) => width / 2 + Math.cos(angle(d.segment)) * width * 0.3).strength(0.12))
      .force('y', d3.forceY((d) => height / 2 + Math.sin(angle(d.segment)) * height * 0.33).strength(0.12))
      .force('collide', d3.forceCollide(8))
      .alpha(pos.current.size ? 0.3 : 1)
      .on('tick', () => {
        nodes.forEach((n) => {
          n.x = Math.max(8, Math.min(width - 8, n.x))
          n.y = Math.max(8, Math.min(height - 8, n.y))
          pos.current.set(n.id, { x: n.x, y: n.y, vx: n.vx, vy: n.vy })
        })
        force((k) => k + 1)
      })
    sim.current.graph = { nodes, links }
    return () => sim.current?.stop()
  }, [data, width])

  const g = sim.current?.graph
  const r = (n) => 3 + Math.sqrt(n.flows) * 0.8
  return (
    <div ref={ref} style={{ position: 'relative' }}>
      <svg ref={svgRef} width={width} height={height}>
        {g?.links.map((l, i) => (
          <line key={i} x1={l.source.x} y1={l.source.y} x2={l.target.x} y2={l.target.y}
            stroke={l.threat > 0.5 ? CLASS_COLORS[l.label] || '#ef4444' : '#334155'}
            strokeOpacity={l.threat > 0.5 ? 0.9 : 0.35} strokeWidth={l.threat > 0.5 ? 1.6 : 0.8} />
        ))}
        {g?.nodes.map((n) => (
          <g key={n.id} transform={`translate(${n.x},${n.y})`} style={{ cursor: 'pointer' }}
            onMouseEnter={() => setHover(n)} onMouseLeave={() => setHover(null)} onClick={() => onSelect?.(n.id)}>
            {n.threat > 0.5 && <circle r={r(n) + 4} fill="none" stroke="#ef4444" strokeOpacity={0.6} className="pulse" />}
            <circle r={Math.min(r(n), 14)} fill={SEGMENT_COLORS[n.segment]} stroke={n.isolated ? '#ef4444' : '#0b1220'}
              strokeWidth={n.isolated ? 3 : 1.5} strokeDasharray={n.isolated ? '3 2' : null} />
          </g>
        ))}
      </svg>
      {hover && (
        <div className="tooltip" style={{ left: Math.min(hover.x + 12, width - 200), top: hover.y + 12 }}>
          <b>{hover.id}</b> <span className="muted">({hover.segment})</span>
          <div>flows: {hover.flows} · max threat {(hover.threat * 100).toFixed(0)}%</div>
          {hover.isolated && <div style={{ color: '#ef4444' }}>ISOLATED by SOAR</div>}
        </div>
      )}
      <div className="legend">
        {Object.entries(SEGMENT_COLORS).map(([k, c]) => <span key={k}><span className="dot" style={{ background: c }} />{k}</span>)}
        <span><span className="dot ring" /> threat</span>
        <span><span className="dot iso" /> isolated</span>
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ small pieces */
export function Sparkline({ values, width = 90, height = 22, color = '#f97316' }) {
  if (!values?.length) return null
  const x = d3.scaleLinear().domain([0, values.length - 1]).range([1, width - 1])
  const y = d3.scaleLinear().domain([0, 100]).range([height - 2, 2])
  const line = d3.line().x((_, i) => x(i)).y((d) => y(d)).curve(d3.curveMonotoneX)
  return (
    <svg width={width} height={height}>
      <path d={line(values)} fill="none" stroke={color} strokeWidth={1.5} />
      <circle cx={x(values.length - 1)} cy={y(values.at(-1))} r={2.2} fill={color} />
    </svg>
  )
}

export function Bars({ items, max, color = '#22d3ee', fmt = (v) => v.toFixed(3), diverging = false }) {
  const m = max ?? d3.max(items, (d) => Math.abs(d.value)) ?? 1
  return (
    <div className="bars">
      {items.map((d) => (
        <div key={d.key} className="bar-row">
          <div className="bar-label" title={d.title || d.key}>{d.key}</div>
          <div className="bar-track">
            <div className="bar-fill" style={{
              width: `${(Math.abs(d.value) / (m || 1)) * 100}%`,
              background: diverging ? (d.value >= 0 ? '#ef4444' : '#22c55e') : d.color || color,
            }} />
          </div>
          <div className="bar-value">{fmt(d.value)}</div>
        </div>
      ))}
    </div>
  )
}
