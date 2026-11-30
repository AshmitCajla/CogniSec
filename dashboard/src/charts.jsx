import * as d3 from 'd3'
import { useMemo, useRef, useState } from 'react'
import { num, pct, useWidth, words } from './api'

const ignore = new Set(['minute', 'BENIGN'])

/** One series (threats per minute) as bars. The tooltip gives the types, so colour never has to. */
export function ThreatTimeline({ data }) {
  const ref = useRef(null)
  const width = useWidth(ref)
  const [at, setAt] = useState(null)
  const rows = useMemo(() => data.map((d) => {
    const parts = Object.entries(d).filter(([k, v]) => !ignore.has(k) && v > 0).sort((a, b) => b[1] - a[1])
    return { t: new Date(d.minute * 1000), total: d3.sum(parts, (p) => p[1]), parts, benign: d.BENIGN }
  }), [data])
  const H = 200, m = { t: 12, r: 8, b: 24, l: 40 }
  const x = d3.scaleBand().domain(d3.range(rows.length)).range([m.l, Math.max(m.l + 1, width - m.r)]).paddingInner(0.2)
  const y = d3.scaleLinear().domain([0, d3.max(rows, (r) => r.total) || 1]).nice().range([H - m.b, m.t])
  const clock = d3.timeFormat('%H:%M')
  const hover = at != null && rows[at]
  return (
    <div ref={ref} className="chart">
      {width > 0 && (
        <svg width={width} height={H} role="img" tabIndex={0} onMouseLeave={() => setAt(null)} onBlur={() => setAt(null)}
          aria-label={`Threats per minute over ${rows.length} minutes: ${d3.sum(rows, (r) => r.total)} in total. Use the arrow keys to read each minute.`}
          onKeyDown={(e) => {
            const step = { ArrowLeft: -1, ArrowRight: 1 }[e.key]
            if (step) { e.preventDefault(); setAt((i) => Math.max(0, Math.min(rows.length - 1, (i ?? rows.length - 1) + step))) }
          }}>
          {y.ticks(4).filter(Number.isInteger).map((t) => (
            <g key={t}><line className="gridline" x1={m.l} x2={width - m.r} y1={y(t)} y2={y(t)} />
              <text className="axis" x={m.l - 6} y={y(t)} dy="0.32em" textAnchor="end">{t}</text></g>))}
          {rows.map((r, i) => (
            <g key={+r.t}>
              {r.total > 0 && <path className="mark" opacity={at == null || at === i ? 1 : 0.5}
                d={bar(x(i), y(r.total), Math.min(x.bandwidth(), 24), H - m.b - y(r.total))} />}
              <rect x={x(i)} y={m.t} width={x.step()} height={H - m.b - m.t} fill="transparent" onMouseEnter={() => setAt(i)} />
              {i % Math.ceil(rows.length / 6) === 0 && <text className="axis" x={x(i) + x.bandwidth() / 2} y={H - 6} textAnchor="middle">{clock(r.t)}</text>}
            </g>))}
        </svg>
      )}
      {hover && (
        <div className="tooltip" role="status" style={{ left: Math.max(0, Math.min(x(at), width - 190)), top: 0 }}>
          <b>{clock(hover.t)}: {hover.total} threats</b>
          {hover.parts.map(([k, v]) => <div key={k}>{words(k)}: {v}</div>)}
          <div className="muted">{num(hover.benign)} benign flows</div>
        </div>)}
    </div>
  )
}

// rounded at the data end, square on the baseline
function bar(x, y, w, h) {
  const r = Math.min(4, w / 2, h)
  return `M${x},${y + h}v${-(h - r)}q0,${-r} ${r},${-r}h${w - 2 * r}q${r},0 ${r},${r}v${h - r}z`
}

/** Ranked horizontal bars with the value written beside each one. */
export function Bars({ items, format = num, max }) {
  const top = max ?? (d3.max(items, (d) => Math.abs(d.value)) || 1)
  if (!items.length) return <p className="muted pad">No data yet.</p>
  return (
    <div className="bars">{items.map((d) => (
      <div className="bar-row" key={d.key} title={`${d.key}: ${format(d.value)}`}>
        <span>{d.key}</span>
        <span className="track"><span className={d.value < 0 ? 'fill negative' : 'fill'} style={{ width: `${Math.min(1, Math.abs(d.value) / top) * 100}%` }} /></span>
        <b>{format(d.value)}</b>
      </div>))}
    </div>
  )
}

/** Segment by attack type. A real table with one-hue shading, so it is readable without colour. */
export function Heatmap({ data }) {
  if (!data.length) return <p className="muted pad">No threats recorded since the service started.</p>
  const rows = [...new Set(data.map((d) => d.segment))].sort()
  const cols = [...new Set(data.map((d) => d.label))].sort()
  const get = new Map(data.map((d) => [`${d.segment}|${d.label}`, d.count]))
  const max = d3.max(data, (d) => d.count)
  return (
    <div className="table-wrap" tabIndex={0} role="region" aria-label="Threats by segment and type">
      <table className="heat">
        <thead><tr><th scope="col">Segment</th>{cols.map((c) => <th scope="col" key={c}>{words(c)}</th>)}</tr></thead>
        <tbody>{rows.map((r) => (
          <tr key={r}><th scope="row">{r}</th>{cols.map((c) => {
            const v = get.get(`${r}|${c}`) || 0
            return <td key={c} style={v ? { '--heat': `${12 + Math.sqrt(v / max) * 43}%` } : undefined} className={v ? 'hot' : ''}>{v || ''}</td>
          })}</tr>))}</tbody>
      </table>
    </div>
  )
}

/** Hosts in labelled segment boxes. Thick lines are suspicious; isolated hosts are dashed. */
export function Topology({ data, onSelect, selected }) {
  const ref = useRef(null)
  const width = useWidth(ref)
  const [tip, setTip] = useState(null)
  const layout = useMemo(() => {
    if (!width) return null
    const groups = d3.groups(data.nodes, (n) => n.segment).sort((a, b) => d3.ascending(a[0], b[0]))
    const perRow = Math.max(1, Math.min(groups.length, Math.floor(width / 260)))
    const boxW = (width - 16 * (perRow - 1)) / perRow
    const inRow = Math.max(1, Math.floor((boxW - 24) / 28))
    const pos = new Map(), boxes = []
    let top = 0
    for (let i = 0; i < groups.length; i += perRow) {
      const slice = groups.slice(i, i + perRow)
      const h = 56 + d3.max(slice, ([, ns]) => Math.ceil(ns.length / inRow)) * 28
      slice.forEach(([name, ns], c) => {
        const left = c * (boxW + 16)
        boxes.push({ name, count: ns.length, x: left, y: top, w: boxW, h })
        ns.sort((a, b) => d3.ascending(a.id, b.id)).forEach((n, k) => pos.set(n.id, {
          ...n, x: left + 24 + (k % inRow) * 28, y: top + 54 + Math.floor(k / inRow) * 28,
        }))
      })
      top += h + 28
    }
    return { pos, boxes, height: Math.max(80, top) }
  }, [data, width])
  const bad = (l) => l.threat > 0.5
  return (
    <div ref={ref} className="chart">
      {!data.nodes.length && <p className="muted pad">No connections observed yet.</p>}
      {layout && data.nodes.length > 0 && (
        <svg width={width} height={layout.height} aria-label="Network map grouped by segment">
          {layout.boxes.map((b) => (
            <g key={b.name}><rect className="segment" x={b.x} y={b.y} width={b.w} height={b.h} rx="8" />
              <text className="segment-label" x={b.x + 12} y={b.y + 22}>{b.name} ({b.count})</text></g>))}
          {[...data.links].sort((a, b) => a.threat - b.threat).map((l) => {
            const s = layout.pos.get(l.source), t = layout.pos.get(l.target)
            const dim = selected && l.source !== selected && l.target !== selected
            return s && t && <line key={`${l.source}>${l.target}`} className={bad(l) ? 'edge bad' : 'edge'}
              opacity={dim ? 0.08 : undefined} x1={s.x} y1={s.y} x2={t.x} y2={t.y} />
          })}
          {[...layout.pos.values()].map((n) => (
            <g key={n.id} role="button" tabIndex={0} className="node" transform={`translate(${n.x},${n.y})`}
              aria-label={`${n.id}, ${n.flows} flows, highest threat ${pct(n.threat, 0)}${n.isolated ? ', isolated' : ''}`}
              onClick={() => onSelect(n.id)} onKeyDown={(e) => (e.key === 'Enter' || e.key === ' ') && (e.preventDefault(), onSelect(n.id))}
              onMouseEnter={() => setTip(n)} onMouseLeave={() => setTip(null)} onFocus={() => setTip(n)} onBlur={() => setTip(null)}>
              <circle r="13" fill="transparent" />
              <circle r="8" className={`host ${n.isolated ? 'isolated' : ''} ${n.id === selected ? 'selected' : ''}`} />
              {n.threat > 0.5 && <text className="alert-mark" dy="0.35em" textAnchor="middle">!</text>}
            </g>))}
        </svg>
      )}
      {tip && <div className="tooltip" style={{ left: Math.max(0, Math.min(tip.x + 14, width - 200)), top: tip.y + 14 }}>
        <b>{tip.id}</b><div>{num(tip.flows)} flows</div><div>Highest threat score {pct(tip.threat, 0)}</div>{tip.isolated && <div>Isolated</div>}</div>}
      <p className="legend muted"><span><span className="key-host">!</span> Threat seen</span><span><span className="key-host isolated" /> Isolated</span>
        <span><span className="key-line" /> Suspicious connection</span><span>Select a host to highlight its connections</span></p>
    </div>
  )
}
