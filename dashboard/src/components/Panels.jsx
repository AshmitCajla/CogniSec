import { useState } from 'react'
import { api, fmt, pct, time, usePoll } from '../api'
import { ACTION_COLORS, CLASS_COLORS, SEV_COLORS, label } from '../theme'
import { Bars, Sparkline } from './Charts'

const Pill = ({ color, children, title }) => (
  <span className="pill" title={title} style={{ color, borderColor: color + '66', background: color + '1a' }}>{children}</span>
)

/* ------------------------------------------------------------------ KPIs */
export function Kpis({ s }) {
  const items = [
    ['Flows analysed', fmt(s?.flows), `${fmt(s?.dropped_by_rule)} dropped by active rules`],
    ['Threats detected', fmt(s?.threats), `${fmt(s?.segmentation_violations)} segmentation violations`],
    ['Contained', fmt((s?.blocked || 0) + (s?.rate_limited || 0)), `${fmt(s?.blocked)} blocked · ${fmt(s?.rate_limited)} throttled`],
    ['Playbooks run', fmt(s?.playbooks_run), `${fmt(s?.active_rules)} active firewall rules`],
    ['AI latency (p50)', s ? `${fmt(s.latency_ms_p50, 2)} ms` : '—', `p99 ${fmt(s?.latency_ms_p99, 2)} ms per flow`],
    ['Live precision / recall', s?.live_precision != null ? `${pct(s.live_precision)} / ${pct(s.live_recall)}` : '—',
      `false-positive rate ${pct(s?.live_fpr, 2)}`],
  ]
  return (
    <div className="kpis">
      {items.map(([k, v, sub]) => (
        <div className="kpi" key={k}>
          <div className="kpi-label">{k}</div>
          <div className="kpi-value">{v}</div>
          <div className="kpi-sub">{sub}</div>
        </div>
      ))}
    </div>
  )
}

/* ------------------------------------------------------------------ Alert feed */
export function AlertFeed({ events, onSelect, filter, setFilter }) {
  const shown = (filter === 'threats' ? events.threats : filter === 'zt' ? events.zt : events.all).slice(0, 150)
  return (
    <div>
      <div className="tabs">
        {[['threats', 'Threats'], ['all', 'All events'], ['zt', 'Zero Trust']].map(([k, t]) => (
          <button key={k} className={filter === k ? 'on' : ''} onClick={() => setFilter(k)}>{t}</button>
        ))}
      </div>
      <div className="feed">
        {shown.length === 0 && <div className="muted pad">No events yet.</div>}
        {shown.map((e) => <FeedRow key={e.seq} e={e} onClick={() => e.type === 'flow' && onSelect(e)} />)}
      </div>
    </div>
  )
}

function FeedRow({ e, onClick }) {
  if (e.type === 'campaign') return <div className="row campaign">▶ Simulated campaign launched: <b>{e.name}</b></div>
  if (e.type === 'zt_access') {
    return (
      <div className="row">
        <span className="t">{time(e.ts)}</span>
        <Pill color={{ ALLOW: '#22c55e', STEP_UP: '#eab308', DENY: '#ef4444' }[e.decision]}>{e.decision}</Pill>
        <span className="grow"><b>{e.user}</b> → {e.resource} <span className="muted">risk {fmt(e.risk)}</span>
          <div className="muted small">{e.reasons?.at(-1)}</div></span>
      </div>
    )
  }
  if (e.type === 'zt_session_revoked') {
    return <div className="row"><span className="t">{time(e.ts)}</span><Pill color="#f97316">REVOKED</Pill>
      <span className="grow">session of <b>{e.user}</b> on {e.resource}: {e.reason}</span></div>
  }
  return (
    <div className="row click" onClick={onClick}>
      <span className="t">{time(e.ts)}</span>
      <span className="sev" style={{ background: SEV_COLORS[e.severity] }} />
      <span className="lbl" style={{ color: CLASS_COLORS[e.label] }}>{label(e.label)}</span>
      <span className="grow mono small">{e.src_ip} → {e.dst_ip}:{e.dst_port}
        {e.rationale && <div className="muted small ellipsis">{e.rationale}</div>}</span>
      {e.confidence != null && <span className="muted small">{pct(e.confidence, 0)}</span>}
      <Pill color={ACTION_COLORS[e.action] || '#64748b'}>{e.action}</Pill>
    </div>
  )
}

/* ------------------------------------------------------------------ Alert detail drawer (XAI) */
export function AlertDetail({ e, onClose }) {
  if (!e) return null
  const x = e.explanation
  const probs = Object.entries(e.probs || {})
  return (
    <div className="drawer-bg" onClick={onClose}>
      <aside className="drawer" onClick={(ev) => ev.stopPropagation()}>
        <button className="close" onClick={onClose}>×</button>
        <h3 style={{ color: CLASS_COLORS[e.label] }}>{label(e.label)}</h3>
        <div className="mono small muted">{e.flow_id} · {time(e.ts)}</div>
        <div className="kv">
          <div>Source</div><div className="mono">{e.src_ip} <span className="muted">({e.src_segment})</span></div>
          <div>Destination</div><div className="mono">{e.dst_ip}:{e.dst_port} <span className="muted">({e.dst_segment})</span></div>
          <div>User</div><div>{e.user} {e.user_risk != null && <span className="muted">· UEBA risk {fmt(e.user_risk)}</span>}</div>
          <div>Confidence</div><div>{pct(e.confidence)} · threat score {pct(e.threat_score)}</div>
          <div>Anomaly (AE)</div><div>{fmt(e.anomaly_score, 2)}× benign p99</div>
          {e.encrypted && <><div>Encrypted verdict</div><div>{e.encrypted_verdict || '—'} <span className="muted">(metadata only, no decryption)</span></div></>}
          <div>Segmentation</div><div>{e.segmentation?.allowed ? '✓ ' : '✗ '}{e.segmentation?.detail}</div>
          <div>Action</div><div><Pill color={ACTION_COLORS[e.action]}>{e.action}</Pill></div>
          {e.ground_truth && <><div>Ground truth</div><div className="muted">{label(e.ground_truth)} (simulator)</div></>}
        </div>

        {x && <>
          <h4>Why? (explainable AI)</h4>
          <p className="rationale">{x.rationale}</p>
          <Bars items={x.factors.map((f) => ({ key: f.description, value: f.contribution,
            title: `${f.feature}${f.value != null ? ` = ${f.value}` : ''}` }))} diverging fmt={(v) => v.toFixed(2)} />
          <div className="muted small">{x.method}; bar = drop in log-probability when the feature is removed.</div>
        </>}

        {e.members && <>
          <h4>Ensemble votes</h4>
          <div className="votes">{Object.entries(e.members).map(([m, v]) => (
            <div key={m}><span className="muted">{m}</span> <b style={{ color: CLASS_COLORS[v] }}>{label(v)}</b></div>))}</div>
        </>}
        {probs.length > 0 && <>
          <h4>Class probabilities</h4>
          <Bars items={probs.filter(([, v]) => v > 0.001).map(([k, v]) => ({ key: label(k), value: v, color: CLASS_COLORS[k] }))}
            max={1} fmt={(v) => pct(v)} />
        </>}
        {e.q_values && <>
          <h4>DRL policy Q-values</h4>
          <Bars items={Object.entries(e.q_values).map(([k, v]) => ({ key: k, value: v, color: ACTION_COLORS[k] }))}
            fmt={(v) => v.toFixed(2)} />
        </>}
        {e.playbook && <>
          <h4>SOAR {e.playbook.id}: {e.playbook.name} <span className="muted small">({fmt(e.playbook.duration_ms, 2)} ms)</span></h4>
          <ol className="steps">{e.playbook.steps.map((s, i) => (
            <li key={i}><Pill color={s.status === 'ok' ? '#22c55e' : s.status === 'skipped' ? '#64748b' : '#ef4444'}>{s.status}</Pill>
              <b>{label(s.action)}</b> <span className="muted small">{s.detail}</span></li>))}</ol>
        </>}
      </aside>
    </div>
  )
}

/* ------------------------------------------------------------------ Zero Trust */
export function RiskTable() {
  const [rows] = usePoll('/risk?n=12', 2500, [])
  return (
    <table className="tbl">
      <thead><tr><th>Entity</th><th>Risk</th><th>Trend</th><th>Signals</th></tr></thead>
      <tbody>
        {rows.map((r) => (
          <tr key={r.entity}>
            <td className="mono small">{r.entity}</td>
            <td><b style={{ color: r.risk > 60 ? '#ef4444' : r.risk > 30 ? '#eab308' : '#22c55e' }}>{fmt(r.risk)}</b></td>
            <td><Sparkline values={r.history.map((h) => h[1])} color={r.risk > 60 ? '#ef4444' : '#eab308'} /></td>
            <td className="small muted">{Object.entries(r.factors).map(([k, v]) => `${label(k)} ${(v * 100).toFixed(0)}%`).join(', ')}</td>
          </tr>
        ))}
      </tbody>
    </table>
  )
}

export function AccessPanel() {
  const [policy] = usePoll('/policy', 60000)
  const [grants] = usePoll('/access/grants', 3000, [])
  const [f, setF] = useState({ user: 'aarav.00', role: 'employee', device: '10.10.1.10', resource: 'payroll-app', action: 'read', mfa_passed: false, src_ip: '10.10.1.10' })
  const [res, setRes] = useState(null)
  const set = (k) => (e) => setF({ ...f, [k]: e.target.type === 'checkbox' ? e.target.checked : e.target.value })
  const submit = async () => setRes(await api('/access/evaluate', { method: 'POST', body: f }))
  const jit = async () => setRes(await api('/access/jit', { method: 'POST', body: { user: f.user, role: f.role, resource: f.resource, actions: [f.action], justification: 'demo', minutes: 30 } }))
  return (
    <div className="access">
      <div className="form">
        <label>User<input value={f.user} onChange={set('user')} /></label>
        <label>Role<select value={f.role} onChange={set('role')}>{Object.keys(policy?.roles || {}).map((r) => <option key={r}>{r}</option>)}</select></label>
        <label>Device<input value={f.device} onChange={set('device')} /></label>
        <label>Resource<select value={f.resource} onChange={set('resource')}>{Object.keys(policy?.resources || {}).map((r) => <option key={r}>{r}</option>)}</select></label>
        <label>Action<select value={f.action} onChange={set('action')}>{['read', 'write', 'execute', 'admin'].map((a) => <option key={a}>{a}</option>)}</select></label>
        <label className="chk"><input type="checkbox" checked={f.mfa_passed} onChange={set('mfa_passed')} /> MFA passed</label>
        <div className="btns"><button onClick={submit}>Evaluate access</button><button className="ghost" onClick={jit}>Request JIT</button></div>
      </div>
      {res && (
        <div className="result">
          {res.decision ? <>
            <Pill color={{ ALLOW: '#22c55e', STEP_UP: '#eab308', DENY: '#ef4444' }[res.decision]}>{res.decision}</Pill>
            <span className="muted small"> risk {fmt(res.risk)}{res.ttl_seconds ? ` · session TTL ${res.ttl_seconds}s` : ''}</span>
            <ul className="small">{res.reasons.map((r, i) => <li key={i}>{r}</li>)}</ul>
          </> : <>
            <Pill color={res.status === 'APPROVED' ? '#22c55e' : '#eab308'}>JIT {res.status}</Pill>
            <span className="muted small"> {res.grant_id} · {res.approver || 'awaiting approver'}</span>
          </>}
        </div>
      )}
      <h4>Just-In-Time grants</h4>
      <table className="tbl small">
        <tbody>{grants.slice(0, 6).map((g) => (
          <tr key={g.grant_id}><td className="mono">{g.user}</td><td>{g.resource}</td><td>{g.actions.join(',')}</td>
            <td><Pill color={{ APPROVED: '#22c55e', PENDING: '#eab308', REVOKED: '#ef4444', EXPIRED: '#64748b' }[g.status]}>{g.status}</Pill></td>
            <td>{g.status === 'PENDING' && <button className="mini" onClick={() => api(`/access/jit/${g.grant_id}/approve`, { method: 'POST' })}>approve</button>}</td></tr>
        ))}</tbody>
      </table>
    </div>
  )
}

/* ------------------------------------------------------------------ Firewall rules */
export function RulesPanel() {
  const [rules] = usePoll('/rules', 2000, [])
  return (
    <div className="scroll">
      <table className="tbl small">
        <thead><tr><th>Action</th><th>Match</th><th>Source</th><th>Hits</th><th>Expires</th><th /></tr></thead>
        <tbody>{rules.slice(0, 40).map((r) => (
          <tr key={r.rule_id}>
            <td><Pill color={ACTION_COLORS[r.action]}>{r.action}</Pill></td>
            <td className="mono">{[r.src_ip && `src ${r.src_ip}`, r.dst_ip && `dst ${r.dst_ip}`, r.dst_port && `:${r.dst_port}`].filter(Boolean).join(' ')}
              <div className="muted">{r.reason}</div></td>
            <td className="muted">{r.source}</td>
            <td>{r.hits}</td>
            <td className="muted">{r.expires ? `${Math.max(0, Math.round((r.expires - Date.now() / 1000) / 60))}m` : '∞'}</td>
            <td><button className="mini" onClick={() => api(`/rules/${r.rule_id}`, { method: 'DELETE' })}>revoke</button></td>
          </tr>))}</tbody>
      </table>
      {rules.length === 0 && <div className="muted pad">No dynamic rules yet.</div>}
    </div>
  )
}

/* ------------------------------------------------------------------ SOAR */
export function SoarPanel() {
  const [runs] = usePoll('/soar/runs?limit=15', 2000, [])
  const [tickets] = usePoll('/soar/tickets?limit=6', 3000, [])
  return (
    <div className="scroll">
      {runs.map((r) => (
        <div key={r.run_id} className="run">
          <div><Pill color={SEV_COLORS[r.severity]}>{r.pb_id}</Pill> <b>{r.name}</b>
            <span className="muted small"> · {label(r.trigger.label)} {r.trigger.src_ip} → {r.trigger.dst_ip} · {fmt(r.duration_ms, 2)} ms</span></div>
          <div className="chain">{r.steps.map((s, i) => (
            <span key={i} className={`step ${s.status}`} title={s.detail}>{label(s.action)}</span>))}</div>
        </div>
      ))}
      {runs.length === 0 && <div className="muted pad">No playbooks executed yet.</div>}
      {tickets.length > 0 && <>
        <h4>Incident tickets</h4>
        {tickets.map((t) => <div key={t.ticket} className="small"><b>{t.ticket}</b> <Pill color={t.priority === 'P1' ? '#ef4444' : '#eab308'}>{t.priority}</Pill> {t.title}</div>)}
      </>}
    </div>
  )
}

/* ------------------------------------------------------------------ Model card */
export function ModelPanel({ s }) {
  const [m] = usePoll('/model', 30000)
  const t = m?.test
  return (
    <div>
      {t ? <>
        <div className="kv">
          <div>Test accuracy</div><div><b>{pct(t.accuracy, 2)}</b></div>
          <div>Macro F1</div><div><b>{pct(t.macro_f1, 2)}</b></div>
          <div>Detection rate</div><div>{pct(t.detection_rate, 2)}</div>
          <div>False-positive rate</div><div>{pct(t.false_positive_rate, 2)}</div>
          {t.encrypted && <><div>Encrypted-traffic acc.</div><div>{pct(t.encrypted.accuracy, 2)}</div></>}
          <div>Response policy</div><div>{s?.policy}</div>
          <div>Audit records</div><div>{fmt(s?.audit_records)} (hash-chained)</div>
        </div>
        <h4>Accuracy by ensemble member</h4>
        <Bars items={Object.entries(t.member_accuracy).map(([k, v]) => ({ key: k, value: v, color: k === 'ensemble' ? '#22d3ee' : '#475569' }))}
          max={1} fmt={(v) => pct(v, 2)} />
        <div className="muted small">Dataset: {m.dataset?.name} · {fmt(m.dataset?.flows)} flows · held-out test {fmt(m.dataset?.test)}</div>
      </> : <div className="muted">Loading model card…</div>}
    </div>
  )
}

/* ------------------------------------------------------------------ Safe automation (approvals) */
export function ApprovalsPanel() {
  const [pending] = usePoll('/approvals', 2500, [])
  const [summary] = usePoll('/summary', 3000)
  const mode = summary?.safety_mode || 'assisted'
  const setMode = (m) => api(`/safety/mode?mode=${m}`, { method: 'POST' }).catch(() => {})
  return (
    <div>
      <div className="modebar">
        <span className="muted small">Automation mode:</span>
        {['shadow', 'assisted', 'autonomous'].map((m) => (
          <button key={m} className={mode === m ? 'on' : ''} onClick={() => setMode(m)}>{m}</button>
        ))}
      </div>
      <div className="scroll">
        {(pending || []).length === 0 && <div className="muted pad">No actions awaiting approval.</div>}
        {(pending || []).map((p) => (
          <div key={p.id} className="approval">
            <div><Pill color="#eab308">{p.action.replace(/_/g, ' ')}</Pill>
              <span className="muted small"> {p.event?.label} · {p.event?.src_ip} · {p.playbook}</span></div>
            <div className="approval-btns">
              <button className="mini" onClick={() => api(`/approvals/${p.id}/approve`, { method: 'POST' })}>approve</button>
              <button className="mini ghost" onClick={() => api(`/approvals/${p.id}/reject`, { method: 'POST' })}>reject</button>
            </div>
          </div>
        ))}
      </div>
    </div>
  )
}

/* ------------------------------------------------------------------ Threat intel + drift */
export function IntelPanel() {
  const [intel] = usePoll('/intel', 10000)
  const [s] = usePoll('/summary', 3000)
  return (
    <div className="kv">
      <div>Threat-intel sources</div><div>{intel?.sources?.length ? intel.sources.join(', ') : 'none configured'}</div>
      <div>Indicators loaded</div><div>{fmt(intel?.indicators || 0)}</div>
      <div>Intel-driven blocks</div><div>{fmt(s?.intel_blocks || 0)}</div>
      <div>State backend</div><div>{s?.state_backend || 'memory'}</div>
      <div>Workers / scale</div><div>{s?.policy === 'DQN agent' ? 'DQN policy' : 'threshold'} · shared rule table</div>
    </div>
  )
}
