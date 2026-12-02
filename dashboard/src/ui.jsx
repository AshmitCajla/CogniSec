import { createContext, useCallback, useContext, useEffect, useId, useMemo, useRef, useState } from 'react'

/* ---------------------------------------------------------------- session and notifications */
export const Session = createContext(null)
const RANK = { viewer: 1, analyst: 2, admin: 3 }
/** Hides controls the user cannot use. The server enforces permissions regardless. */
export function useCan() {
  const me = useContext(Session)
  return (role) => (RANK[me?.role] || 0) >= RANK[role]
}

const UiContext = createContext(null)
export const useUi = () => useContext(UiContext)

export function UiProvider({ children }) {
  const [toasts, setToasts] = useState([])
  const [ask, setAsk] = useState(null)
  const notify = useCallback((text, kind = 'good') => {
    const id = Math.random()
    setToasts((t) => [...t, { id, text, kind }])
    setTimeout(() => setToasts((t) => t.filter((x) => x.id !== id)), kind === 'good' ? 4000 : 9000)
  }, [])
  const confirm = useCallback((opts) => new Promise((resolve) => setAsk({ ...opts, resolve })), [])
  /** Optionally confirm, run, then report what really happened. Returns undefined if it did not run. */
  const run = useCallback(async (fn, { confirm: c, done } = {}) => {
    if (c && !(await confirm(c))) return undefined
    try {
      const out = await fn()
      const text = typeof done === 'function' ? done(out) : done
      if (text) notify(...(Array.isArray(text) ? text : [text]))
      return out ?? true
    } catch (e) {
      notify(e.message, 'critical')
      return undefined
    }
  }, [confirm, notify])
  const value = useMemo(() => ({ notify, confirm, run }), [notify, confirm, run])
  return (
    <UiContext.Provider value={value}>
      {children}
      <div className="toasts" role="status" aria-live="polite">
        {toasts.map((t) => <div key={t.id} className={`toast ${t.kind}`}><Icon kind={t.kind} /> {t.text}</div>)}
      </div>
      {ask && <ConfirmDialog ask={ask} close={(v) => { ask.resolve(v); setAsk(null) }} />}
    </UiContext.Provider>
  )
}

function ConfirmDialog({ ask, close }) {
  const [typed, setTyped] = useState('')
  return (
    <Modal title={ask.title} onClose={() => close(false)}>
      <form onSubmit={(e) => { e.preventDefault(); close(true) }}>
        <p>{ask.body}</p>
        {ask.type && (
          <Field label={`Type ${ask.type} to confirm`}>
            <input value={typed} onChange={(e) => setTyped(e.target.value)} autoComplete="off" />
          </Field>
        )}
        <div className="actions">
          <button type="button" className="ghost" onClick={() => close(false)}>Cancel</button>
          <button className={ask.safe ? '' : 'danger'} disabled={!!ask.type && typed !== ask.type}>{ask.action || 'Confirm'}</button>
        </div>
      </form>
    </Modal>
  )
}

/** Native dialog: traps focus, closes with Escape and returns focus when closed. */
export function Modal({ title, onClose, wide, children }) {
  const ref = useRef(null)
  const id = useId()
  useEffect(() => {
    const d = ref.current
    d.showModal()
    return () => d.close()
  }, [])
  return (
    <dialog ref={ref} className={wide ? 'wide' : ''} aria-labelledby={id}
      onCancel={(e) => { e.preventDefault(); onClose() }}
      onMouseDown={(e) => e.target === ref.current && onClose()}>
      <div className="modal-body">
        <header><h2 id={id}>{title}</h2><button className="icon" type="button" aria-label="Close" onClick={onClose}>×</button></header>
        {children}
      </div>
    </dialog>
  )
}

/* ---------------------------------------------------------------- building blocks */
const GLYPH = { good: '✓', warning: '!', serious: '▲', critical: '✕', neutral: '•' }
export const Icon = ({ kind }) => <span className={`glyph ${kind}`} aria-hidden="true">{GLYPH[kind] || GLYPH.neutral}</span>
/** Status is always an icon and a word, never colour alone. */
export const Badge = ({ kind = 'neutral', children }) => <span className="badge"><Icon kind={kind} />{children}</span>

const KIND = {
  info: 'neutral', low: 'neutral', medium: 'warning', high: 'serious', critical: 'critical',
  ALLOW: 'good', MONITOR: 'neutral', RATE_LIMIT: 'warning', BLOCK: 'serious', ISOLATE: 'critical',
  STEP_UP: 'warning', DENY: 'critical',
  enforced: 'good', simulated: 'neutral', suppressed: 'neutral', awaiting_approval: 'warning', failed: 'critical',
  trusted: 'good', active: 'neutral', threat: 'warning', blocked: 'serious', isolated: 'critical',
  new: 'serious', investigating: 'warning', resolved: 'good', false_positive: 'neutral',
  APPROVED: 'good', PENDING: 'warning', REVOKED: 'critical', EXPIRED: 'neutral',
  ok: 'good', skipped: 'neutral', error: 'critical',
  emergency_stop: 'critical', alert_only: 'warning', not_inspected: 'warning',
  ENFORCED: 'good', SIMULATED: 'neutral', ENFORCEMENT_FAILED: 'critical', EMERGENCY_STOP: 'critical',
  not_applicable: 'neutral', held: 'warning', timed_out: 'critical', rejected: 'neutral', interrupted: 'critical',
  completed: 'good', partial: 'critical', running: 'warning', nothing_to_do: 'neutral',
  PENDING_APPROVAL: 'warning', REMOVED: 'neutral', REJECTED: 'neutral', EXECUTED: 'good', UNINSPECTED: 'warning',
}
export const kindOf = (v) => KIND[v] || 'neutral'
export const Status = ({ value }) => (value ? <Badge kind={kindOf(value)}>{value.replace(/_/g, ' ').toLowerCase()}</Badge> : '—')

/** The stages of a response, plus the states in which nothing was enforced. */
export const STAGES = {
  Detected: ['warning', 'Something suspicious was seen. Nothing was changed.'],
  Recommended: ['warning', 'A response was suggested. It waits for a person.'],
  'Awaiting approval': ['warning', 'It is in the approval queue. Nothing is blocked until a person approves it.'],
  Approved: ['neutral', 'A person approved it. This does not mean that it is in the firewall.'],
  Enforced: ['good', 'A readback confirmed that the rule is in the kernel.'],
  Failed: ['critical', 'It was requested but not confirmed. Treat the traffic as not blocked.'],
  Expired: ['neutral', 'Its time ran out, so it no longer applies.'],
  Recovered: ['good', 'It had failed or been stopped, and is now confirmed in the kernel. For an undone response: traffic from the source was seen passing again.'],
  Simulated: ['neutral', 'Recorded only. Real traffic is not affected.'],
  Stopped: ['critical', 'The emergency stop is on, so it is not applied.'],
  Removed: ['neutral', 'A person, or an undo, removed it.'],
  Rejected: ['neutral', 'A person refused it.'],
}
const ALERT_STAGE = { enforced: 'Enforced', simulated: 'Simulated', failed: 'Failed', awaiting_approval: 'Recommended', emergency_stop: 'Stopped' }
const RULE_STAGE = { PENDING_APPROVAL: 'Recommended', EXECUTED: 'Approved', ENFORCED: 'Enforced', ENFORCEMENT_FAILED: 'Failed', EXPIRED: 'Expired',
  SIMULATED: 'Simulated', EMERGENCY_STOP: 'Stopped', REMOVED: 'Removed', REJECTED: 'Rejected' }
export const alertStage = (enforcement) => ALERT_STAGE[enforcement] || 'Detected'
export const changeStage = (c) => (c.to === 'ENFORCED' && ['ENFORCEMENT_FAILED', 'EMERGENCY_STOP'].includes(c.from) ? 'Recovered' : RULE_STAGE[c.to])
export const Stage = ({ value }) => <span title={STAGES[value][1]}><Badge kind={STAGES[value][0]}>{value}</Badge></span>

export function Card({ title, sub, actions, className = '', children }) {
  return (
    <section className={`card ${className}`}>
      {title && <header><div><h2>{title}</h2>{sub && <p className="muted">{sub}</p>}</div>{actions && <div className="actions">{actions}</div>}</header>}
      {children}
    </section>
  )
}

export function Tile({ label, value, sub, kind }) {
  return (
    <div className="tile">
      <div className="muted">{label}</div>
      <div className="value">{kind && <Icon kind={kind} />}{value}</div>
      {sub && <div className="muted">{sub}</div>}
    </div>
  )
}

export function Field({ label, hint, children }) {
  return <label className="field"><span>{label}</span>{children}{hint && <small className="muted">{hint}</small>}</label>
}

/** Loading, error and ready states for a useApi result. */
export function Load({ of, children }) {
  return (
    <>
      {of.error && <p className="notice critical" role="alert"><Icon kind="critical" /> {of.error}{of.data && ' Showing the last data received.'} <button className="link" onClick={of.reload}>Try again</button></p>}
      {of.data != null ? children(of.data) : !of.error && <p className="muted pad" aria-busy="true">Loading…</p>}
    </>
  )
}

/** columns: [heading, (row) => cell, sortKey?]. Long tables are split into pages. */
export function Table({ rows, columns, rowKey, empty = 'Nothing to show yet.', onRow, caption, pageSize = 25 }) {
  const [sort, setSort] = useState(null)
  const [wanted, setPage] = useState(0)
  const sorted = useMemo(() => {
    if (!sort) return rows
    const key = columns[sort.i][2]
    const val = (r) => key(r) ?? ''
    return [...rows].sort((a, b) => (val(a) > val(b) ? 1 : val(a) < val(b) ? -1 : 0) * sort.dir)
  }, [rows, sort, columns])
  if (!rows.length) return <p className="muted pad">{empty}</p>
  const pages = Math.ceil(rows.length / pageSize)
  const page = Math.min(wanted, pages - 1)        // the list can get shorter while it is open
  const from = page * pageSize
  return (<>
    <div className="table-wrap" tabIndex={0} role="region" aria-label={caption}>
      <table>
        <caption className="sr-only">{caption}</caption>
        <thead><tr>{columns.map(([h, , key], i) => (
          <th key={h || i} scope="col" aria-sort={sort?.i === i ? (sort.dir > 0 ? 'ascending' : 'descending') : undefined}>
            {key
              ? <button className="sort" onClick={() => setSort((s) => ({ i, dir: s?.i === i ? -s.dir : 1 }))}>{h}{sort?.i === i ? (sort.dir > 0 ? ' ↑' : ' ↓') : ''}</button>
              : h || <span className="sr-only">Actions</span>}
          </th>))}</tr></thead>
        <tbody>{sorted.slice(from, from + pageSize).map((r) => (
          <tr key={rowKey(r)}>{columns.map(([h, cell], i) => (
            <td key={h || i}>{onRow && i === 0 ? <button className="link" onClick={() => onRow(r)}>{cell(r)}</button> : cell(r)}</td>))}
          </tr>))}</tbody>
      </table>
    </div>
    {pages > 1 && (
      <nav className="pager" aria-label={`${caption} pages`}>
        <button className="ghost" disabled={!page} onClick={() => setPage(page - 1)}>Previous</button>
        <span className="muted" role="status">{from + 1}–{Math.min(from + pageSize, rows.length)} of {rows.length}</span>
        <button className="ghost" disabled={page >= pages - 1} onClick={() => setPage(page + 1)}>Next</button>
      </nav>)}
  </>)
}

export function KeyValues({ items }) {
  return <dl className="kv">{items.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v ?? '—'}</dd></div>)}</dl>
}

/** A form that validates, submits once, reports the result and resets only on success. */
export function Form({ onSubmit, submit, children, className = '' }) {
  const [busy, setBusy] = useState(false)
  const [key, setKey] = useState(0)
  return (
    <form key={key} className={`form ${className}`} onSubmit={async (e) => {
      e.preventDefault()
      const data = Object.fromEntries(new FormData(e.currentTarget))
      setBusy(true)
      try {
        if (await onSubmit(data)) setKey((k) => k + 1)
      } finally { setBusy(false) }
    }}>
      {children}
      <div className="actions"><button disabled={busy}>{busy ? 'Working…' : submit}</button></div>
    </form>
  )
}
