import { useContext, useState } from 'react'
import { api, bytes, num, useApi, when, words } from '../api'
import { Badge, Card, Field, Form, Icon, KeyValues, Load, Modal, Session, Status, Table, useCan, useUi } from '../ui'
import { Filters } from './monitor'

/* ---------------------------------------------------------------------------------- audit */
export function Audit() {
  const can = useCan()
  const ui = useUi()
  const [f, setF] = useState({ q: '', kind: '' })
  const query = new URLSearchParams(f)
  const rows = useApi(can('analyst') ? `/audit?${query}&limit=200` : null, 10000)
  const [check, setCheck] = useState(null)
  const [open, setOpen] = useState(null)
  return (
    <>
      <Card title="Audit log integrity" sub="Checks every record for changes, deletions and reordering."
        actions={<button onClick={async () => { setCheck(null); const r = await ui.run(() => api('/audit/verify')); if (r) setCheck(r) }}>Verify now</button>}>
        {check && <p className={`notice ${check.valid ? '' : 'critical'}`} role="status"><Icon kind={check.valid ? (check.keyed ? 'good' : 'warning') : 'critical'} />{' '}
          {check.valid ? `${num(check.records_checked)} records are intact. ${check.keyed ? 'The log is protected by a secret key.' : 'No secret key is set, so someone who can write the file could rebuild the log unnoticed.'}`
            : `Problem${check.broken_at_line ? ` at record ${num(check.broken_at_line)}` : ''}: ${check.reason}.`}</p>}
      </Card>
      {can('analyst') ? (
        <Card title="Audit log" sub="Newest first, up to 200" actions={can('admin') && <>
          <a className="button ghost" href={`/api/v1/audit/export?format=csv&${query}`} download>Export CSV</a>
          <a className="button ghost" href={`/api/v1/audit/export?format=jsonl&${query}`} download>Export JSON</a></>}>
          <Filters value={f} onChange={setF} options={[['kind', 'Record type', ['flow', 'admin', 'rule_state', 'sensor', 'zt_access', 'zt_session_revoked', 'audit_gap']]]} />
          <Load of={rows}>{(d) => <Table caption="Audit records" rows={d} rowKey={(r) => r.hash} onRow={setOpen} empty="No records match." columns={[
            ['Time', (r) => when(r.ts)], ['Type', (r) => words(r.type)], ['Event', (r) => words(r.label || r.action || r.decision)],
            ['Who or where', (r) => r.by || r.user || r.src_ip], ['Severity', (r) => <Status value={r.severity} />], ['Result', (r) => <Status value={r.enforcement} />],
            ['Details', (r) => <span className="clip">{r.rationale || r.reasons?.at(-1) || r.reason}</span>]]} />}</Load>
          {can('admin') && <p className="muted pad">Exports use these filters and include up to 10,000 of the newest records.</p>}
        </Card>) : <Card><p className="muted pad">Your role cannot read audit records. Ask an administrator for the analyst role.</p></Card>}
      {open && <Modal wide title="Audit record" onClose={() => setOpen(null)}><pre>{JSON.stringify(open, null, 2)}</pre></Modal>}
    </>
  )
}

/* --------------------------------------------------------------------------------- health */
const AdminOnly = ({ children }) => (useCan()('admin') ? children : <Card><p className="muted pad">Only administrators can use this page.</p></Card>)

export function Health() {
  const can = useCan()
  const status = useApi('/system/status', 5000)
  const nics = useApi(can('analyst') ? '/system/interfaces' : null, 10000)
  return (
    <div className="grid">
      <Card className="span-6" title="Service health"><Load of={status}>{(s) => (<>
        {Object.entries(s.checks).map(([k, ok]) => <p key={k}><Badge kind={ok ? 'good' : 'critical'}>{words(k)}: {ok ? 'OK' : 'problem'}</Badge></p>)}
        {s.housekeeping_error && <p className="notice critical">{s.housekeeping_error}</p>}
        {!s.audit.healthy && <p className="notice critical">The audit log cannot be written. {num(s.audit.waiting)} records are waiting in memory, and {num(s.audit.lost)} were lost. {s.audit.error}</p>}
        <KeyValues items={[['Version', s.version], ['Environment', words(s.environment)], ['Running for', `${num(s.uptime_s / 60)} minutes`],
          ['Sign-in required', s.auth_enabled ? 'Yes' : 'No (demo only)'], ['State storage', s.state_backend], ['Platform', s.host.platform],
          ['System load', `${num(s.host.load_1m, 2)} on ${s.host.cpus} CPUs`], ['Service memory', bytes(s.host.process_memory_bytes)],
          ['Disk free', `${bytes(s.host.disk_free_bytes)} of ${bytes(s.host.disk_total_bytes)}`],
          ['TLS certificate', s.maintenance?.certificate ? `${words(s.maintenance.certificate.status)}${s.maintenance.certificate.days_left != null ? `, ${num(s.maintenance.certificate.days_left)} days left` : ''}` : 'Not monitored here'],
          ['Log forwarding', s.siem.enabled.length ? `${s.siem.enabled.join(', ')}: ${num(s.siem.sent)} sent, ${num(s.siem.errors)} errors` : 'Not set up']]} /></>)}</Load>
      </Card>
      <Card className="span-6" title="Sensors" sub="A sensor that has not reported for 30 seconds is out of date. Traffic it cannot analyse still follows the address rules.">
        <Load of={status}>{(s) => <Table caption="Sensors" rows={s.sensors} rowKey={(x) => x.sensor} empty="No sensor has reported since the service started." columns={[
          ['Sensor', (x) => x.sensor], ['Type', (x) => words(x.kind)], ['Status', (x) => <Badge kind={x.stale ? 'critical' : 'good'}>{x.stale ? 'not reporting' : 'reporting'}</Badge>],
          ['Packets', (x) => num(x.stats.packets)], ['Not analysed', (x) => num(Object.entries(x.stats).reduce((n, [k, v]) => n + (k.startsWith('uninspected_') ? v : 0), 0))],
          ['Flows lost', (x) => num((x.stats.flows_lost || 0) + (x.stats.flows_refused || 0))], ['Last report', (x) => when(x.last_report)]]} />}</Load>
      </Card>
      {can('analyst') && <Card className="span-6" title="Network interfaces" sub="As seen by this server or container"><Load of={nics}>{(rows) => <Table caption="Interfaces" rows={rows} rowKey={(n) => n.index} columns={[
        ['Name', (n) => <code>{n.name}</code>, (n) => n.name], ['State', (n) => n.state || 'unknown'], ['Received', (n) => bytes(n.rx_bytes), (n) => n.rx_bytes], ['Sent', (n) => bytes(n.tx_bytes), (n) => n.tx_bytes]]} />}</Load></Card>}
      {can('admin') && <><Intel /><Logs /></>}
      <Simulator />
    </div>
  )
}

/* ---------------------------------------------------------------------------- configuration */
export function Configuration() {
  const config = useApi(useCan()('admin') ? '/system/config' : null, 0)
  return (
    <AdminOnly>
      <Card title="Configuration" sub={config.data?.note}><Load of={config}>{(c) => (<>
        {c.problems.length ? c.problems.map((p) => <p key={p} className="notice critical"><Icon kind="critical" /> {p}</p>) : <p><Badge kind="good">No configuration problems found</Badge></p>}
        <KeyValues items={[...Object.entries(c.settings).map(([k, v]) => [k, v ? <code>{v}</code> : 'Default']), ...Object.entries(c.secrets).map(([k, v]) => [k, v ? 'Set (hidden)' : 'Not set'])]} /></>)}</Load></Card>
    </AdminOnly>
  )
}

/* ------------------------------------------------------------------------- users and roles */
export function Users() {
  return <div className="grid"><Password /><TwoStep />{useCan()('admin') ? <><Keys /><UserList /></>
    : <Card className="span-6"><p className="muted pad">Only administrators can manage users and API keys.</p></Card>}</div>
}

function Password() {
  const ui = useUi()
  const me = useContext(Session)
  const mfa = useApi(me.kind === 'user' && me.auth_enabled ? '/auth/mfa' : null, 15000)
  if (me.kind !== 'user' || !me.auth_enabled) return null
  return (
    <Card className="span-6" title="Change your password" sub="You will be signed out everywhere.">
      <Form submit="Change password" onSubmit={async (d) => {
        if (d.next !== d.again) { ui.notify('The new passwords do not match.', 'critical'); return undefined }
        const ok = await ui.run(() => api('/auth/password', { method: 'POST', body: { current: d.current, new: d.next, code: d.code || null } }))
        if (ok) location.reload()
        return ok
      }}>
        <Field label="Current password"><input name="current" type="password" autoComplete="current-password" required /></Field>
        <Field label="New password" hint="At least 12 characters"><input name="next" type="password" autoComplete="new-password" minLength={12} required /></Field>
        <Field label="New password again"><input name="again" type="password" autoComplete="new-password" minLength={12} required /></Field>
        {mfa.data?.enabled && <CodeField />}</Form>
    </Card>
  )
}

const CodeField = () => <Field label="Code" hint="From your authenticator app, or a recovery code"><input name="code" autoComplete="one-time-code" required maxLength={32} /></Field>
const PasswordField = () => <Field label="Your password"><input name="password" type="password" autoComplete="current-password" required maxLength={256} /></Field>

function RecoveryCodes({ codes, onDone }) {
  return (
    <div>
      <p className="notice warning"><Icon kind="warning" /> Save these recovery codes now. They are shown only once. Each one works once, if you lose your phone.</p>
      <ul className="codes" aria-label="Recovery codes">{codes.map((c) => <li key={c}><code>{c}</code></li>)}</ul>
      <div className="actions"><button onClick={onDone}>I have saved them</button></div>
    </div>
  )
}

/** Set up an authenticator app: password, then secret, then a code, then recovery codes. */
export function MfaSetup({ onDone }) {
  const ui = useUi()
  const [setup, setSetup] = useState(null)
  const [codes, setCodes] = useState(null)
  if (codes) return <RecoveryCodes codes={codes} onDone={onDone} />
  if (!setup) {
    return <Form submit="Continue" onSubmit={async (d) => {
      const out = await ui.run(() => api('/auth/mfa/setup', { method: 'POST', body: d }))
      if (out) setSetup(out)
      return out
    }}><PasswordField /></Form>
  }
  return (
    <>
      <ol>
        <li>In your authenticator app, add an account by entering this key: <code className="secret">{setup.secret.match(/.{1,4}/g).join(' ')}</code> (time-based, 6 digits). On your phone, you can <a href={setup.uri}>open the app instead</a>.</li>
        <li>Enter the code that the app shows, within 10 minutes.</li>
      </ol>
      <Form submit="Turn on two-step sign-in" onSubmit={async (d) => {
        const out = await ui.run(() => api('/auth/mfa/enable', { method: 'POST', body: d }))
        if (out) setCodes(out.recovery_codes)
        return out
      }}><Field label="Code from the app"><input name="code" inputMode="numeric" autoComplete="one-time-code" required maxLength={8} /></Field></Form>
    </>
  )
}

function TwoStep() {
  const ui = useUi()
  const me = useContext(Session)
  const local = me.kind === 'user' && me.auth_enabled
  const mfa = useApi(local ? '/auth/mfa' : null, 0)
  const [open, setOpen] = useState(null)      // 'setup', 'codes' or 'off'
  const [codes, setCodes] = useState(null)
  if (!local) return null
  const close = () => { setOpen(null); setCodes(null); mfa.reload() }
  return (
    <Card className="span-6" title="Two-step sign-in" sub="Also asks for a code from an authenticator app. API keys do not use it.">
      <Load of={mfa}>{(m) => (
        <>
          <p><Badge kind={m.enabled ? 'good' : 'warning'}>{m.enabled ? 'on' : 'off'}</Badge> {m.enabled ? `${m.recovery_codes_left} recovery codes left.` : !m.available ? 'This server has no NGFW_MFA_KEY, so it cannot be turned on.' : ''}
            {m.required && ' Your role must use it.'}</p>
          <div className="actions">
            {!m.enabled && m.available && <button onClick={() => setOpen('setup')}>Set up</button>}
            {m.enabled && <button className="ghost" onClick={() => setOpen('codes')}>New recovery codes</button>}
            {m.enabled && !m.required && <button className="ghost" onClick={() => setOpen('off')}>Turn off</button>}
          </div>
        </>)}</Load>
      {open === 'setup' && <Modal title="Set up two-step sign-in" onClose={close}><MfaSetup onDone={close} /></Modal>}
      {open === 'codes' && <Modal title="New recovery codes" onClose={close}>{codes ? <RecoveryCodes codes={codes} onDone={close} />
        : <Form submit="Replace my codes" onSubmit={async (d) => {
          const out = await ui.run(() => api('/auth/mfa/recovery-codes', { method: 'POST', body: d }))
          if (out) setCodes(out.recovery_codes)
          return out
        }}><p>Your old recovery codes will stop working.</p><PasswordField /><CodeField /></Form>}</Modal>}
      {open === 'off' && <Modal title="Turn off two-step sign-in" onClose={close}>
        <Form submit="Turn off" onSubmit={async (d) => {
          const out = await ui.run(() => api('/auth/mfa/disable', { method: 'POST', body: d }), { done: 'Two-step sign-in is off.' })
          if (out) close()
          return out
        }}><PasswordField /><CodeField /></Form></Modal>}
    </Card>
  )
}

const ROLES = { viewer: 'can view', analyst: 'can also respond to incidents', admin: 'full control' }
const RoleSelect = (props) => <select {...props}>{Object.entries(ROLES).map(([r, t]) => <option key={r} value={r}>{words(r)} ({t})</option>)}</select>

function UserList() {
  const ui = useUi()
  const me = useContext(Session)
  const users = useApi('/auth/users', 15000)
  const [reset, setReset] = useState(null)
  const save = async (u, body, done, confirm) => {
    const ok = await ui.run(() => api(`/auth/users/${encodeURIComponent(u)}`, body ? { method: 'PUT', body } : { method: 'DELETE' }), { done, confirm })
    users.reload()
    return ok
  }
  return (
    <Card className="span-12" title="Console users" sub="Changing a user signs them out everywhere.">
      <Load of={users}>{(rows) => <Table caption="Users" rows={rows} rowKey={(u) => u.username} empty="No local users." columns={[
        ['User', (u) => u.username, (u) => u.username],
        ['Role', (u) => <RoleSelect aria-label={`Role of ${u.username}`} value={u.role} disabled={u.username === me.username} onChange={(e) => save(u.username, { role: e.target.value }, 'Role changed.', {
          title: `Make ${u.username} ${e.target.value}?`, action: 'Change role', body: `This role ${ROLES[e.target.value]}.` })} />],
        ['Status', (u) => <Badge kind={u.disabled ? 'neutral' : u.locked ? 'warning' : 'good'}>{u.disabled ? 'disabled' : u.locked ? 'locked' : 'active'}</Badge>],
        ['Two-step sign-in', (u) => <Badge kind={u.mfa ? 'good' : 'neutral'}>{u.mfa ? 'on' : 'off'}</Badge>],
        ['', (u) => u.username !== me.username && <div className="actions">
          {u.mfa && <button className="ghost" onClick={() => save(u.username, { reset_mfa: true }, 'Two-step sign-in was reset.', {
            title: `Reset two-step sign-in for ${u.username}?`, action: 'Reset', body: 'First confirm who is asking, for example in person. Until they set it up again, only a password protects this account.' })}>Reset two-step</button>}
          {u.locked && <button className="ghost" onClick={() => save(u.username, { unlock: true }, 'Account unlocked.')}>Unlock</button>}
          <button className="ghost" onClick={() => setReset(u.username)}>Reset password</button>
          <button className="ghost" onClick={() => save(u.username, { disabled: !u.disabled }, 'User updated.')}>{u.disabled ? 'Enable' : 'Disable'}</button>
          <button className="ghost" onClick={() => save(u.username, null, 'User deleted.', { title: `Delete ${u.username}?`, action: 'Delete', body: 'This cannot be undone. Their audit records are kept.' })}>Delete</button></div>]]} />}</Load>
      <Form submit="Add user" onSubmit={async (d) => {
        const ok = await ui.run(() => api('/auth/users', { method: 'POST', body: d }), { done: `${d.username} was added.` })
        users.reload()
        return ok
      }}>
        <Field label="Username"><input name="username" required maxLength={64} autoComplete="off" /></Field>
        <Field label="Password" hint="At least 12 characters"><input name="password" type="password" required minLength={12} autoComplete="new-password" /></Field>
        <Field label="Role"><RoleSelect name="role" defaultValue="viewer" /></Field></Form>
      {reset && <Modal title={`Reset password for ${reset}`} onClose={() => setReset(null)}>
        <Form submit="Reset password" onSubmit={async (d) => { const ok = await save(reset, d, 'Password reset.'); if (ok) setReset(null); return false }}>
          <Field label="New password" hint="At least 12 characters"><input name="password" type="password" required minLength={12} autoComplete="new-password" /></Field></Form></Modal>}
    </Card>
  )
}

function Keys() {
  const ui = useUi()
  const keys = useApi('/auth/apikeys', 15000)
  const [made, setMade] = useState(null)
  return (
    <Card className="span-6" title="API keys" sub="For sensors and integrations. Collector keys can only submit flows.">
      <Load of={keys}>{(rows) => <Table caption="API keys" rows={rows} rowKey={(k) => k.id} empty="No API keys." columns={[
        ['Name', (k) => k.name, (k) => k.name], ['Role', (k) => words(k.role)], ['Created', (k) => when(k.created), (k) => k.created],
        ['Expires', (k) => (!k.expires ? 'Never' : k.expires * 1000 < Date.now() ? <Badge kind="critical">expired</Badge> : when(k.expires)), (k) => k.expires || Infinity],
        ['', (k) => <button className="ghost" onClick={async () => { if (await ui.run(() => api(`/auth/apikeys/${k.id}`, { method: 'DELETE' }), { done: 'Key revoked.',
          confirm: { title: `Revoke ${k.name}?`, action: 'Revoke', body: 'Anything using this key stops working immediately.' } })) keys.reload() }}>Revoke</button>]]} />}</Load>
      <Form submit="Create key" onSubmit={async (d) => {
        const out = await ui.run(() => api('/auth/apikeys', { method: 'POST', body: { ...d, expires_days: d.expires_days ? Number(d.expires_days) : null } }))
        if (out) { setMade(out.api_key); keys.reload() }
        return out
      }}>
        <Field label="Name"><input name="name" required maxLength={64} /></Field>
        <Field label="Role"><select name="role"><option value="collector">Collector</option><option value="viewer">Viewer</option><option value="analyst">Analyst</option><option value="admin">Admin</option></select></Field>
        <Field label="Expires after"><select name="expires_days" defaultValue="365"><option value="30">30 days</option><option value="90">90 days</option><option value="365">1 year</option><option value="">Never</option></select></Field></Form>
      {made && <Modal title="Copy this key now" onClose={() => setMade(null)}><p>It will not be shown again.</p><pre>{made}</pre></Modal>}
    </Card>
  )
}

export function Backups() {
  return <AdminOnly><BackupList /></AdminOnly>
}

function BackupList() {
  const ui = useUi()
  const list = useApi('/system/backups', 15000)
  const status = useApi('/system/status', 10000)
  return (
    <div className="grid">
      <Card className="span-12" title="Backups" sub="Include password hashes, so store downloads securely."
        actions={<button onClick={async () => { if (await ui.run(() => api('/system/backups', { method: 'POST' }), { done: (r) => `${r.name} created and verified.` })) list.reload() }}>Back up now</button>}>
        <Load of={list}>{(rows) => <Table caption="Backups" rows={rows} rowKey={(b) => b.name} empty="No backups yet." columns={[
          ['Created', (b) => when(b.created), (b) => b.created], ['Type', (b) => (b.scheduled ? 'Scheduled' : 'Manual'), (b) => b.scheduled], ['Size', (b) => bytes(b.size), (b) => b.size],
          ['File', (b) => <a href={`/api/v1/system/backups/${b.name}`} download>{b.name}</a>]]} />}</Load>
      </Card>
      <Card className="span-6" title="Schedule" sub="Set NGFW_BACKUP_EVERY_H and NGFW_BACKUP_KEEP to change it. Manual backups are never deleted.">
        <Load of={status}>{({ maintenance: m }) => (!m ? <p className="muted">Unavailable until a model is loaded.</p> : <>
          <p>{m.backup_every_h ? <Badge kind={m.backup_error ? 'critical' : 'good'}>{m.backup_error ? 'The last scheduled backup failed' : `Every ${num(m.backup_every_h, 1)} hours`}</Badge>
            : <Badge kind="warning">Scheduled backups are off</Badge>}</p>
          {m.backup_error && <p className="notice critical">{m.backup_error}. It is tried again every 10 minutes.</p>}
          {m.backup_every_h > 0 && <p className="muted">Keeps the newest {num(m.backup_keep)} scheduled backups, on this server only. Copy them to another machine too.</p>}</>)}</Load>
      </Card>
      <Card className="span-6" title="Restore" sub="For safety, restoring works only from the command line, with the service stopped.">
        <pre>python -m ngfw.cli restore FILE --env .env</pre>
        <p className="muted">The backup is checked before anything changes, and current data is kept under another name. Restoring signs everyone out. If the emergency stop is on, it stays on.</p>
      </Card>
    </div>
  )
}

function Intel() {
  const ui = useUi()
  const intel = useApi('/intel', 30000)
  return (
    <Card className="span-6" title="Threat intelligence" actions={<button className="ghost" onClick={async () => { await ui.run(() => api('/intel/refresh', { method: 'POST' }), {
      done: (r) => (r.sources?.length ? `${num(r.indicators)} indicators loaded.` : ['No sources are set up, so nothing was loaded.', 'warning']) }); intel.reload() }}>Refresh</button>}>
      <Load of={intel}>{(i) => <KeyValues items={[['Sources', i.sources?.join(', ') || 'None set up'], ['Indicators', num(i.indicators)], ['Last refresh', i.last_refresh ? when(i.last_refresh) : 'Never']]} />}</Load>
    </Card>
  )
}

function Logs() {
  const [level, setLevel] = useState('')
  const logs = useApi(`/system/logs?level=${level}`, 5000)
  return (
    <Card className="span-12" title="Service log" sub="Recent lines from this server">
      <div className="filters"><Field label="Level"><select value={level} onChange={(e) => setLevel(e.target.value)}><option value="">All</option>
        {['INFO', 'WARNING', 'ERROR', 'CRITICAL'].map((l) => <option key={l} value={l}>{words(l)}</option>)}</select></Field></div>
      <Load of={logs}>{(rows) => <Table caption="Service log" rows={rows} rowKey={(r) => `${r.ts}${r.message}`} empty="No log lines." columns={[
        ['Time', (r) => when(r.ts)], ['Level', (r) => words(r.level)], ['Component', (r) => r.logger], ['Message', (r) => <code>{r.message}</code>]]} />}</Load>
    </Card>
  )
}

function Simulator() {
  const can = useCan()
  const ui = useUi()
  const me = useContext(Session)
  const allowed = me.simulator_allowed && can('analyst')
  const summary = useApi(allowed ? '/summary' : null, 3000)
  const list = useApi(allowed ? '/simulator/campaigns' : null, 0)
  if (!allowed) return null
  const call = async (path, done) => { await ui.run(() => api(`/simulator/${path}`, { method: 'POST' }), { done }); summary.reload() }
  return (
    <Card className="span-6" title="Demo traffic" sub="Generates synthetic traffic. Available only with the demo model, outside production, and when rules are not enforced.">
      <Load of={summary}>{(s) => (<>
        <p><Badge kind={s.simulator.running ? 'warning' : 'neutral'}>{s.simulator.running ? 'Running: figures include synthetic traffic' : 'Stopped'}</Badge></p>
        <button onClick={() => call(s.simulator.running ? 'stop' : 'start', s.simulator.running ? 'Demo traffic stopped.' : 'Demo traffic started.')}>{s.simulator.running ? 'Stop' : 'Start'} demo traffic</button>
        {s.simulator.running && <Form submit="Simulate attack" onSubmit={(d) => call(`attack?campaign=${encodeURIComponent(d.campaign)}`, 'Simulated attack queued.')}>
          <Field label="Attack"><select name="campaign">{(list.data || []).map((c) => <option key={c}>{c}</option>)}</select></Field></Form>}
      </>)}</Load>
    </Card>
  )
}
