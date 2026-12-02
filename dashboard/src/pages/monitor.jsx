import { useEffect, useMemo, useState } from 'react'
import { api, bytes, num, pct, useApi, when, words } from '../api'
import { Bars, Heatmap, ThreatTimeline, Topology } from '../charts'
import { Badge, Card, Field, Form, KeyValues, Load, Modal, STAGES, Stage, Status, Table, Tile, alertStage, useCan, useUi } from '../ui'
import { ResponseLifecycle } from './control'

/* ------------------------------------------------------------------------------ overview */
export function enforcementState(fw) {
  if (fw.suspended) return ['critical', 'Stopped (emergency)']
  if (!fw.healthy) return ['critical', 'Failing']
  return fw.live ? ['good', 'Enforcing'] : ['warning', 'Not enforcing (simulation)']
}

export function Overview({ stream }) {
  const summary = useApi('/summary', 3000)
  const status = useApi('/system/status', 5000)
  const timeline = useApi('/timeline?minutes=30', 10000)
  const open = useApi('/alerts?severity=critical&status=new&limit=1000', 15000)
  const can = useCan()
  const sensors = useApi('/sensors', 3000)
  const audit = useApi(can('analyst') ? '/audit?limit=8' : null, 5000)
  // One row per distinct finding: a scan of 200 ports is reported once per port, so repeats are merged.
  const seen = new Set()
  const recent = stream.events.filter((e) => e.type !== 'flow' || !['BENIGN', 'RULE_MATCH'].includes(e.label)).filter((e) => {
    const k = e.type === 'flow' ? [e.label, e.src_ip, e.dst_ip, e.detector, e.enforcement].join('|') : `${e.seq}`
    if (seen.has(k)) return false
    seen.add(k); return true
  }).slice(0, 12)
  return (
    <>
      <Load of={status}>{(st) => {
        const [kind, text] = enforcementState(st.firewall)
        const ready = Object.values(st.checks).every(Boolean)
        const critical = open.data?.length
        const risk = !ready || st.firewall.suspended || critical ? ['critical', 'Action needed']
          : !st.firewall.live ? ['warning', 'Monitoring only'] : ['good', 'Protected']
        return (
          <div className="tiles">
            <Tile label="Security status" value={open.data ? risk[1] : '—'} kind={open.data ? risk[0] : undefined}
              sub={critical ? `${critical === 1000 ? '1,000+' : critical} new critical alerts` : open.data ? 'No new critical alerts' : 'Checking alerts'} />
            <Tile label="Firewall" value={text} kind={kind}
              sub={st.firewall.kernel_error || st.firewall.state_error || `${num(st.firewall.rules_enforced)} of ${num(st.firewall.rules_desired)} rules in the kernel`} />
            <Tile label="AI engine" value={st.checks.model_loaded ? 'Running' : 'Unavailable'} kind={st.checks.model_loaded ? 'good' : 'critical'}
              sub={summary.data && `${num(summary.data.latency_ms_p50, 2)} ms per flow (median), ${num(summary.data.model_errors)} errors`} />
            <Tile label="System load" value={`${num(st.host.load_1m, 2)} / ${st.host.cpus} CPUs`}
              sub={`${bytes(st.host.process_memory_bytes)} memory, ${bytes(st.host.disk_free_bytes)} disk free`} />
          </div>)
      }}</Load>
      <Load of={summary}>{(s) => (
        <div className="tiles">
          <Tile label="Devices seen" value={num(s.hosts_seen)} sub={`${num(s.trusted_hosts)} trusted`} />
          <Tile label="Active access sessions" value={num(s.active_sessions)} sub="Zero Trust sessions" />
          <Tile label="Threats detected" value={num(s.threats)} sub={`in ${num(s.flows)} flows since start`} />
          <Tile label={s.enforcement.live ? 'Blocks and limits applied' : 'Blocks and limits simulated'} value={num(s.blocked + s.rate_limited)}
            sub={`${num(s.suppressed)} held back, ${num(s.enforcement_failures)} failed`} />
        </div>)}</Load>
      <div className="tiles">
        <Load of={sensors}>{(list) => {
          const stale = list.filter((x) => x.stale).length
          const st = list.reduce((a, x) => { for (const [k, v] of Object.entries(x.stats || {})) a[k] = (a[k] || 0) + v; return a }, {})
          const over = st.uninspected_overload || 0
          return <Tile label="Network sensors" value={!list.length ? 'None reporting' : stale ? `${stale} of ${list.length} stale` : `${list.length} reporting`}
            kind={!list.length || stale ? 'critical' : over ? 'warning' : 'good'}
            sub={list.length ? `${num(st.packets)} packets inspected, ${num(st.flows_sent)} flows${over ? `, ${num(over)} passed uninspected (overload)` : ''}` : 'No packets are being inspected'} />
        }}</Load>
        <Load of={summary}>{(s) => <>
          <Tile label="Automation" value={words(s.safety_mode)} kind={s.safety_mode === 'autonomous' ? 'warning' : 'good'}
            sub={s.ml_enforcement ? 'AI verdicts can act within the guardrails' : 'AI is advisory: it never blocks by itself'} />
          <Tile label="Waiting for approval" value={num(s.pending_approvals)} kind={s.pending_approvals ? 'warning' : undefined}
            sub={s.pending_approvals ? 'Nothing is blocked until a person approves' : 'No response is waiting'} />
        </>}</Load>
      </div>
      <div className="grid">
        <ResponseLifecycle />
        <Card className="span-8" title="Threats per minute" sub="Last 30 minutes"><Load of={timeline}>{(d) => <ThreatTimeline data={d} />}</Load></Card>
        <Card className="span-4" title="Threats by type" sub="Since the service started">
          <Load of={summary}>{(s) => <Bars items={Object.entries(s.class_counts).filter(([k]) => k !== 'BENIGN')
            .sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: words(k), value: v }))} />}</Load>
        </Card>
        <Card className="span-12" title="Recent security activity" actions={<Badge kind={stream.live ? 'good' : 'warning'}>{stream.live ? 'Live' : 'Reconnecting'}</Badge>}>
          <Table caption="Recent security activity" rows={recent} rowKey={(e) => e.seq} empty="No security activity yet." columns={[
            ['Time', (e) => when(e.ts)],
            ['Event', (e) => words(e.label || e.name || e.action || e.decision || e.type)],
            ['Severity', (e) => <Status value={e.severity} />],
            ['Source → destination', (e) => (e.src_ip ? <code>{e.src_ip} → {e.dst_ip || 'many'}{e.dst_port ? `:${e.dst_port}` : ''}</code> : '—')],
            ['Origin', (e) => (e.type !== 'flow' ? words(e.type) : e.detector ? `Rule: ${words(e.detector)}` : e.label === 'UNINSPECTED' ? 'Sensor' : <Badge kind="neutral">AI · advisory</Badge>)],
            ['Stage', (e) => (e.type === 'flow' && e.enforcement ? <Stage value={alertStage(e.enforcement)} /> : '—')],
            ['Details', (e) => <span className="clip">{e.rationale || e.reason || e.reasons?.at(-1) || `${e.src_ip || ''} → ${e.dst_ip || e.resource || ''}`}</span>],
          ]} />
        </Card>
        {can('analyst') && <Card className="span-12" title="Recent audit activity" sub="From the tamper-evident audit log">
          <Load of={audit}>{(rows) => <Table caption="Recent audit activity" rows={rows} rowKey={(r) => r.hash || `${r.ts}${r.action}`} empty="No audit records yet." columns={[
            ['Time', (r) => when(r.ts)], ['Record', (r) => words(r.type === 'flow' ? r.label : r.action || r.label || r.type)],
            ['Outcome', (r) => (r.enforcement ? <Status value={r.enforcement} /> : '—')], ['By', (r) => r.by || r.src_ip || '—'],
            ['Details', (r) => <span className="clip">{r.rationale || r.reason || ''}</span>]]} />}</Load>
        </Card>}
      </div>
    </>
  )
}

/* ------------------------------------------------------------------------------- network */
export function Network() {
  const topo = useApi('/topology?limit=150', 8000)
  const heat = useApi('/heatmap', 10000)
  const policy = useApi('/policy', 0)
  const [host, setHost] = useState(null)
  return (
    <div className="grid">
      <Card className="span-12" title="Network map" sub="Busiest and riskiest connections, grouped by segment"
        actions={host && <button className="ghost" onClick={() => setHost(null)}>Clear {host}</button>}>
        <Load of={topo}>{(d) => <Topology data={d} selected={host} onSelect={(id) => setHost((h) => (h === id ? null : id))} />}</Load>
      </Card>
      <Card className="span-12" title={host ? `Connections of ${host}` : 'Connections'} sub="Highest threat first">
        <Load of={topo}>{(d) => (
          <Table caption="Connections" rowKey={(l) => `${l.source}>${l.target}`}
            rows={d.links.filter((l) => !host || l.source === host || l.target === host)} columns={[
              ['Source', (l) => <code>{l.source}</code>, (l) => l.source], ['Destination', (l) => <code>{l.target}</code>, (l) => l.target],
              ['Flows', (l) => num(l.count), (l) => l.count], ['Highest threat', (l) => pct(l.threat, 0), (l) => l.threat],
              ['Most suspicious as', (l) => words(l.label), (l) => l.label],
            ]} />)}</Load>
      </Card>
      <Card className="span-6" title="Where threats are seen" sub="Counts by segment; darker means more"><Load of={heat}>{(d) => <Heatmap data={d} />}</Load></Card>
      <Card className="span-6" title="Segmentation policy" sub="Anything not listed is denied. Edit config/policy.yaml to change it.">
        <Load of={policy}>{(p) => (
          <Table caption="Allowed paths between segments" rowKey={(r) => r.join()} rows={Object.entries(p.segment_matrix)
            .flatMap(([from, to]) => Object.entries(to || {}).map(([t, ports]) => [from, t, ports.join(', ').replace('*', 'any')]))}
            columns={[['From', (r) => r[0]], ['To', (r) => r[1]], ['Ports', (r) => r[2]]]} />)}</Load>
      </Card>
    </div>
  )
}

/* ------------------------------------------------------------------------------- threats */
export const TYPES = ['ANOMALY', 'BOTNET_C2', 'BRUTEFORCE', 'DDOS', 'DNS_TUNNEL', 'DOS', 'EXFILTRATION', 'LATERAL_MOVEMENT',
  'MALWARE_DELIVERY', 'PORTSCAN', 'UNINSPECTED', 'WEB_ATTACK']
const STATES = ['new', 'investigating', 'resolved', 'false_positive']

export function Filters({ value, onChange, options }) {
  return (
    <div className="filters">
      <Field label="Search"><input type="search" value={value.q} maxLength={200} placeholder="IP address, user or text"
        onChange={(e) => onChange({ ...value, q: e.target.value })} /></Field>
      {options.map(([key, label, items]) => (
        <Field key={key} label={label}><select value={value[key]} onChange={(e) => onChange({ ...value, [key]: e.target.value })}>
          <option value="">All</option>{items.map((i) => <option key={i} value={i}>{words(i)}</option>)}</select></Field>))}
    </div>
  )
}

export function Threats() {
  const [f, setF] = useState({ q: '', severity: '', label: '', status: '' })
  const alerts = useApi(`/alerts?${new URLSearchParams({ ...f, limit: 200 })}`, 10000)
  const [open, setOpen] = useState(null)
  const current = open && (alerts.data?.find((a) => a.hash === open.hash) || open)
  return (
    <Card title="Alerts" sub="From the audit log, newest first (up to 200)">
      <Filters value={f} onChange={setF} options={[['severity', 'Severity', ['critical', 'high', 'medium', 'low']], ['label', 'Type', TYPES], ['status', 'Status', STATES]]} />
      <Load of={alerts}>{(rows) => (
        <Table caption="Alerts" rows={rows} rowKey={(a) => a.hash} onRow={setOpen} empty="No alerts match." columns={[
          ['Type', (a) => words(a.label), (a) => a.label],
          ['Severity', (a) => <Status value={a.severity} />, (a) => ['low', 'medium', 'high', 'critical'].indexOf(a.severity)],
          ['Source', (a) => <code>{a.src_ip}</code>, (a) => a.src_ip],
          ['Destination', (a) => (a.dst_ip ? <code>{a.dst_ip}:{a.dst_port}</code> : '—'), (a) => a.dst_ip],
          ['Confidence', (a) => pct(a.confidence, 0), (a) => a.confidence],
          ['Decision', (a) => <Status value={a.action} />, (a) => a.action],
          ['Stage when detected', (a) => <Stage value={alertStage(a.enforcement)} />, (a) => alertStage(a.enforcement)],
          ['Status', (a) => <Status value={a.status} />, (a) => a.status],
          ['Time', (a) => when(a.ts), (a) => a.ts],
        ]} />)}</Load>
      {current && <AlertDetail a={current} onClose={() => setOpen(null)} reload={alerts.reload} />}
    </Card>
  )
}

/** Everything recorded about one address, in order: alerts, rule states and people's actions. */
export function Investigation() {
  const can = useCan()
  const fromLink = () => new URLSearchParams(location.hash.split('?')[1]).get('ip') || ''
  const [ip, setIp] = useState(fromLink)
  const [draft, setDraft] = useState(ip)
  useEffect(() => {       // a link to another address can be used while this page is open
    const on = () => { const next = fromLink(); if (next) { setIp(next); setDraft(next) } }
    addEventListener('hashchange', on)
    return () => removeEventListener('hashchange', on)
  }, [])
  const [open, setOpen] = useState(null)
  const cases = useApi('/alerts?status=investigating&limit=200', 10000)
  const events = useApi(can('analyst') && ip ? `/audit?${new URLSearchParams({ q: `"${ip}"`, limit: 500 })}` : null, 10000)
  const current = open && (cases.data?.find((a) => a.hash === open.hash) || open)
  return (
    <>
      <Card title="Open investigations" sub="Alerts marked as investigating. Open one to add notes or change its status.">
        <Load of={cases}>{(rows) => <Table caption="Open investigations" rows={rows} rowKey={(a) => a.hash} onRow={setOpen}
          empty="Nothing is being investigated. To start, open an alert and set its status to investigating." columns={[
            ['Type', (a) => words(a.label), (a) => a.label], ['Severity', (a) => <Status value={a.severity} />],
            ['Source', (a) => <code>{a.src_ip}</code>, (a) => a.src_ip], ['Last note', (a) => <span className="clip">{a.history.at(-1)?.note || '—'}</span>],
            ['Changed by', (a) => a.history.at(-1)?.by], ['Seen', (a) => when(a.ts), (a) => a.ts]]} />}</Load>
      </Card>
      {can('analyst') ? (
        <Card title="Timeline for an address" sub="Alerts, rule changes and people's actions from the audit log, newest first (up to 500)">
          <form className="filters" role="search" onSubmit={(e) => { e.preventDefault(); setIp(draft.trim()) }}>
            <Field label="IP address"><input type="search" value={draft} maxLength={64} required onChange={(e) => setDraft(e.target.value)} /></Field>
            <div className="field"><span>&nbsp;</span><button>Show timeline</button></div>
          </form>
          {!ip ? <p className="muted pad">Enter an address to see its timeline.</p>
            : <Load of={events}>{(rows) => <Table caption={`Timeline for ${ip}`} rows={rows} rowKey={(r) => r.hash} empty={`No records mention ${ip}.`} columns={[
              ['Time', (r) => when(r.ts), (r) => r.ts], ['Kind', (r) => words(r.type), (r) => r.type],
              ['Event', (r) => (r.type === 'rule_state' ? <Status value={r.to} /> : words(r.label || r.action || r.decision))],
              ['By', (r) => r.by || r.sensor || (r.detector ? `${words(r.detector)} rule` : '—')],
              ['Result', (r) => <Status value={r.enforcement} />],
              ['Details', (r) => <span className="clip">{r.rationale || r.reason || r.reasons?.at(-1)}</span>]]} />}</Load>}
        </Card>) : <Card><p className="muted pad">Your role cannot read audit records, so timelines are not available.</p></Card>}
      {current && <AlertDetail a={current} onClose={() => setOpen(null)} reload={cases.reload} />}
    </>
  )
}

function AlertDetail({ a, onClose, reload }) {
  const can = useCan()
  const ui = useUi()
  const x = a.explanation
  return (
    <Modal wide title={`${words(a.label)} from ${a.src_ip}`} onClose={onClose}>
      <p className="notice">{a.rationale || 'No explanation was recorded.'}</p>
      <KeyValues items={[
        ['Time', when(a.ts)], ['Severity', <Status value={a.severity} />], ['Destination', a.dst_ip ? `${a.dst_ip}:${a.dst_port}` : 'Several, or not recorded'],
        ['User', a.user], ['Confidence', pct(a.confidence)], ['Detected by', a.detector ? `${words(a.detector)} rule` : 'AI model'],
        ['Decision', <Status value={a.action} />], ['Stage when detected', <><Stage value={alertStage(a.enforcement)} /> {STAGES[alertStage(a.enforcement)][1]}</>], ['What happened', <>{<Status value={a.enforcement} />} {a.enforcement_detail}</>],
        ['Encrypted traffic', a.encrypted ? `${a.encrypted_verdict || 'Yes'} (from metadata; nothing is decrypted)` : 'No'],
        ['Alert ID', <code>{a.flow_id}</code>],
      ]} />
      <h3>Recommended response</h3><p>{a.recommended_response}</p>
      {x && <><h3>Why the model decided this</h3>
        <Bars items={x.factors.map((f) => ({ key: words(f.description), value: f.contribution }))} format={(v) => num(v, 2)} />
        <p className="muted">Blue supports the decision; red counts against it. Longer bars had more effect on this model's score. They do not prove the cause.</p></>}
      <p><a href={`#/investigation?ip=${encodeURIComponent(a.src_ip)}`} onClick={onClose}>Show everything recorded about {a.src_ip}</a></p>
      {a.playbook && <><h3>{a.playbook.name}</h3>{a.playbook.status && <p>When detected: <Status value={a.playbook.status} /> The Response page shows its result now.</p>}<Table caption="Playbook steps" rows={a.playbook.steps} rowKey={(s) => s.action} columns={[
        ['Step', (s) => words(s.action)], ['Result', (s) => <Status value={s.status} />], ['Details', (s) => s.detail]]} /></>}
      <h3>Investigation history</h3>
      <Table caption="Investigation history" rows={a.history} rowKey={(h) => h.ts} empty="Nobody has investigated this alert yet." columns={[
        ['Time', (h) => when(h.ts)], ['By', (h) => h.by], ['Status', (h) => <Status value={h.status} />], ['Note', (h) => h.note]]} />
      {can('analyst') && (
        <Form submit="Save" onSubmit={async (d) => {
          const ok = await ui.run(() => api(`/alerts/${encodeURIComponent(a.flow_id)}`, { method: 'PUT', body: d }), { done: 'Alert updated.' })
          if (ok) reload()
          return ok
        }}>
          <Field label="Status"><select name="status" defaultValue={a.status}>{STATES.map((s) => <option key={s} value={s}>{words(s)}</option>)}</select></Field>
          <Field label="Note"><input name="note" maxLength={1000} /></Field>
        </Form>)}
    </Modal>
  )
}

/* ------------------------------------------------------------------------------- devices */
export function Devices() {
  const hosts = useApi('/hosts', 6000)
  const can = useCan()
  const ui = useUi()
  const [q, setQ] = useState('')
  const [show, setShow] = useState('')
  const [open, setOpen] = useState(null)
  const rows = useMemo(() => (hosts.data || []).filter((h) => (!show || h.status === show)
    && `${h.ip} ${h.segment} ${h.attack_types.join(' ')}`.toLowerCase().includes(q.toLowerCase())), [hosts.data, q, show])

  const act = async (ip, verb, opts) => {
    const path = `/hosts/${encodeURIComponent(ip)}`
    const ok = await ui.run(() => (verb === 'forget' ? api(path, { method: 'DELETE' })
      : api(`${path}/${verb === 'isolate' ? 'block' : verb}`, { method: 'POST', body: ['block', 'isolate'].includes(verb) ? { isolate: verb === 'isolate' } : undefined })), opts)
    if (ok) hosts.reload()
  }
  const applied = (ip, did) => (r) => (r.enforcement === 'enforced' ? `${ip} is now ${did}.`
    : [`Rule saved, but not enforced (${r.enforcement}). ${ip} can still communicate.`, 'warning'])
  const buttons = (h) => can('admin') && (
    <div className="actions">
      {h.trusted
        ? <button className="ghost" onClick={() => act(h.ip, 'untrust', { done: `${h.ip} is no longer trusted.` })}>Remove trust</button>
        : <button className="ghost" onClick={() => act(h.ip, 'trust', { done: `${h.ip} is trusted.`, confirm: {
          title: `Trust ${h.ip}?`, action: 'Trust', body: 'Its traffic will skip detection and automatic blocking, and existing blocks on it will be removed.' } })}>Trust</button>}
      {h.blocked
        ? <button className="ghost" onClick={() => act(h.ip, 'unblock', { done: `${h.ip} is unblocked.` })}>Unblock</button>
        : <>
          <button className="ghost" onClick={() => act(h.ip, 'block', { done: applied(h.ip, 'blocked'), confirm: {
            title: `Block ${h.ip}?`, action: 'Block', body: 'Traffic from this device will be dropped until you unblock it.' } })}>Block</button>
          <button className="danger" onClick={() => act(h.ip, 'isolate', { done: applied(h.ip, 'isolated'), confirm: {
            title: `Isolate ${h.ip}?`, action: 'Isolate', type: h.ip, body: 'All traffic to and from this device will be dropped. Anything it runs will become unavailable.' } })}>Isolate</button>
        </>}
      <button className="ghost" onClick={() => act(h.ip, 'forget', { done: `${h.ip} was removed.`, confirm: {
        title: `Remove ${h.ip}?`, action: 'Remove', body: 'This deletes its history, trust and any blocks on it. It reappears if it communicates again.' } })}>Remove</button>
    </div>)
  const current = open && hosts.data?.find((h) => h.ip === open)
  return (
    <Card title="Devices" sub="Every address seen in analysed traffic since the service started">
      <div className="filters">
        <Field label="Search"><input type="search" value={q} onChange={(e) => setQ(e.target.value)} placeholder="Address, segment or threat" /></Field>
        <Field label="Status"><select value={show} onChange={(e) => setShow(e.target.value)}><option value="">All</option>
          {['active', 'threat', 'blocked', 'isolated', 'trusted'].map((s) => <option key={s} value={s}>{words(s)}</option>)}</select></Field>
      </div>
      <Load of={hosts}>{(all) => (<>
        <Table caption="Devices" rows={rows} rowKey={(h) => h.ip} onRow={(h) => setOpen(h.ip)}
          empty={all.length ? 'No devices match.' : 'No devices yet. They appear once traffic is analysed.'} columns={[
            ['Address', (h) => h.ip, (h) => h.ip], ['Segment', (h) => h.segment, (h) => h.segment],
            ['Status', (h) => <Status value={h.status} />, (h) => h.status],
            ['Risk', (h) => pct(h.max_threat, 0), (h) => h.max_threat], ['Flows', (h) => num(h.flows), (h) => h.flows],
            ['Traffic', (h) => bytes(h.bytes), (h) => h.bytes], ['Last seen', (h) => when(h.last_seen), (h) => h.last_seen],
            ['', buttons],
          ]} />
      </>)}</Load>
      {current && (
        <Modal wide title={current.ip} onClose={() => setOpen(null)}>
          <KeyValues items={[['Segment', current.segment], ['Status', <Status value={current.status} />], ['Highest threat score', pct(current.max_threat)],
            ['Threats seen', current.attack_types.map(words).join(', ') || 'None'], ['First seen', when(current.first_seen)], ['Last seen', when(current.last_seen)],
            ['Sent / received flows', `${num(current.outbound)} / ${num(current.inbound)}`], ['Traffic', bytes(current.bytes)]]} />
          <h3>Firewall rules</h3>
          <Table caption="Rules for this device" rows={current.rules} rowKey={(r) => r.rule_id} empty="No rules mention this device." columns={[
            ['Action', (r) => <Status value={r.action} />], ['Result', (r) => <Status value={r.enforcement} />], ['Reason', (r) => r.reason], ['Expires', (r) => (r.expires ? when(r.expires) : 'Never')]]} />
          <DeviceHistory ip={current.ip} />
          <p><a href={`#/investigation?ip=${encodeURIComponent(current.ip)}`}>Show everything recorded about this device</a></p>
          {buttons(current)}
        </Modal>)}
    </Card>
  )
}

function DeviceHistory({ ip }) {
  const alerts = useApi(`/alerts?${new URLSearchParams({ q: `"${ip}"`, limit: 20 })}`, 0)
  return (<><h3>Recent alerts</h3><Load of={alerts}>{(rows) => (
    <Table caption="Recent alerts for this device" rows={rows} rowKey={(a) => a.hash} empty="No alerts." columns={[
      ['Time', (a) => when(a.ts)], ['Type', (a) => words(a.label)], ['From', (a) => <code>{a.src_ip}</code>], ['To', (a) => <code>{a.dst_ip}</code>], ['Result', (a) => <Status value={a.enforcement} />]]} />)}</Load></>)
}
