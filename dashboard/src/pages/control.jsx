import { useState } from 'react'
import { api, num, pct, useApi, when, words } from '../api'
import { Bars } from '../charts'
import { Badge, Card, changeStage, Field, Form, KeyValues, Load, Modal, Stage, STAGES, Status, Table, Tile, useCan, useUi } from '../ui'
import { enforcementState } from './monitor'

const EXPIRY = [['300', '5 minutes'], ['3600', '1 hour'], ['86400', '1 day'], ['604800', '1 week'], ['', 'Never']]

/* ------------------------------------------------------------------------------ firewall */
function RuleForm({ rule, onSaved }) {
  const ui = useUi()
  const ttl = rule ? String(rule.ttl_seconds ?? '') : '3600'
  return (
    <Form submit={rule ? 'Save changes' : 'Add rule'} onSubmit={async (d) => {
      const body = { action: d.action, src_ip: d.src_ip.trim() || null, dst_ip: d.dst_ip.trim() || null, proto: d.proto || null,
        dst_port: d.dst_port ? Number(d.dst_port) : null, ttl_seconds: d.ttl ? Number(d.ttl) : null, reason: d.reason || 'manual' }
      const disruptive = !['ALLOW', 'MONITOR'].includes(body.action)
      const out = await ui.run(() => api(rule ? `/rules/${rule.rule_id}` : '/rules', { method: rule ? 'PUT' : 'POST', body }), {
        confirm: disruptive && { title: `${words(body.action)} this traffic?`, action: 'Apply',
          body: `${body.src_ip || 'Any source'} → ${body.dst_ip || 'any destination'}${body.dst_port ? `, port ${body.dst_port}` : ''}. Legitimate traffic that matches is affected too.` },
        done: (r) => (r.enforcement === 'enforced' ? 'Rule is in the kernel.' : [`Rule saved as ${r.enforcement}. It does not affect traffic.`, 'warning']),
      })
      if (out) onSaved()
      return out
    }}>
      <Field label="Action"><select name="action" defaultValue={rule?.action || 'BLOCK'}>
        {['BLOCK', 'RATE_LIMIT', 'ISOLATE', 'MONITOR', 'ALLOW'].map((a) => <option key={a} value={a}>{words(a)}</option>)}</select></Field>
      <Field label="Source" hint="IP address or network, for example 203.0.113.0/24"><input name="src_ip" maxLength={64} defaultValue={rule?.src_ip || ''} /></Field>
      <Field label="Destination" hint="Leave blank to isolate a host"><input name="dst_ip" maxLength={64} defaultValue={rule?.dst_ip || ''} /></Field>
      <Field label="Protocol"><select name="proto" defaultValue={rule?.proto || ''}><option value="">Any</option><option value="tcp">TCP</option><option value="udp">UDP</option><option value="icmp">ICMP</option></select></Field>
      <Field label="Destination port"><input name="dst_port" type="number" min="1" max="65535" defaultValue={rule?.dst_port || ''} /></Field>
      <Field label="Expires after"><select name="ttl" defaultValue={ttl}>
        {!EXPIRY.some(([v]) => v === ttl) && <option value={ttl}>{num(ttl)} seconds (current)</option>}
        {EXPIRY.map(([v, t]) => <option key={v} value={v}>{t}</option>)}</select></Field>
      <Field label="Reason"><input name="reason" maxLength={500} defaultValue={rule?.reason || ''} /></Field>
    </Form>
  )
}

function States() {
  const s = useApi('/firewall/states', 5000)
  return (
    <Card title="Firewall states" sub="What each state means, how many rules are in it now, and the latest changes">
      <Load of={s}>{(d) => (<>
        <Table caption="Rule states" rows={Object.entries(d.states)} rowKey={(r) => r[0]} columns={[
          ['State', (r) => <Status value={r[0]} />], ['Now', (r) => (TRACKED.includes(r[0]) ? num(d.counts[r[0]] || 0) : '—')], ['Meaning', (r) => r[1]],
          ['Can change to', (r) => d.transitions[r[0]].map(words).join(', ') || 'Nothing: final']]} />
        <h3>Traffic decisions</h3>
        <Table caption="Traffic decisions" rows={Object.entries(d.decisions)} rowKey={(r) => r[0]} columns={[
          ['Decision', (r) => <Status value={r[0]} />], ['Meaning', (r) => r[1]]]} />
        <h3>Response stages</h3>
        <Table caption="Response stages" rows={Object.entries(STAGES)} rowKey={(r) => r[0]} columns={[
          ['Stage', (r) => <Stage value={r[0]} />], ['Meaning', (r) => r[1][1]]]} />
        <h3>Recent state changes</h3>
        <Table caption="Recent state changes" rows={d.history} rowKey={(c) => `${c.ts}${c.id}${c.to}`} pageSize={10} empty="No state changes in the last 7 days." columns={[
          ['Time', (c) => when(c.ts), (c) => c.ts], ['Stage', (c) => <Stage value={changeStage(c)} />], ['Rule or approval', (c) => <code>{c.id}</code>], ['Action', (c) => words(c.action)],
          ['Address', (c) => <code>{c.src_ip || c.dst_ip || 'any'}</code>], ['From', (c) => (c.from ? <Status value={c.from} /> : 'New')], ['To', (c) => <Status value={c.to} />],
          ['Check', (c) => (c.valid ? <Badge kind="good">valid</Badge> : <Badge kind="critical">not valid</Badge>)]]} />
      </>)}</Load>
    </Card>
  )
}
const TRACKED = ['PENDING_APPROVAL', 'ENFORCED', 'SIMULATED', 'ENFORCEMENT_FAILED', 'EMERGENCY_STOP']

export function Firewall() {
  const rules = useApi('/rules', 4000)
  const status = useApi('/firewall/status', 4000)
  const changes = useApi('/firewall/changes', 8000)
  const can = useCan()
  const ui = useUi()
  const [editing, setEditing] = useState(null)
  const admin = can('admin')
  const reload = () => { rules.reload(); status.reload(); changes.reload() }
  const packets = status.data?.kernel_packets
  return (
    <>
      <Load of={status}>{(s) => {
        const [kind, text] = enforcementState(s)
        return (
          <Card title="Enforcement" sub={s.live ? 'Rules are applied to real traffic.' : 'Rules are recorded but do not affect traffic.'}
            actions={admin && (s.suspended
              ? <button className="danger" onClick={async () => { await ui.run(() => api('/firewall/resume', { method: 'POST', body: { confirm: 'RESUME' } }), {
                confirm: { title: 'Resume enforcement?', type: 'RESUME', action: 'Resume', body: `${s.rules_desired} rules will be applied again. First fix the problem that led to the emergency stop.` },
                done: (r) => (!r.healthy ? ['Enforcement could not resume. See the error on this page.', 'critical']
                  : r.live ? 'Enforcement resumed.' : ['The stop is cancelled, but this server is not set up to enforce rules.', 'warning']) }); reload() }}>Resume enforcement</button>
              : <button className="danger" onClick={async () => { await ui.run(() => api('/firewall/emergency-stop', { method: 'POST' }), {
                confirm: { title: 'Stop all enforcement?', type: 'STOP', action: 'Stop enforcement', body: 'Removes every CogniSecure rule from the kernel, so blocked and isolated devices can communicate again. This lasts until someone resumes it, even after a restart.' },
                done: ['Enforcement is stopped. The network is not protected by CogniSecure.', 'warning'] }); reload() }}>Emergency stop</button>)}>
            <div className="tiles">
              <Tile label="State" value={text} kind={kind} sub={s.kernel_error || s.state_error} />
              <Tile label="Rules in the kernel" value={`${num(s.rules_enforced)} of ${num(s.rules_desired)}`} sub={s.last_sync ? `Last updated ${when(s.last_sync)}` : 'Never updated'} />
              <Tile label="Outside changes repaired" value={num(s.drift_repairs)} sub="Since the service started" />
              <Tile label="Protected management networks" value={num(s.management_networks.length)} sub={s.management_networks.join(', ') || 'None set'} />
              <Tile label="Anti-spoofing" value={words(s.antispoof)} sub={s.antispoof === 'off' ? 'Set NGFW_ANTISPOOF to turn it on' : s.antispoof === 'monitor' ? 'Counts packets with no route back; drops nothing' : 'Drops packets with no route back'} />
            </div>
            {status.data.kernel_packets_error && <p className="notice critical">{status.data.kernel_packets_error}</p>}
          </Card>)
      }}</Load>
      {admin && <Card title="Add a rule" sub="If several rules match, the most severe wins: isolate, block, rate limit, monitor, allow."><RuleForm onSaved={reload} /></Card>}
      <Card title="Rules">
        <Load of={rules}>{(rows) => (
          <Table caption="Firewall rules" rows={rows} rowKey={(r) => r.rule_id} empty="No rules." columns={[
            ['Action', (r) => <Status value={r.action} />, (r) => r.action],
            ['Source', (r) => <code>{r.src_ip || 'any'}</code>, (r) => r.src_ip], ['Destination', (r) => <code>{r.dst_ip || 'any'}</code>, (r) => r.dst_ip],
            ['Service', (r) => `${r.proto || 'any'}${r.dst_port ? ` / ${r.dst_port}` : ''}`],
            ['Result', (r) => <Status value={r.enforcement} />, (r) => r.enforcement],
            ['Packets matched', (r) => num(packets?.[r.rule_id]), (r) => packets?.[r.rule_id] ?? -1],
            ['Created by', (r) => r.source, (r) => r.source], ['Reason', (r) => <span className="clip">{r.reason}</span>],
            ['Expires', (r) => (r.expires ? when(r.expires) : 'Never'), (r) => r.expires ?? Infinity],
            ['', (r) => admin && <div className="actions"><button className="ghost" onClick={() => setEditing(r)}>Edit</button>
              <button className="ghost" onClick={async () => { if (await ui.run(() => api(`/rules/${r.rule_id}`, { method: 'DELETE' }), { done: 'Rule deleted.',
                confirm: { title: 'Delete this rule?', action: 'Delete', body: 'Traffic it blocks or limits will flow again.' } })) reload() }}>Delete</button></div>],
          ]} />)}</Load>
      </Card>
      <Card title="Operator changes" sub="Rolling back records a new change. It is refused if the rule no longer exists.">
        <Load of={changes}>{(rows) => (
          <Table caption="Rule changes" rows={rows} rowKey={(c) => c.id} empty="No operator changes in the last 90 days." columns={[
            ['Time', (c) => when(c.ts)], ['By', (c) => c.by], ['Change', (c) => words(c.op)],
            ['Before', (c) => <RuleText r={c.before} />], ['After', (c) => <RuleText r={c.after} />],
            ['', (c) => admin && <button className="ghost" onClick={async () => { if (await ui.run(() => api(`/firewall/changes/${c.id}/rollback`, { method: 'POST' }), { done: 'Change rolled back.',
              confirm: { title: 'Roll back this change?', action: 'Roll back', body: 'This can start or stop blocking traffic.' } })) reload() }}>Roll back</button>],
          ]} />)}</Load>
      </Card>
      <States />
      {editing && <Modal title="Edit rule" onClose={() => setEditing(null)}><RuleForm rule={editing} onSaved={() => { setEditing(null); reload() }} /></Modal>}
    </>
  )
}
const RuleText = ({ r }) => (r ? <span>{words(r.action)} <code>{r.src_ip || 'any'} → {r.dst_ip || 'any'}</code>{r.dst_port ? ` port ${r.dst_port}` : ''}</span> : '—')

/* ---------------------------------------------------------------------------- zero trust */
export function ZeroTrust() {
  const can = useCan()
  const ui = useUi()
  const policy = useApi('/policy', 0)
  const ids = useApi('/access/identities', 10000)
  const posture = useApi('/posture', 10000)
  const grants = useApi('/access/grants', 5000)
  const sessions = useApi('/access/sessions', 5000)
  const decisions = useApi('/access/decisions', 5000)
  const risk = useApi('/risk?n=20', 8000)
  const [result, setResult] = useState(null)
  const act = async (path, opts, done, ...also) => {
    const ok = await ui.run(() => api(path, opts), { done, confirm: opts.confirm })
    if (ok) also.forEach((x) => x.reload())
    return ok
  }
  const resources = Object.entries(policy.data?.resources || {})
  const roles = Object.keys(policy.data?.roles || {})
  const actions = [...new Set(resources.flatMap(([, r]) => r.actions))]
  const Resource = () => <Field label="Resource"><select name="resource">{resources.map(([k]) => <option key={k}>{k}</option>)}</select></Field>
  const Action = ({ name }) => <Field label="Action"><select name={name}>{actions.map((a) => <option key={a} value={a}>{words(a)}</option>)}</select></Field>
  return (
    <div className="grid">
      <Card className="span-6" title="Identities" sub="Roles come from here, never from the request. Unknown people are denied.">
        <Load of={ids}>{(rows) => <Table caption="Identities" rows={rows} rowKey={(i) => i.user} empty="No identities yet, so every access request is denied." columns={[
          ['User', (i) => i.user, (i) => i.user], ['Role', (i) => words(i.role), (i) => i.role],
          ['Status', (i) => <Badge kind={i.enabled ? 'good' : 'neutral'}>{i.enabled ? 'enabled' : 'disabled'}</Badge>],
          ['', (i) => can('admin') && <div className="actions">
            <button className="ghost" onClick={() => act('/access/identities', { method: 'PUT', body: { ...i, enabled: !i.enabled } }, 'Identity updated.', ids, sessions, grants)}>{i.enabled ? 'Disable' : 'Enable'}</button>
            <button className="ghost" onClick={() => act(`/access/identities/${encodeURIComponent(i.user)}`, { method: 'DELETE', confirm: {
              title: `Remove ${i.user}?`, action: 'Remove', body: 'Their sessions and grants end immediately.' } }, 'Identity removed.', ids, sessions, grants)}>Remove</button></div>],
        ]} />}</Load>
        {can('admin') && <Form submit="Save identity" onSubmit={(d) => act('/access/identities', { method: 'PUT', body: d }, 'Identity saved.', ids, sessions, grants)}>
          <Field label="User"><input name="user" required maxLength={256} /></Field>
          <Field label="Role"><select name="role">{roles.map((r) => <option key={r} value={r}>{words(r)}</option>)}</select></Field></Form>}
      </Card>
      <Card className="span-6" title="Device posture" sub="Devices with no record, or an out-of-date one, count as non-compliant.">
        <Load of={posture}>{(rows) => <Table caption="Device posture" rows={rows} rowKey={(d) => d.device} columns={[
          ['Device', (d) => <code>{d.device}</code>, (d) => d.device],
          ['Posture', (d) => <Badge kind={d.compliant ? 'good' : 'critical'}>{d.compliant ? 'compliant' : 'non-compliant'}</Badge>, (d) => d.compliant],
          ['Issue', (d) => d.issue || '—'], ['Reported by', (d) => d.source], ['Checked', (d) => when(d.ts), (d) => d.ts]]} />}</Load>
        {can('analyst') && <Form submit="Save posture" onSubmit={(d) => act('/posture', { method: 'POST', body: [{ device: d.device, compliant: d.compliant === 'yes', issue: d.issue || null }] }, 'Posture saved.', posture, sessions)}>
          <Field label="Device"><input name="device" required maxLength={256} /></Field>
          <Field label="Compliant"><select name="compliant"><option value="yes">Yes</option><option value="no">No (ends its sensitive sessions)</option></select></Field>
          <Field label="Issue"><input name="issue" maxLength={500} /></Field></Form>}
      </Card>
      <Card className="span-6" title="Resources" sub="Least-privilege roles and actions. Edit config/policy.yaml to change them.">
        <Load of={policy}>{() => <Table caption="Protected resources" rows={resources} rowKey={(r) => r[0]} columns={[
          ['Resource', (r) => r[0]], ['Sensitivity', (r) => words(r[1].sensitivity)], ['Roles', (r) => r[1].roles.join(', ')], ['Actions', (r) => r[1].actions.join(', ')],
          ['Extra checks', (r) => [r[1].require_mfa && 'MFA', r[1].jit_only && 'temporary grant'].filter(Boolean).join(', ') || '—']]} />}</Load>
      </Card>
      <Card className="span-6" title="Behaviour risk" sub="People whose activity differs from their own normal pattern">
        <Load of={risk}>{(rows) => <Table caption="Behaviour risk" rows={rows} rowKey={(r) => r.entity} columns={[
          ['User', (r) => r.entity, (r) => r.entity], ['Risk (0–100)', (r) => num(r.risk), (r) => r.risk], ['Observations', (r) => num(r.observations), (r) => r.observations],
          ['Why', (r) => Object.entries(r.factors).map(([k, v]) => `${words(k)} ${pct(v, 0)}`).join(', ') || '—']]} />}</Load>
      </Card>
      <Card className="span-12" title="Temporary access grants" sub="Just-in-time access that expires on its own">
        <Load of={grants}>{(rows) => <Table caption="Grants" rows={rows} rowKey={(g) => g.grant_id} columns={[
          ['User', (g) => g.user], ['Resource', (g) => g.resource], ['Actions', (g) => g.actions.join(', ')], ['Justification', (g) => g.justification],
          ['Status', (g) => <Status value={g.status === 'APPROVED' && g.expires_at * 1000 < Date.now() ? 'EXPIRED' : g.status} />], ['Requested by', (g) => g.requested_by || '—'], ['Approved by', (g) => g.approver || '—'], ['Expires', (g) => when(g.expires_at)],
          ['', (g) => can('analyst') && g.expires_at * 1000 > Date.now() && <div className="actions">
            {g.status === 'PENDING' && <button onClick={() => act(`/access/jit/${g.grant_id}/approve`, { method: 'POST' }, 'Grant approved.', grants)}>Approve</button>}
            {['PENDING', 'APPROVED'].includes(g.status) && <button className="ghost" onClick={() => act(`/access/jit/${g.grant_id}/revoke`, { method: 'POST', confirm: {
              title: 'Revoke this grant?', action: 'Revoke', body: 'Sessions that depend on it end immediately.' } }, 'Grant revoked.', grants, sessions)}>Revoke</button>}</div>],
        ]} />}</Load>
        {can('analyst') && <Form submit="Request access" onSubmit={async (d) => {
          const out = await ui.run(() => api('/access/jit', { method: 'POST', body: { ...d, actions: [d.action], minutes: Number(d.minutes) } }), {
            done: (g) => (g.status === 'APPROVED' ? 'Access granted.' : g.status === 'PENDING' ? ['Waiting for someone to approve it.', 'warning'] : ['Refused: this person is not entitled to that access.', 'critical']) })
          if (out) grants.reload()
          return out
        }}>
          <Field label="User"><input name="user" required maxLength={256} /></Field><Resource /><Action name="action" />
          <Field label="Minutes"><input name="minutes" type="number" min="1" max="120" defaultValue="30" required /></Field>
          <Field label="Justification"><input name="justification" required minLength={3} maxLength={500} /></Field></Form>}
      </Card>
      <Card className="span-6" title="Active sessions">
        <Load of={sessions}>{(rows) => <Table caption="Access sessions" rows={rows} rowKey={(s) => s.session_id} empty="No active sessions." columns={[
          ['User', (s) => s.user], ['Resource', (s) => s.resource], ['Device', (s) => s.device], ['Expires', (s) => when(s.expires)],
          ['', (s) => can('analyst') && <button className="ghost" onClick={() => act(`/access/sessions/${s.session_id}`, { method: 'DELETE', confirm: {
            title: 'End this session?', action: 'End session', body: `${s.user} loses access to ${s.resource}.` } }, 'Session ended.', sessions)}>End</button>]]} />}</Load>
      </Card>
      <Card className="span-6" title="Access decisions" sub="Decided by this server since it started. The audit log keeps full history.">
        <Load of={decisions}>{(rows) => <Table caption="Access decisions" rows={rows} rowKey={(d) => `${d.ts}${d.user}`} columns={[
          ['Time', (d) => when(d.ts)], ['User', (d) => d.user], ['Resource', (d) => d.resource], ['Decision', (d) => <Status value={d.decision} />], ['Reason', (d) => d.reasons.at(-1)]]} />}</Load>
      </Card>
      {can('analyst') && <Card className="span-12" title="Evaluate an access request" sub="This is a real decision: if it is allowed, a session starts.">
        <Form submit="Evaluate" onSubmit={async (d) => {
          const out = await ui.run(() => api('/access/evaluate', { method: 'POST', body: { ...d, mfa_passed: d.mfa === 'yes' } }))
          if (out) { setResult(out); decisions.reload(); sessions.reload() }
        }}>
          <Field label="User"><input name="user" required maxLength={256} /></Field><Field label="Device"><input name="device" required maxLength={256} /></Field>
          <Resource /><Action name="action" /><Field label="MFA completed"><select name="mfa"><option value="no">No</option><option value="yes">Yes</option></select></Field></Form>
        {result && <p className="notice" role="status"><Status value={result.decision} /> {result.reasons.join('. ')}</p>}
      </Card>}
    </div>
  )
}

/* ---------------------------------------------------------------------------------- model */
const range = (r) => (Array.isArray(r) ? `${pct(r[0], 2)} to ${pct(r[1], 2)}` : 'Not available')

const toolBars = (r) => Object.entries(r.recall_by_tool || {}).map(([k, v]) => ({ key: `${words(k)}${v.held_out ? ' (new tool)' : ''}`, value: v.recall }))

function FlowResults({ d }) {
  const lab = d.evaluation
  const mixed = d.test_mixed
  const ext = d.external_test
  return (<>
    <Card className="span-6" title="Harder lab test: attacker shares an address with a normal user" sub="This is like a compromised computer or a shared address. This is not a measurement of your network.">
      <KeyValues items={[['Average for tools used in training', pct(mixed.mean_tool_recall_known)], ['Average for new tools', pct(mixed.mean_tool_recall_held_out)],
        ['False alarm rate', pct(mixed.false_positive_rate, 2)], ['Normal flows from addresses with no recent activity, wrongly flagged', pct(d.test_cold.false_positive_rate, 2)]]} />
      <h3>Attack flows detected, by tool</h3><Bars max={1} format={(v) => pct(v, 1)} items={toolBars(mixed)} />
    </Card>
    <Card className="span-6" title="Easier lab test: attacker has its own address" sub="Real attack tools in an isolated lab, in sessions not used for training. Real attackers are often harder to detect. This is not a measurement of your network.">
      <KeyValues items={[['Attack flows detected', pct(lab.recall)], ['95% range across sessions', range(lab.interval_95_by_session?.recall)],
        ['False alarm rate', pct(lab.false_positive_rate, 2)], ['95% range across sessions ', range(lab.interval_95_by_session?.false_positive_rate)],
        ['Average for tools used in training', pct(lab.mean_tool_recall_known)], ['Average for new tools', pct(lab.mean_tool_recall_held_out)]]} />
      <h3>Attack flows detected, by tool</h3><Bars max={1} format={(v) => pct(v, 1)} items={toolBars(lab)} />
    </Card>
    <Card className="span-6" title="Real normal traffic" sub="One 2017 recording of web browsing. A similar recording was used for training, so other networks may have many more false alarms. It contains no attacks.">
      <KeyValues items={[['False alarm rate', pct(ext.false_positive_rate, 2)], ['Normal flows', num(ext.flows)], ['False alarms', num(ext.fp)],
        ['Can act without approval', d.enforcement_allowed ? (d.enforcement_scope?.length ? `Only on traffic to ${d.enforcement_scope.join(', ')} (and not in supervised mode); elsewhere it recommends` : 'Yes (NGFW_ML_ENFORCE=1)') : 'No, it only recommends'], ['Alert threshold', num(d.threshold, 3)],
        ['Model', d.members.map(words).join(', ')], ['Can recognise', (d.trained_classes || []).filter((c) => c !== 'BENIGN').map(words).join(', ')], ['Built', when(d.created)]]} />
      <p className="muted">It cannot recognise any other kind of attack. Models cannot be trained or replaced from here. See the AI validation report.</p>
    </Card>
  </>)
}

function EnsembleResults({ d }) {
  return (
    <Card className="span-6" title="Synthetic test results" sub="Demo model. Tested only on synthetic traffic, which gives away the answers. Do not use these results to judge real networks.">
      <KeyValues items={[['Accuracy on synthetic data', pct(d.evaluation.accuracy, 2)], ['Threats detected', pct(d.evaluation.detection_rate, 2)], ['False positive rate', pct(d.evaluation.false_positive_rate, 2)],
        ['Alert threshold', num(d.threshold, 2)], ['Models combined', d.members.join(', ')], ['Built', when(d.created)]]} />
      <p className="muted">Models cannot be trained or replaced from here. See the maintenance guide.</p>
    </Card>
  )
}

export function Model() {
  const m = useApi('/model/status', 8000)
  return (
    <Load of={m}>{(d) => (<>
      {d.kind !== 'flow' && <p className="notice"><Badge kind="warning">Demo model</Badge> This model suits only the simulated traffic. Use the flow model (NGFW_DETECTOR=flow) on real networks.</p>}
      <div className="tiles">
        <Tile label="Model version" value={<code>{d.version}</code>} sub={`${d.verified_files} files match the manifest${d.digest_pinned ? ', digest pinned' : ''}`} />
        <Tile label="Health" value={d.errors ? `${num(d.errors)} errors` : 'No errors'} kind={d.errors ? 'critical' : 'good'} sub="Since the service started" />
        <Tile label="Time per flow" value={`${num(d.latency_ms_p50, 2)} ms`} sub={`Median. 99th percentile ${num(d.latency_ms_p99, 2)} ms`} />
        <Tile label="Input drift" value={!d.drift.configured ? 'Not set up' : !d.drift.ready ? 'Collecting data' : d.drift.retrain_recommended ? 'Retraining advised' : 'Within limits'}
          kind={d.drift.ready ? (d.drift.retrain_recommended ? 'serious' : 'good') : undefined}
          sub={d.drift.ready ? `${Object.keys(d.drift.drifted_features).length} inputs have drifted` : d.drift.configured ? `${num(d.drift.n)} of 500 flows` : 'No baseline for this model'} />
      </div>
      <div className="grid">
        <Card className="span-6" title="Detections by type" sub="Since the service started"><Bars items={Object.entries(d.class_counts).sort((a, b) => b[1] - a[1]).map(([k, v]) => ({ key: words(k), value: v }))} /></Card>
        <Card className="span-6" title="Confidence of recent decisions" sub="Number of flows in each confidence range"><Bars items={d.confidence_histogram.map((b) => ({ key: `${b.from * 100}–${b.to * 100}%`, value: b.count }))} /></Card>
        {d.drift.ready && <Card className="span-6" title="Inputs that differ most from training" sub="Population stability index. Above 0.2 counts as drift."><Bars items={d.drift.worst.map(([k, v]) => ({ key: words(k), value: v }))} format={(v) => num(v, 2)} /></Card>}
        {d.kind === 'flow' ? <FlowResults d={d} /> : <EnsembleResults d={d} />}
      </div>
    </>)}</Load>
  )
}


/* -------------------------------------------------------------------- response lifecycle */
const CHAIN = ['Detected', 'Awaiting approval', 'Approved', 'Enforced', 'Removed', 'Recovered']

/** Where an approval request really is, from the approval, the firewall's rules and the device list. */
export function lifecycle(p, rules, hosts) {
  const src = p.event?.src_ip
  const rule = rules.find((r) => r.src_ip === src && (r.source || '').startsWith(`soar:${p.playbook}`))
  const host = hosts.find((h) => h.ip === src)
  if (p.status === 'pending') return { stage: 'Awaiting approval', reached: 2 }
  if (p.status === 'rejected') return { stage: 'Rejected', reached: 2 }
  if (p.status === 'failed') return { stage: 'Failed', reached: 3, rule }
  if (p.status === 'approved') return { stage: 'Approved', reached: 3 }
  if (p.undone_at) {
    const back = host && host.last_seen > p.undone_at
    return { stage: back ? 'Recovered' : 'Removed', reached: back ? 6 : 5 }
  }
  if (!rule) return { stage: 'Expired', reached: 4 }
  return rule.enforcement === 'enforced' ? { stage: 'Enforced', reached: 4, rule } : { stage: 'Failed', reached: 3, rule }
}

export function ResponseLifecycle({ limit = 8 }) {
  const can = useCan()
  const ui = useUi()
  const list = useApi(can('analyst') ? `/approvals?decided=true&limit=${limit}` : null, 3000)
  const rules = useApi('/rules', 3000)
  const hosts = useApi('/hosts', 5000)
  if (!can('analyst')) return null
  const reload = () => { list.reload(); rules.reload(); hosts.reload() }
  return (
    <Card className="span-12" title="Incident response" sub="Every response, from detection to recovery. Enforced means the rule was read back from the kernel; Recovered means traffic from the source was seen passing again after the undo. AI-origin requests are advisory: they never act until a person approves.">
      <Load of={list}>{(rows) => <Table caption="Incident response" rows={rows} rowKey={(p) => p.id} empty="No responses yet. Detections that need one appear here and wait for approval." columns={[
        ['Requested', (p) => when(p.proposed_at), (p) => p.proposed_at],
        ['Source', (p) => <code>{p.event.src_ip}</code>],
        ['Detection', (p) => <span>{words(p.event.label)} {p.event.origin === 'ai_recommendation' ? <Badge kind="neutral">AI · advisory</Badge> : <Badge kind="warning">rule: {words(p.event.detector || 'detector')}</Badge>}</span>],
        ['Response', (p) => words(p.action)],
        ['Progress', (p) => { const l = lifecycle(p, rules.data || [], hosts.data || []); return <span className="chain">{CHAIN.map((c, i) => <span key={c} className={`step ${i < l.reached ? 'done' : ''} ${c === l.stage ? 'now' : ''}`}>{c}</span>)}</span> }],
        ['Now', (p) => <Stage value={lifecycle(p, rules.data || [], hosts.data || []).stage} />],
        ['Kernel rule', (p) => { const r = lifecycle(p, rules.data || [], hosts.data || []).rule; return r ? <code>{r.rule_id}</code> : '—' }],
        ['By', (p) => p.approver || '—'],
        ['', (p) => <div className="actions">
          {p.status === 'pending' && <button onClick={async () => { await ui.run(() => api(`/approvals/${p.id}/approve`, { method: 'POST' }), {
            done: (r) => (r.outcome === 'ok' ? `Enforced: ${r.result}` : [`Not enforced: ${r.result}`, 'critical']),
            confirm: { title: `${words(p.action)} ${p.event.src_ip}?`, action: 'Approve', body: `Blocks ${p.event.src_ip} at the gateway because of ${words(p.event.label).toLowerCase()}. ${p.event.reason || ''}` } }); reload() }}>Approve</button>}
          {p.status === 'pending' && <button className="ghost" onClick={async () => { await ui.run(() => api(`/approvals/${p.id}/reject`, { method: 'POST' }), { done: 'Rejected. Nothing was changed.' }); reload() }}>Reject</button>}
          {p.status === 'executed' && !p.undone_at && <button className="ghost" onClick={async () => { await ui.run(() => api(`/soar/rollback/${encodeURIComponent(p.id)}`, { method: 'POST' }), {
            done: (x) => (Object.keys(x.failed).length ? [`${x.rules_removed} removed, but ${Object.keys(x.failed).join(', ')} could NOT be removed`, 'critical'] : x.rules_removed ? `${x.rules_removed} rule removed. The kernel confirmed it.` : ['No active rule remained from this response.', 'warning']),
            confirm: { title: `Undo the block on ${p.event.src_ip}?`, action: 'Undo', body: 'Removes the firewall rule this response created, once the kernel confirms it.' } }); reload() }}>Undo</button>}
        </div>]]} />}</Load>
    </Card>
  )
}

/* ------------------------------------------------------------------------------- response */
const MODES = { shadow: 'Records decisions. Never acts.', supervised: 'Every block or limit, from a rule or the AI, waits for a person.', assisted: 'Acts on lower-impact steps. Asks before disruptive playbook steps.', autonomous: 'Acts on every step the guardrails allow.' }

export function Response() {
  const can = useCan()
  const ui = useUi()
  const summary = useApi('/summary', 4000)
  const approvals = useApi(can('analyst') ? '/approvals' : null, 4000)
  const runs = useApi('/soar/runs?limit=50', 5000)
  const tickets = useApi('/soar/tickets?limit=50', 8000)
  const books = useApi('/soar/playbooks', 0)
  const [open, setOpen] = useState(null)
  return (
    <div className="grid">
      <Card className="span-12" title="Automation level" sub="Guardrails apply in every mode. Scan and flood protections act without approval in assisted and autonomous mode; supervised mode sends them to the approval queue; shadow mode only records them.">
        <Load of={summary}>{(s) => <><p className="notice">{s.ml_enforcement
          ? 'AI verdicts can act on their own, within the mode below.'
          : 'AI verdicts are recommendations. Their disruptive steps wait for your approval in every mode, because the model has not been validated on this network.'}</p><div className="choices">{Object.entries(MODES).map(([mode, text]) => (
          <button key={mode} className={`choice ${s.safety_mode === mode ? 'on' : ''}`} aria-pressed={s.safety_mode === mode} disabled={!can('admin') || s.safety_mode === mode}
            onClick={async () => { if (await ui.run(() => api(`/safety/mode?mode=${mode}`, { method: 'POST' }), { done: `Automation is now ${mode}.`,
              confirm: { title: `Switch to ${mode}?`, action: 'Switch', type: mode === 'autonomous' ? 'AUTONOMOUS' : undefined, safe: mode === 'shadow', body: text } })) summary.reload() }}>
            <b>{words(mode)}{s.safety_mode === mode && ' (current)'}</b><span>{text}</span></button>))}</div></>}</Load>
      </Card>
      {can('analyst') && <Card className="span-12" title="Waiting for approval">
        <Load of={approvals}>{(rows) => <Table caption="Pending approvals" rows={rows} rowKey={(p) => p.id} empty="Nothing is waiting for approval." columns={[
          ['Action', (p) => words(p.action)], ['Because of', (p) => words(p.event.label)], ['Source', (p) => <code>{p.event.src_ip}</code>], ['Destination', (p) => <code>{p.event.dst_ip}</code>],
          ['Confidence', (p) => pct(p.event.confidence, 0)], ['Requested', (p) => when(p.proposed_at)],
          ['Seen again', (p) => p.repeats ? <span title="Later detections of the same response for this source are merged into this request for an hour.">{p.repeats}× · latest {when(p.last_seen)}: {words(p.latest_event?.label || '')} → <code>{p.latest_event?.dst_ip || '—'}</code></span> : '—'],
          ['', (p) => <div className="actions">
            <button onClick={async () => { await ui.run(() => api(`/approvals/${p.id}/approve`, { method: 'POST' }), {
              done: (r) => (r.outcome === 'ok' ? `Done: ${r.result}` : r.status === 'executed' ? [`${words(r.outcome)}: ${r.result}`, 'warning'] : [`Failed: ${r.result}`, 'critical']),
              confirm: { title: `${words(p.action)}?`, action: 'Approve', body: `Responds to ${words(p.event.label).toLowerCase()} between ${p.event.src_ip} and ${p.event.dst_ip}${p.repeats ? `, seen ${p.repeats} more time(s) since, most recently ${words(p.latest_event?.label || '').toLowerCase()} towards ${p.latest_event?.dst_ip || 'an unknown address'}` : ''}. This may interrupt legitimate traffic.` } }); approvals.reload() }}>Approve</button>
            <button className="ghost" onClick={async () => { await ui.run(() => api(`/approvals/${p.id}/reject`, { method: 'POST' }), { done: 'Rejected. Nothing was changed.' }); approvals.reload() }}>Reject</button></div>]]} />}</Load>
      </Card>}
      <ResponseLifecycle limit={50} />
      <Card className="span-12" title="Response history" sub="Responses that change something are kept for 30 days; suggestions, until a restart. Failed firewall rules are retried automatically.">
        <Load of={runs}>{(rows) => <Table caption="Playbook runs" rows={rows} rowKey={(r) => r.run_id} onRow={setOpen} empty="No playbooks have run." columns={[
          ['Playbook', (r) => r.name], ['Trigger', (r) => words(r.trigger.label)], ['Source', (r) => <code>{r.trigger.src_ip}</code>],
          ['Result', (r) => <Status value={r.status} />, (r) => r.status],
          ['Time', (r) => when(r.started), (r) => r.started],
          ['', (r) => can('analyst') && <button className="ghost" onClick={() => ui.run(() => api(`/soar/rollback/${encodeURIComponent(r.trigger.flow_id)}`, { method: 'POST' }), {
            done: (x) => {
              const failed = Object.keys(x.failed)
              const rest = x.not_undone.length ? ` Not undone: ${x.not_undone.join('; ')}.` : ''
              if (failed.length) return [`${x.rules_removed} rules removed, but ${failed.length} could NOT be removed and may still apply: ${failed.join(', ')}.${rest}`, 'critical']
              return x.rules_removed ? [`${x.rules_removed} rules removed.${rest}`, rest ? 'warning' : 'good'] : [`No active rules remain from this response.${rest}`, 'warning']
            },
            confirm: { title: 'Undo this response?', action: 'Undo', body: 'Removes the firewall rules it created. Ended sessions are not restored.' } })}>Undo rules</button>]]} />}</Load>
      </Card>
      <Card className="span-6" title="Incident tickets" sub="Kept for 30 days in CogniSecure only. Track progress using the alert's status."><Load of={tickets}>{(rows) => <Table caption="Tickets" rows={rows} rowKey={(t) => `${t.ticket}${t.ts}`} empty="No tickets." columns={[
        ['Ticket', (t) => t.ticket], ['Priority', (t) => t.priority, (t) => t.priority], ['Title', (t) => t.title], ['Events', (t) => num(t.events || 1)], ['Opened', (t) => when(t.ts)]]} />}</Load></Card>
      <Card className="span-6" title="Playbooks"><Load of={books}>{(rows) => <Table caption="Playbooks" rows={rows} rowKey={(p) => p.id} columns={[
        ['Playbook', (p) => p.name], ['Runs for', (p) => p.triggers.map(words).join(', ')], ['Steps', (p) => p.steps.map(words).join(', ')]]} />}</Load></Card>
      {open && <Modal wide title={open.name} onClose={() => setOpen(null)}><Table caption="Steps" rows={open.steps} rowKey={(s) => s.action} columns={[
        ['Step', (s) => words(s.action)], ['Result', (s) => <Status value={s.status} />], ['Details', (s) => s.detail]]} /></Modal>}
    </div>
  )
}
