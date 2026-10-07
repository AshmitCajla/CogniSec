import { useState } from 'react'
import { api, usePoll, useEvents } from './api'
import { Heatmap, Timeline, Topology } from './components/Charts'
import { AccessPanel, AlertDetail, AlertFeed, ApprovalsPanel, IntelPanel, Kpis, ModelPanel, RiskTable, RulesPanel, SoarPanel } from './components/Panels'

function Card({ title, sub, children, className = '' }) {
  return (
    <section className={`card ${className}`}>
      <header><h2>{title}</h2>{sub && <span className="muted small">{sub}</span>}</header>
      {children}
    </section>
  )
}

export default function App() {
  const [summary, err] = usePoll('/summary', 1500)
  const [timeline] = usePoll('/timeline?minutes=20', 3000)
  const [heat] = usePoll('/heatmap', 3000)
  const [topo] = usePoll('/topology?limit=140', 4000)
  const [campaigns] = usePoll('/simulator/campaigns', 60000, [])
  const events = useEvents()
  const [sel, setSel] = useState(null)
  const [filter, setFilter] = useState('threats')
  const [camp, setCamp] = useState('')
  const running = summary?.simulator?.running

  return (
    <div className="app">
      <header className="top">
        <div className="brand">
          <svg width="26" height="26" viewBox="0 0 32 32"><path d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" fill="#22d3ee" /><path d="m11 16 4 4 7-8" stroke="#0b1220" strokeWidth="2.6" fill="none" /></svg>
          <div><b>CogniSecure</b> <span className="muted">AI-Driven NGFW · Security Operations Center</span></div>
        </div>
        <div className="controls">
          {err && <span className="err">backend: {err}</span>}
          <span className={`status ${running ? 'on' : ''}`}>{running ? 'LIVE' : 'PAUSED'}</span>
          {summary?.simulator?.campaign && <span className="muted small">last campaign: {summary.simulator.campaign}</span>}
          <select value={camp} onChange={(e) => setCamp(e.target.value)}>
            <option value="">Random attack</option>
            {campaigns.map((c) => <option key={c}>{c}</option>)}
          </select>
          <button onClick={() => api(`/simulator/attack${camp ? `?campaign=${encodeURIComponent(camp)}` : ''}`, { method: 'POST' })}>Launch attack</button>
          <button className="ghost" onClick={() => api(`/simulator/${running ? 'stop' : 'start'}`, { method: 'POST' })}>{running ? 'Pause' : 'Resume'} traffic</button>
          <a className="ghost btnlink" href="/docs" target="_blank" rel="noreferrer">API</a>
        </div>
      </header>

      <Kpis s={summary} />

      <div className="grid">
        <Card title="Threat activity" sub="flows per minute by detected class" className="span-8"><Timeline data={timeline} /></Card>
        <Card title="Where threats land" sub="network segment × attack class" className="span-4"><Heatmap data={heat} /></Card>

        <Card title="Network topology" sub="hosts clustered by segment · click a node to filter" className="span-7">
          <Topology data={topo} onSelect={(ip) => setSel(events.threats.find((e) => e.type === 'flow' && (e.src_ip === ip || e.dst_ip === ip) && e.label !== 'BENIGN') || null)} />
        </Card>
        <Card title="Live alerts" sub="click an alert for the AI explanation" className="span-5">
          <AlertFeed events={events} onSelect={setSel} filter={filter} setFilter={setFilter} />
        </Card>

        <Card title="Automated response (SOAR)" sub="playbook executions" className="span-4"><SoarPanel /></Card>
        <Card title="Dynamic firewall rules" sub="AI & SOAR generated, auto-expiring" className="span-4"><RulesPanel /></Card>
        <Card title="Detection model" sub="hybrid deep-learning ensemble" className="span-4"><ModelPanel s={summary} /></Card>

        <Card title="Safe automation" sub="human-in-the-loop approvals · guardrails" className="span-4"><ApprovalsPanel /></Card>
        <Card title="Threat intelligence & platform" sub="STIX/TAXII · MISP · shared state" className="span-4"><IntelPanel /></Card>
        <Card title="Entity risk (UEBA)" sub="continuous behavioural risk scoring" className="span-4"><RiskTable /></Card>
        <Card title="Zero Trust access" sub="policy decision point · JIT / JEA" className="span-6"><AccessPanel /></Card>
      </div>
      <footer className="muted small">CogniSecure · Capstone CPG 188 · Thapar Institute of Engineering & Technology</footer>
      <AlertDetail e={sel} onClose={() => setSel(null)} />
    </div>
  )
}
