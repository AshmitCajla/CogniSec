import { useEffect, useState } from 'react'
import { api, setSignedOutHandler, useApi, useEvents } from './api'
import { Analytics } from './pages/analytics'
import { Theatre } from './pages/theatre'
import { Audit, Backups, Configuration, Health, MfaSetup, Users } from './pages/admin'
import { Firewall, Model, Response, ZeroTrust } from './pages/control'
import { Devices, enforcementState, Investigation, Network, Overview, Threats } from './pages/monitor'
import { Badge, Field, Icon, Session, UiProvider } from './ui'

const GROUPS = {
  Monitor: { overview: ['Security overview', Overview], network: ['Live network', Network], threats: ['Threat detection', Threats],
    analytics: ['Threat analytics', Analytics], investigation: ['Investigation', Investigation] },
  Control: { firewall: ['Firewall', Firewall], devices: ['Devices', Devices], access: ['Zero Trust', ZeroTrust],
    model: ['AI model', Model], response: ['Response (SOAR)', Response] },
  Manage: { audit: ['Audit and compliance', Audit], health: ['System health', Health], backups: ['Backup and recovery', Backups],
    users: ['Users and roles', Users], config: ['Configuration', Configuration] },
}
const PAGES = Object.assign({}, ...Object.values(GROUPS))

const Logo = () => <svg width="28" height="28" viewBox="0 0 32 32" aria-hidden="true"><path className="logo" d="M16 2 4 7v8c0 7.5 5.1 13.4 12 15 6.9-1.6 12-7.5 12-15V7z" /><path d="m11 16 4 4 7-8" stroke="#fff" strokeWidth="2.6" fill="none" /></svg>

function usePage() {
  // The part after "?" belongs to the page, for example #/investigation?ip=192.0.2.1
  const read = () => { const p = location.hash.slice(2).split('?')[0]; return Object.hasOwn(PAGES, p) ? p : 'overview' }
  const [page, set] = useState(read)
  useEffect(() => {
    const on = () => set(read())
    addEventListener('hashchange', on)
    return () => removeEventListener('hashchange', on)
  }, [])
  return page
}

function useTheme() {
  const [theme, set] = useState(() => localStorage.getItem('cs-theme')
    || (matchMedia('(prefers-color-scheme: light)').matches ? 'light' : 'dark'))
  useEffect(() => {
    document.documentElement.dataset.theme = theme
    localStorage.setItem('cs-theme', theme)       // a display preference; never credentials
  }, [theme])
  return [theme, () => set((t) => (t === 'dark' ? 'light' : 'dark'))]
}

function Login({ onDone }) {
  const [error, setError] = useState('')
  const [busy, setBusy] = useState(false)
  const [needsCode, setNeedsCode] = useState(false)
  return (
    <main className="login">
      <form className="card form" onSubmit={async (e) => {
        e.preventDefault()
        const body = Object.fromEntries(new FormData(e.currentTarget))
        setBusy(true); setError('')
        try { await api('/auth/token', { method: 'POST', body }); onDone() } catch (err) {
          if (err.needsCode) setNeedsCode(true); else setError(err.message)
        } finally { setBusy(false) }
      }}>
        <div className="brand"><Logo /><h1>CogniSecure</h1></div>
        {error && <p className="notice critical" role="alert"><Icon kind="critical" /> {error}</p>}
        <Field label="Username"><input name="username" autoComplete="username" required autoFocus maxLength={64} /></Field>
        <Field label="Password"><input name="password" type="password" autoComplete="current-password" required maxLength={256} /></Field>
        {needsCode && <Field label="Code" hint="From your authenticator app, or a recovery code"><input name="code" autoComplete="one-time-code" required autoFocus maxLength={32} /></Field>}
        <button disabled={busy}>{busy ? 'Signing in…' : 'Sign in'}</button>
      </form>
    </main>
  )
}

function Shell({ me, onSignOut, theme, toggleTheme }) {
  const page = usePage()
  const stream = useEvents()
  const fw = useApi('/firewall/status', 5000)
  const [menu, setMenu] = useState(false)
  const [title, Page] = PAGES[page]
  const [kind, text] = fw.error ? ['critical', 'Status unavailable'] : fw.data ? enforcementState(fw.data) : ['neutral', 'Checking']
  useEffect(() => { document.title = `${title} · CogniSecure`; setMenu(false) }, [title])
  return (
    <div className="shell">
      <a className="skip" href="#main" onClick={(e) => { e.preventDefault(); document.getElementById('main').focus() }}>Skip to content</a>
      <aside className={menu ? 'open' : ''}>
        <div className="brand"><Logo /><b>CogniSecure</b></div>
        <nav aria-label="Main">{Object.entries(GROUPS).map(([group, pages]) => [<p key={group} className="nav-group">{group}</p>,
          ...Object.entries(pages).map(([k, [t]]) => <a key={k} href={`#/${k}`} aria-current={k === page ? 'page' : undefined}>{t}</a>)])}</nav>
        <p className="muted">Version {me.version}</p>
      </aside>
      <div className="content">
        <header className="topbar">
          <button className="ghost menu" aria-expanded={menu} onClick={() => setMenu((m) => !m)}>Menu</button>
          <h1>{title}</h1>
          <Badge kind={kind}>{text}</Badge>
          {me.environment !== 'prod' && <Badge kind="warning">Non-production</Badge>}
          <span className="spacer" />
          <a className="ghost button" href="#/theatre">Presenter view</a>
          <button className="ghost" onClick={toggleTheme}>{theme === 'dark' ? 'Light' : 'Dark'} theme</button>
          <span className="muted">{me.username} ({me.role})</span>
          {me.auth_enabled && <button className="ghost" onClick={onSignOut}>Sign out</button>}
        </header>
        {!me.auth_enabled && <p className="notice critical"><Icon kind="critical" /> Sign-in is turned off. Anyone who can open this page has full control. Use this only for local demos.</p>}
        {fw.error && <p className="notice critical" role="alert"><Icon kind="critical" /> The server cannot be reached, so this page may be out of date. {fw.error}</p>}
        <main id="main" tabIndex={-1}><Page key={page} stream={stream} /></main>
      </div>
    </div>
  )
}

function useTheatre() {
  const read = () => location.hash.startsWith('#/theatre')
  const [on, set] = useState(read)
  useEffect(() => {
    const f = () => set(read())
    addEventListener('hashchange', f)
    return () => removeEventListener('hashchange', f)
  }, [])
  return on
}

export default function App() {
  const [theme, toggleTheme] = useTheme()
  const theatre = useTheatre()
  const [me, setMe] = useState(undefined)         // undefined: checking; null: signed out
  const [error, setError] = useState('')
  const check = () => api('/auth/me').then((m) => { setMe(m); setError('') })
    .catch((e) => { if (e.status === 401) { setMe(null); setError('') } else setError(e.message) })
  useEffect(() => { setSignedOutHandler(() => setMe(null)); check() }, [])
  if (error && !me) return <main className="login"><div className="card"><p className="notice critical" role="alert">{error}</p><button onClick={check}>Try again</button></div></main>
  if (me === undefined) return <main className="login" aria-busy="true"><p className="muted">Loading…</p></main>
  if (me === null) return <Login onDone={check} />
  const signOut = () => api('/auth/logout', { method: 'POST' }).then(() => setMe(null)).catch((e) => setError(e.message))
  if (me.must_set_up_mfa) {
    return (
      <Session.Provider value={me}><UiProvider>
        <main className="login"><div className="card">
          <h1>Set up two-step sign-in</h1>
          <p className="muted">Your role needs it. You cannot use anything else until it is on.</p>
          <MfaSetup onDone={check} />
          <button className="link" onClick={signOut}>Sign out</button>
        </div></main>
      </UiProvider></Session.Provider>
    )
  }
  return (
    <Session.Provider value={me}><UiProvider>
      {theatre ? <Theatre /> : <Shell me={me} theme={theme} toggleTheme={toggleTheme} onSignOut={signOut} />}
    </UiProvider></Session.Provider>
  )
}
