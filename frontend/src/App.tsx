import { lazy, Suspense, useEffect, useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Activity, Boxes, Bug, ChevronRight, Moon, Sun, Search, Sparkles, CodeXml, FileChartColumn, GitFork, History, KeyRound, LayoutGrid, ListChecks, LogOut, Menu, Shield,  Workflow, X } from 'lucide-react'
import { Link, NavLink, Route, Routes, useLocation, useNavigate } from 'react-router-dom'
import { api, ApiError } from './api'
import Overview from './features/Overview'
import { Button, Empty, ErrorMessage, Loading, PageHeader } from './ui'

const Repositories = lazy(() => import('./features/Repositories'))
const Scans = lazy(() => import('./features/Scans'))
const ScanDetail = lazy(() => import('./features/ScanDetail'))
const SecurityChat = lazy(() => import('./features/SecurityChat'))
const Reports = lazy(() => import('./features/Reports'))
const Secrets = lazy(() => import('./features/Secrets'))
const SbomPage = lazy(() => import('./features/Sbom'))
const navigation = [
  { title: 'Workspace', items: [
    { path: '/', name: 'Dashboard', icon: LayoutGrid }, { path: '/repositories', name: 'Repositories', icon: GitFork }, { path: '/scans', name: 'Scan center', icon: Activity },
  ] },
  { title: 'Security', items: [
    { path: '/findings', name: 'Vulnerabilities', icon: Bug }, { path: '/code', name: 'Code & IaC', icon: CodeXml },
    { path: '/secrets', name: 'Secrets', icon: KeyRound }, { path: '/containers', name: 'Containers', icon: Boxes },
    { path: '/assistant', name: 'AI assistant', icon: Sparkles },
    { path: '/remediation', name: 'Remediation', icon: Workflow },
  ] },
  { title: 'Governance', items: [
    { path: '/sbom', name: 'SBOM explorer', icon: History }, { path: '/policies', name: 'Security policies', icon: ListChecks }, { path: '/reports', name: 'Reports', icon: FileChartColumn },
  ] },
]

function AuthForm({ onSuccess, signup = false }: { onSuccess: (email: string) => void; signup?: boolean }) {
  const title = signup ? 'Sign up' : 'Log in'
  const registration = useQuery({
    queryKey: ['signup-mode'],
    queryFn: () => api<{ mode: 'open' | 'invite' | 'disabled' }>('/signup'),
    enabled: signup,
  })
  const invitationRequired = signup && registration.data?.mode === 'invite'
  const mutation = useMutation({
    mutationFn: (data: { email: string; password: string; code?: string }) => api<{ email: string }>(signup ? '/signup' : '/login', 'POST', data),
    onSuccess: (data) => onSuccess(data.email),
  })
  if (signup && registration.isPending) return <Loading />
  if (signup && registration.error) return <ErrorMessage error={registration.error} />
  if (signup && registration.data?.mode === 'disabled') {
    return <><PageHeader title={title} description="Sign-up is disabled for this workspace." /><Link to="/login">Log in</Link></>
  }

  return <><PageHeader title={title} description={signup ? 'Create your ShieldOps account.' : 'Access your ShieldOps workspace.'} /><form className="panel login-form" onSubmit={(event) => {
    event.preventDefault()
    const form = new FormData(event.currentTarget)
    mutation.mutate({ email: String(form.get('email')), password: String(form.get('password')), ...(invitationRequired && { code: String(form.get('code')) }) })
  }}>
    <label>Email<input name="email" type="email" autoComplete="username" maxLength={254} required /></label>
    <label>Password<input name="password" type="password" autoComplete={signup ? 'new-password' : 'current-password'} minLength={signup ? 12 : undefined} maxLength={256} required />{signup && <span className="text-xs font-normal text-muted">Use at least 12 characters.</span>}</label>
    {invitationRequired && <label>Invitation code<input name="code" type="password" autoComplete="off" maxLength={256} required /></label>}
    <ErrorMessage error={mutation.error} />
    <Button disabled={mutation.isPending} type="submit">{title}</Button>
    <Link to={signup ? '/login' : '/signup'}>{signup ? 'Already have an account? Log in' : 'Create an account'}</Link>
    <Link to="/">Back to overview</Link>
  </form></>
}

export default function App() {
  const client = useQueryClient()
  const navigate = useNavigate()
  const location = useLocation()
  const [menu, setMenu] = useState(false)
  const [light, setLight] = useState(() => {
    try { return localStorage.getItem('shieldops-theme') === 'light' } catch { return false }
  })
  useEffect(() => {
    const theme = light ? 'light' : 'dark'
    document.documentElement.dataset.theme = theme
    try { localStorage.setItem('shieldops-theme', theme) } catch { /* Storage may be disabled. */ }
  }, [light])
  const session = useQuery({ queryKey: ['session'], queryFn: async () => {
    try { return await api<{ email: string }>('/session') } catch (error) {
      if (error instanceof ApiError && error.status === 401) return null
      throw error
    }
  } })
  const signedIn = Boolean(session.data)
  useEffect(() => {
    const refresh = (event: StorageEvent) => {
      if (event.key === 'shieldops-session-change') window.location.reload()
    }
    window.addEventListener('storage', refresh)
    return () => window.removeEventListener('storage', refresh)
  }, [])
  const resetAccount = () => {
    client.clear()
    try { localStorage.setItem('shieldops-session-change', String(Date.now())) } catch { /* Storage may be disabled. */ }
  }
  const logout = useMutation({ mutationFn: () => api('/logout', 'POST', {}), onSuccess: () => { resetAccount(); client.setQueryData(['session'], null); navigate('/') } })
  const current = navigation.flatMap((group) => group.items).find((item) => item.path === location.pathname) || (location.pathname.startsWith('/scans/') ? { name: 'Scan details' } : { name: location.pathname === '/signup' ? 'Sign up' : 'Log in' })
  useEffect(() => { document.title = `${current.name} · ShieldOps` }, [current.name])

  const live = (child: React.ReactNode) => session.isPending ? <Loading /> : signedIn ? child : <PanelGate />
  const onLogin = (email: string) => { resetAccount(); client.setQueryData(['session'], { email }); navigate('/') }

  return <div className="app-shell">
    {menu && <button className="scrim" aria-label="Close navigation" onClick={() => setMenu(false)} />}
    <aside className={`sidebar ${menu ? 'sidebar-open' : ''}`}>
      <Link to="/" className="brand" onClick={() => setMenu(false)}><div className="brand-mark"><i/><i/><i/><i/></div><span>Shield<span>Ops</span></span></Link>
      <nav aria-label="Main navigation">{navigation.map((group) => <div className="nav-group" key={group.title}><p>{group.title}</p>{group.items.map(({ path, name, icon: Icon }) => <NavLink key={path} to={path} end={path === '/'} onClick={() => setMenu(false)}><Icon size={17} strokeWidth={1.8} />{name}</NavLink>)}</div>)}</nav>
      <div className="sidebar-footer"><i className={signedIn ? "dot" : ""}/><span>{signedIn ? "Signed in" : "Signed out"}</span><span className="operator">{session.data?.email}</span></div>
    </aside>
    <div className="app-body">
      <header className="topbar"><div className="breadcrumb"><button className="menu-toggle" aria-label={menu ? 'Close navigation' : 'Open navigation'} aria-expanded={menu} onClick={() => setMenu(!menu)}>{menu ? <X size={21} /> : <Menu size={21} />}</button><span>ShieldOps</span><ChevronRight size={14} /><strong>{current.name}</strong></div><WorkspaceSearch /><div className="top-actions"><button className="theme-switch" title={light ? "Switch to dark mode" : "Switch to white mode"} aria-label={light ? "Switch to dark mode" : "Switch to white mode"} onClick={() => setLight(!light)}>{light ? <Moon size={17}/> : <Sun size={17}/>}</button>{signedIn ? <><span className="avatar" title={session.data?.email}>{session.data?.email.slice(0,2).toUpperCase()}</span><Button variant="secondary" onClick={() => logout.mutate()} disabled={logout.isPending}><LogOut size={15} /> Log out</Button></> : <><Link className="button secondary" to="/login">Log in</Link><Link className="button primary" to="/signup">Sign up</Link></>}</div></header>
      <main className="content"><ErrorMessage error={session.error || logout.error} /><Suspense fallback={<Loading />}><Routes>
        <Route path="/" element={live(<Overview email={session.data?.email || ""} />)} />
        <Route path="/login" element={<AuthForm key="login" onSuccess={onLogin} />} />
        <Route path="/signup" element={<AuthForm key="signup" onSuccess={onLogin} signup />} />
        <Route path="/repositories" element={live(<Repositories />)} />
        <Route path="/policies" element={live(<Repositories policies />)} />
        <Route path="/scans" element={live(<Scans />)} />
        <Route path="/scans/:id" element={live(<ScanDetail />)} />
        <Route path="/findings" element={live(<ScanDetail section="Vulnerabilities" />)} />
        <Route path="/code" element={live(<ScanDetail section="Code & IaC" category="code-quality,sast,infrastructure" />)} />
        <Route path="/secrets" element={live(<Secrets />)} />
        <Route path="/containers" element={live(<ScanDetail section="Containers" category="container,infrastructure" />)} />
        <Route path="/remediation" element={live(<ScanDetail section="Remediation" />)} />
        <Route path="/assistant" element={live(<SecurityChat />)} />
        <Route path="/reports" element={live(<Reports />)} />
        <Route path="/sbom" element={live(<SbomPage />)} />
        <Route path="*" element={<Empty title="Page not found"><Link to="/">Back to overview</Link></Empty>} />
      </Routes></Suspense></main>
    </div>
  </div>
}

function PanelGate() {
  const location = useLocation()
  const current = navigation.flatMap((group) => group.items).find((item) => item.path === location.pathname)
  return <><PageHeader title={current?.name || 'Scan details'} description="Log in to access repository data and security workflows." /><div className="panel gate"><Shield size={27} /><h2>Workspace login required</h2><Link to="/login" className="button primary">Log in</Link></div></>
}

function WorkspaceSearch() {
  const navigate = useNavigate()
  const [term, setTerm] = useState('')
  const [open, setOpen] = useState(false)
  const items = navigation.flatMap(group => group.items).filter(item => item.name.toLowerCase().includes(term.toLowerCase()))
  useEffect(() => {
    function shortcut(event: KeyboardEvent) {
      if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') {
        event.preventDefault()
        document.getElementById('workspace-search')?.focus()
      }
    }
    window.addEventListener('keydown', shortcut)
    return () => window.removeEventListener('keydown', shortcut)
  }, [])
  function close() { setOpen(false); setTerm('') }
  return <div className="quick" onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget)) close() }}>
    <Search size={16}/>
    <input id="workspace-search" aria-label="Search workspace pages" placeholder="Search workspace pages..." value={term}
      onFocus={() => setOpen(true)} onChange={e => { setTerm(e.target.value); setOpen(true) }}
      onKeyDown={e => {
        if (e.key === 'Escape') e.currentTarget.blur()
        if (e.key === 'Enter' && items.length) { e.currentTarget.blur(); navigate(items[0].path) }
      }}/>
    <kbd>Ctrl K</kbd>
    {open && <div className="panel">{items.map(({ path, name, icon: Icon }) => <Link key={path} to={path} onClick={close}><Icon size={15}/>{name}</Link>)}{!items.length && 'No matching pages'}</div>}
  </div>
}
