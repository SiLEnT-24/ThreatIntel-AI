import { useEffect, useState, FormEvent, ReactNode } from 'react'
import { Link, useNavigate, useLocation, Navigate, Outlet } from 'react-router-dom'
import { Menu, X, ShieldCheck, MailSearch, Network, ShieldAlert, Globe2, Bot, Paperclip, Database, FileText, ArrowRight, Lock, Eye, ServerCog, Fingerprint, Mail, Github, CheckCircle2, Layers, Zap } from 'lucide-react'
import { Logo, ThemeButton } from '../components/Shell'
import { api } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Spinner, useToast } from '../lib/ui'

const LINKS: [string, string][] = [['Home', '/'], ['Features', '/#features'], ['How It Works', '/#how'], ['Technology', '/#tech'], ['About', '/about'], ['Contact', '/contact']]

export function PublicLayout() {
  const [open, setOpen] = useState(false); const { user } = useAuth()
  return (
    <div className="min-h-screen flex flex-col">
      <header className="sticky top-0 z-40 backdrop-blur-xl bg-bg/75 border-b border-line/70" style={{ paddingTop: 'env(safe-area-inset-top)' }}>
        <div className="max-w-7xl mx-auto px-4 sm:px-6 h-16 flex items-center justify-between gap-4">
          <Link to="/" aria-label="ThreatIntel AI home"><Logo /></Link>
          <nav className="hidden lg:flex items-center gap-1">{LINKS.map(([l, to]) => <Link key={l} to={to} className="px-3 py-2 rounded-lg text-sm text-muted hover:text-ink">{l}</Link>)}</nav>
          <div className="hidden lg:flex items-center gap-2"><ThemeButton />
            {user ? <Link to="/app" className="btn-primary">Open Dashboard</Link> : <><Link to="/login" className="btn-ghost">Login</Link><Link to="/register" className="btn-primary">Get Started</Link></>}</div>
          <div className="lg:hidden flex gap-2"><ThemeButton /><button className="btn-ghost !px-3" onClick={() => setOpen(!open)} aria-label="Menu">{open ? <X size={20} /> : <Menu size={20} />}</button></div>
        </div>
        {open && <div className="lg:hidden border-t border-line bg-surface px-4 py-3 space-y-1 animate-fade">{LINKS.map(([l, to]) => <Link key={l} to={to} onClick={() => setOpen(false)} className="flex items-center min-h-[48px] px-3 rounded-xl hover:bg-surface2 font-medium">{l}</Link>)}
          <div className="grid grid-cols-2 gap-2 pt-2">{user ? <Link to="/app" className="btn-primary col-span-2">Open Dashboard</Link> : <><Link to="/login" onClick={() => setOpen(false)} className="btn-ghost">Login</Link><Link to="/register" onClick={() => setOpen(false)} className="btn-primary">Get Started</Link></>}</div></div>}
      </header>
      <main className="flex-1"><Outlet /></main>
      <footer className="border-t border-line bg-surface/60"><div className="max-w-7xl mx-auto px-4 sm:px-6 py-10 grid gap-8 md:grid-cols-3">
        <div><Logo /><p className="text-sm text-muted mt-3 max-w-xs">AI-powered email threat detection, forensics and investigation. Built for SIH Problem Statement 26106 (AICTE Cyber Security Cell).</p></div>
        <div><p className="font-semibold mb-3">Platform</p><div className="space-y-2 text-sm text-muted">{LINKS.slice(1).map(([l, to]) => <Link key={l} to={to} className="block hover:text-ink">{l}</Link>)}</div></div>
        <div><p className="font-semibold mb-3">Responsible use</p><p className="text-sm text-muted">Geolocation is approximate. Missing evidence never means an email is safe. Analyse only emails you are authorised to investigate.</p></div></div>
        <div className="border-t border-line py-4 text-center text-xs text-muted">© {new Date().getFullYear()} ThreatIntel AI · Academic prototype</div></footer>
    </div>
  )
}

const Sec = ({ id, title, sub, children }: { id?: string; title: string; sub?: string; children: ReactNode }) => (
  <section id={id} className="max-w-7xl mx-auto px-4 sm:px-6 py-14 sm:py-20 scroll-mt-16"><div className="text-center max-w-2xl mx-auto mb-10"><h2 className="text-3xl sm:text-4xl font-bold tracking-tight">{title}</h2>{sub && <p className="text-muted mt-3">{sub}</p>}</div>{children}</section>)

function Illustration() {
  // A stack of case files with one flagged record pulled forward — the investigator's own mental model,
  // not a generic radar/shield graphic.
  return (
    <div className="relative mx-auto w-full max-w-md aspect-square" aria-hidden>
      <svg viewBox="0 0 400 400" className="relative w-full h-full">
        <rect x="70" y="250" width="260" height="60" rx="6" fill="rgb(var(--surface2))" stroke="rgb(var(--border))" />
        <rect x="55" y="225" width="260" height="60" rx="6" fill="rgb(var(--surface2))" stroke="rgb(var(--border))" />
        <rect x="90" y="120" width="230" height="120" rx="8" fill="rgb(var(--surface))" stroke="rgb(var(--brand))" strokeWidth="2.5" />
        <line x1="110" y1="150" x2="280" y2="150" stroke="rgb(var(--border))" strokeWidth="2" />
        <line x1="110" y1="170" x2="260" y2="170" stroke="rgb(var(--border))" strokeWidth="2" />
        <line x1="110" y1="190" x2="270" y2="190" stroke="rgb(var(--border))" strokeWidth="2" />
        <rect x="90" y="120" width="54" height="22" fill="rgb(var(--bad))" />
        <text x="117" y="135" textAnchor="middle" fontSize="11" fontWeight="700" fill="white" fontFamily="IBM Plex Mono, monospace">RISK 92</text>
        <g fontFamily="IBM Plex Mono, monospace" fontSize="11" fill="rgb(var(--muted))">
          <text x="300" y="265">SHA-256</text><text x="300" y="285">8f3a…e21c</text>
        </g>
        <circle cx="325" cy="150" r="9" fill="rgb(var(--accent))" />
        <circle cx="70" cy="100" r="6" fill="rgb(var(--warn))" />
      </svg>
    </div>
  )
}

const FEATURES = [[MailSearch, 'Email threat detection', 'Upload .eml, paste content or submit headers. Explainable rules score phishing, spoofing and malware risk from 0–100.'], [Network, 'Header forensics', 'Visual delivery path, SPF/DKIM/DMARC results, header anomalies and a forensic timeline.'],
  [ShieldAlert, 'Threat intelligence', 'IOC extraction and correlation with VirusTotal, AbuseIPDB and Google Safe Browsing — with caching and graceful failure.'], [Globe2, 'IP geolocation', 'Approximate IP locations on an interactive map. Private ranges are never looked up.'],
  [Bot, 'AI investigation assistant', 'Ask general cybersecurity questions or get explanations grounded in an investigation’s verified findings.'], [Paperclip, 'Attachment analysis', 'Hashes, MIME/extension mismatch and hash reputation — files are never executed or uploaded.'],
  [Database, 'Evidence ledger', 'SHA-256 hashing and a tamper-evident hash chain with one-click integrity verification.'], [FileText, 'Forensic PDF reports', 'Professional downloadable reports generated from real investigation data.']] as const
const STEPS = [['Submit', 'Upload an .eml, paste content or headers.'], ['Analyse', 'Parse, run phishing and spoofing rules, read SPF/DKIM/DMARC.'], ['Correlate', 'Extract IOCs and check reputation services and geolocation.'], ['Explain', 'AI summarises verified findings with recommended actions.'], ['Preserve', 'Evidence is hashed, chained and exported as a PDF report.']]
const TECH = ['React + Vite', 'TypeScript', 'Tailwind CSS', 'Recharts', 'Leaflet + ArcGIS', 'FastAPI', 'Pydantic', 'MongoDB', 'OpenRouter', 'VirusTotal', 'AbuseIPDB', 'Safe Browsing', 'IP-API', 'JWT + bcrypt', 'ReportLab']

export function Home() {
  return (
    <>
      <section className="relative overflow-hidden hero-bg">
        <div className="relative max-w-7xl mx-auto px-4 sm:px-6 pt-12 pb-16 sm:pt-20 sm:pb-24 grid lg:grid-cols-[1.15fr_1fr] gap-10 items-center">
          <div><span className="inline-flex items-center gap-2 rounded-full border border-line bg-surface/70 px-3.5 py-1.5 text-xs font-semibold text-muted"><Zap size={14} className="text-cyan" />SIH 2026 · PS 26106 · AICTE Cyber Security Cell</span>
            <h1 className="mt-5 text-4xl sm:text-5xl xl:text-6xl font-bold tracking-tight leading-[1.05]">Every suspicious email, traced back to its evidence.</h1>
            <p className="mt-5 text-base sm:text-lg text-muted max-w-xl">An intelligent cybersecurity platform combining AI, threat intelligence, geolocation and digital forensics to identify and investigate email-based cyber threats.</p>
            <div className="mt-8 flex flex-col sm:flex-row gap-3"><Link to="/register" className="btn-primary !min-h-[52px] !px-7 text-base">Start Investigation <ArrowRight size={18} /></Link><a href="#features" className="btn-ghost !min-h-[52px] !px-7 text-base">Explore Platform</a></div>
            <ul className="mt-8 flex flex-wrap gap-x-6 gap-y-2 text-sm text-muted">{['Explainable scoring', 'No fabricated results', 'Evidence integrity'].map((t) => <li key={t} className="flex items-center gap-2"><CheckCircle2 size={16} className="text-ok" />{t}</li>)}</ul></div>
          <Illustration /></div></section>
      <Sec title="Platform overview" sub="More than a phishing checker — one connected workflow from raw email to court-ready evidence.">
        <div className="grid sm:grid-cols-3 gap-4">{[[Layers, 'Integrated workflow', 'Detection, forensics, intelligence, geolocation and reporting in a single investigation record.'], [Eye, 'Explainable by design', 'Every point of risk links to a finding and its evidence. AI never overrides verified facts.'], [Fingerprint, 'Forensic integrity', 'Original evidence is preserved with SHA-256 hashes and an append-only ledger.']].map(([I, t, d]: any) => <div key={t} className="card card-pad"><I className="text-brand mb-3" size={26} /><h3 className="font-bold text-lg">{t}</h3><p className="text-sm text-muted mt-1.5">{d}</p></div>)}</div></Sec>
      <Sec id="features" title="Core features" sub="Everything an analyst needs to investigate an email-borne threat.">
        <div className="grid sm:grid-cols-2 xl:grid-cols-4 gap-4">{FEATURES.map(([I, t, d]) => <div key={t} className="card card-pad hover:border-brand/50 hover:-translate-y-1 transition"><div className="h-11 w-11 rounded-md bg-brand/10 grid place-items-center mb-4"><I size={22} className="text-brand" /></div><h3 className="font-bold">{t}</h3><p className="text-sm text-muted mt-1.5">{d}</p></div>)}</div></Sec>
      <Sec id="how" title="How it works">
        <div className="grid sm:grid-cols-2 lg:grid-cols-5 gap-4">{STEPS.map(([t, d], i) => <div key={t} className="card card-pad relative bar-left"><span className="font-mono text-xs text-brand">{String(i + 1).padStart(2, '0')}</span><h3 className="font-bold mt-2">{t}</h3><p className="text-sm text-muted mt-1">{d}</p></div>)}</div></Sec>
      <Sec id="tech" title="Technology stack"><div className="flex flex-wrap justify-center gap-2.5">{TECH.map((t) => <span key={t} className="card px-4 py-2 text-sm font-semibold">{t}</span>)}</div></Sec>
      <Sec title="Security & privacy" sub="Uploaded emails, links and files are treated as untrusted input.">
        <div className="grid sm:grid-cols-2 lg:grid-cols-4 gap-4">{[[Lock, 'JWT + bcrypt', 'Hashed passwords, role-based access.'], [ServerCog, 'No code execution', 'Attachments are never opened or run.'], [Eye, 'No auto-visiting', 'Suspicious URLs are never fetched.'], [ShieldCheck, 'Privacy-first', 'Only hashes of files leave the system.']].map(([I, t, d]: any) => <div key={t} className="card card-pad text-center"><I className="mx-auto text-cyan mb-3" size={26} /><p className="font-bold">{t}</p><p className="text-sm text-muted mt-1">{d}</p></div>)}</div></Sec>
      <section className="max-w-5xl mx-auto px-4 sm:px-6 pb-20"><div className="card card-pad !p-8 sm:!p-12 text-center hero-bg"><h2 className="text-3xl font-bold">Ready to investigate?</h2><p className="text-muted mt-2">Create an account and analyse a safe sample email in under a minute.</p><Link to="/register" className="btn-primary mt-6 !min-h-[52px] !px-8">Get Started <ArrowRight size={18} /></Link></div></section>
    </>
  )
}

export function About() {
  return (
    <div className="max-w-4xl mx-auto px-4 sm:px-6 py-14 space-y-8">
      <div><h1 className="text-4xl font-bold">About ThreatIntel AI</h1><p className="text-muted mt-3">Developed for Smart India Hackathon Problem Statement 26106 — AI-powered email threat detection, geolocation and forensic intelligence (AICTE · Cyber Security Cell · Blockchain & Cybersecurity).</p></div>
      {[['The problem', 'Email remains the leading delivery path for phishing, spoofing and malware. Analysts must jump between header viewers, reputation sites, IP lookups and spreadsheets — losing time and evidence integrity.'],
        ['Our approach', 'ThreatIntel AI brings detection, header forensics, threat intelligence, geolocation, AI explanation and evidence management into one investigation record, with every verdict traceable to evidence.'],
        ['Principles', 'Never fabricate intelligence. Mark unavailable checks clearly. Treat missing evidence as inconclusive, not safe. Present geolocation as approximate. Keep AI explanations separate from verified findings. The evidence ledger is a tamper-evident hash chain — not a decentralised blockchain.']].map(([t, d]) => <div key={t} className="card card-pad"><h3 className="font-bold text-lg mb-1">{t}</h3><p className="text-muted text-sm leading-relaxed">{d}</p></div>)}
    </div>
  )
}

export function Contact() {
  const [f, setF] = useState({ name: '', email: '', msg: '' }); const [recipient, setRecipient] = useState(''); const [recipientError, setRecipientError] = useState(''); const toast = useToast()
  useEffect(() => { api<{ email: string }>('/api/contact/recipient').then((r) => setRecipient(r.email)).catch((e: Error) => setRecipientError(e.message)) }, [])
  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!recipient) { setRecipientError('The contact email is unavailable. Please try again later.'); return }
    window.location.href = `mailto:${recipient}?subject=${encodeURIComponent('ThreatIntel AI enquiry from ' + f.name)}&body=${encodeURIComponent(f.msg + '\n\nFrom: ' + f.name + ' <' + f.email + '>')}`
    toast('info', 'Opening your email app…')
  }
  return (
    <div className="max-w-5xl mx-auto px-4 sm:px-6 py-14 grid md:grid-cols-2 gap-8">
      <div><h1 className="text-4xl font-bold">Get in touch</h1><p className="text-muted mt-3">Questions, feedback or a demo request? Send us a note.</p>
        <div className="mt-6 space-y-3 text-sm"><p className="flex gap-3 items-center"><Mail size={18} className="text-brand" />{recipient || 'Contact email unavailable'}</p><a className="flex gap-3 items-center text-brand hover:text-ink" href="https://github.com/SiLEnT-24/ThreatIntel-AI" target="_blank" rel="noreferrer"><Github size={18} />GitHub project</a></div></div>
      <form onSubmit={submit} className="card card-pad space-y-4">
        {recipientError && <p role="alert" className="text-sm text-bad">{recipientError}</p>}
        <div><label className="label" htmlFor="n">Name</label><input id="n" autoComplete="name" maxLength={80} required className="input" value={f.name} onChange={(e) => setF({ ...f, name: e.target.value })} /></div>
        <div><label className="label" htmlFor="e">Email</label><input id="e" type="email" autoComplete="email" maxLength={254} required className="input" value={f.email} onChange={(e) => setF({ ...f, email: e.target.value })} /></div>
        <div><label className="label" htmlFor="m">Message</label><textarea id="m" required rows={5} maxLength={5000} className="input !py-3" value={f.msg} onChange={(e) => setF({ ...f, msg: e.target.value })} /></div>
        <button className="btn-primary w-full" disabled={!recipient}>Send message</button></form>
    </div>
  )
}

function AuthFrame({ title, sub, children }: { title: string; sub: string; children: ReactNode }) {
  return <div className="min-h-[calc(100vh-4rem)] grid place-items-center px-4 py-10 hero-bg"><div className="card card-pad !p-6 sm:!p-8 w-full max-w-md shadow-2xl"><div className="flex justify-center mb-5"><Logo /></div><h1 className="text-2xl font-extrabold text-center">{title}</h1><p className="text-sm text-muted text-center mt-1 mb-6">{sub}</p>{children}</div></div>
}

export function Login() {
  const { login, user } = useAuth(); const nav = useNavigate(); const loc: any = useLocation(); const [e, setE] = useState(''); const [p, setP] = useState(''); const [busy, setBusy] = useState(false); const [err, setErr] = useState('')
  if (user) return <Navigate to="/app" replace />
  const go = async (ev: FormEvent) => { ev.preventDefault(); setBusy(true); setErr(''); try { await login(e, p); nav(loc.state?.from || '/app', { replace: true }) } catch (x: any) { setErr(x.message) } finally { setBusy(false) } }
  return (
    <AuthFrame title="Welcome back" sub="Log in to continue your investigations.">
      <form onSubmit={go} className="space-y-4">{err && <div role="alert" className="rounded-xl bg-bad/10 border border-bad/30 text-bad text-sm p-3">{err}</div>}
        <div><label className="label" htmlFor="le">Email</label><input id="le" type="email" autoComplete="email" required className="input" value={e} onChange={(x) => setE(x.target.value)} /></div>
        <div><label className="label" htmlFor="lp">Password</label><input id="lp" type="password" autoComplete="current-password" required className="input" value={p} onChange={(x) => setP(x.target.value)} /></div>
        <button className="btn-primary w-full" disabled={busy}>{busy && <Spinner />}Log in</button></form>
      <p className="text-sm text-muted text-center mt-5">New here? <Link to="/register" className="text-brand font-semibold">Create an account</Link></p>
    </AuthFrame>
  )
}

export function Register() {
  const { register, user } = useAuth(); const nav = useNavigate(); const [f, setF] = useState({ name: '', email: '', password: '' }); const [busy, setBusy] = useState(false); const [err, setErr] = useState('')
  if (user) return <Navigate to="/app" replace />
  const ok = f.password.length >= 8 && /[A-Za-z]/.test(f.password) && /\d/.test(f.password)
  const go = async (ev: FormEvent) => { ev.preventDefault(); setBusy(true); setErr(''); try { await register(f.name, f.email, f.password); nav('/app', { replace: true }) } catch (x: any) { setErr(x.message) } finally { setBusy(false) } }
  return (
    <AuthFrame title="Create your account" sub="The first registered user becomes the administrator.">
      <form onSubmit={go} className="space-y-4">{err && <div role="alert" className="rounded-xl bg-bad/10 border border-bad/30 text-bad text-sm p-3">{err}</div>}
        <div><label className="label" htmlFor="rn">Full name</label><input id="rn" required minLength={2} maxLength={80} autoComplete="name" className="input" value={f.name} onChange={(x) => setF({ ...f, name: x.target.value })} /></div>
        <div><label className="label" htmlFor="re">Email</label><input id="re" type="email" required autoComplete="email" className="input" value={f.email} onChange={(x) => setF({ ...f, email: x.target.value })} /></div>
        <div><label className="label" htmlFor="rp">Password</label><input id="rp" type="password" required maxLength={128} autoComplete="new-password" className="input" value={f.password} onChange={(x) => setF({ ...f, password: x.target.value })} />
          <p className={`text-xs mt-1.5 ${ok ? 'text-ok' : 'text-muted'}`}>At least 8 characters with letters and numbers.</p></div>
        <button className="btn-primary w-full" disabled={busy || !ok}>{busy && <Spinner />}Create account</button></form>
      <p className="text-sm text-muted text-center mt-5">Already registered? <Link to="/login" className="text-brand font-semibold">Log in</Link></p>
    </AuthFrame>
  )
}
