import { lazy, Suspense, useState, useRef, useEffect, DragEvent } from 'react'
import { Link, useNavigate, useParams } from 'react-router-dom'
import { PieChart, Pie, Cell, ResponsiveContainer, AreaChart, Area, XAxis, YAxis, Tooltip, BarChart, Bar, CartesianGrid } from 'recharts'
import { Mail, ShieldCheck, ShieldAlert, ShieldX, HelpCircle, Flame, Globe2, Link2, FolderSearch, UploadCloud, ClipboardPaste, FileCode2, Play, Search, FileDown, Sparkles, Trash2, Eye, FlaskConical, Download, Send, StickyNote } from 'lucide-react'
import { api, download } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge, ClsBadge, Empty, PageHeader, Skeleton, Spinner, Stat, Table, Tabs, useLoad, useToast, repTone } from '../lib/ui'
import { fmt, short, STATUSES, CLS, SEV_COLOR } from '../lib/utils'
import { RiskGauge, ForensicsView, IocTable, IpCards, EvidencePanel } from '../components/Widgets'

const GeoMap = lazy(() => import('../components/GeoMap').then((module) => ({ default: module.GeoMap })))
const PIE = { SAFE: '#3FA66B', SUSPICIOUS: '#D1980B', MALICIOUS: '#C6473F', INCONCLUSIVE: '#8B93A4' } as Record<string, string>
const tip = { contentStyle: { background: 'rgb(var(--surface))', border: '1px solid rgb(var(--border))', borderRadius: 12, fontSize: 12 } }

export function Dashboard() {
  const { data, error, loading } = useLoad(() => api('/api/dashboard/stats')); const { user } = useAuth(); const nav = useNavigate()
  const [quick, setQuick] = useState(''); const [qb, setQb] = useState(false); const toast = useToast()
  const runQuick = async () => { if (!quick.trim()) return; setQb(true); try { const r = await api('/api/email/analyze', { body: { content: quick } }); nav(`/app/investigations/${r.investigation_id}`) } catch (e: any) { toast('err', e.message) } finally { setQb(false) } }
  if (loading) return <div className="space-y-4"><Skeleton className="h-10 w-72" /><div className="grid grid-cols-2 xl:grid-cols-4 gap-4">{Array.from({ length: 8 }).map((_, i) => <Skeleton key={i} className="h-24" />)}</div><Skeleton className="h-72" /></div>
  if (error || !data) return <Empty title="Could not load dashboard" sub={error} />
  const t = data.totals
  return (
    <div className="space-y-6">
      <PageHeader title={`Welcome, ${user?.name.split(' ')[0]}`} sub="Security operations overview. Every figure is computed from stored investigation records.">
        <Link to="/app/analyze" className="btn-primary"><Mail size={18} />New analysis</Link></PageHeader>
      <div>
        <p className="text-xs font-semibold text-muted mb-2">Verdicts</p>
        <div className="grid grid-cols-2 xl:grid-cols-4 gap-3 sm:gap-4">
          <Stat icon={<ShieldCheck size={20} />} label="Safe" value={t.safe} tone="ok" /><Stat icon={<ShieldAlert size={20} />} label="Suspicious" value={t.suspicious} tone="warn" />
          <Stat icon={<ShieldX size={20} />} label="Malicious" value={t.malicious} tone="bad" /><Stat icon={<Flame size={20} />} label="High-risk threats" value={t.high_risk} tone="bad" />
        </div>
      </div>
      <div>
        <p className="text-xs font-semibold text-muted mb-2">Activity</p>
        <div className="grid grid-cols-2 xl:grid-cols-4 gap-3 sm:gap-4">
          <Stat icon={<Mail size={20} />} label="Emails analysed" value={t.analysed} /><Stat icon={<FolderSearch size={20} />} label="Investigations" value={t.investigations} />
          <Stat icon={<Globe2 size={20} />} label="Suspicious IPs (verified)" value={t.suspicious_ips} tone="accent" /><Stat icon={<Link2 size={20} />} label="Malicious URLs (verified)" value={t.malicious_urls} tone="cyan" />
        </div>
      </div>
      <div className="grid lg:grid-cols-3 gap-4">
        <div className="card card-pad lg:col-span-2"><h3 className="font-bold mb-4">Investigation activity · last 14 days</h3>
          <div className="h-64"><ResponsiveContainer><AreaChart data={data.timeline}><defs><linearGradient id="ar" x1="0" y1="0" x2="0" y2="1"><stop offset="0" stopColor="#C48A2A" stopOpacity={0.5} /><stop offset="1" stopColor="#C48A2A" stopOpacity={0} /></linearGradient></defs>
            <CartesianGrid stroke="rgb(var(--border))" strokeOpacity={0.4} vertical={false} /><XAxis dataKey="date" tickFormatter={(d) => d.slice(5)} tick={{ fontSize: 11, fill: 'rgb(var(--muted))' }} /><YAxis allowDecimals={false} width={28} tick={{ fontSize: 11, fill: 'rgb(var(--muted))' }} /><Tooltip {...tip} />
            <Area type="monotone" dataKey="investigations" stroke="#C48A2A" strokeWidth={2.5} fill="url(#ar)" /></AreaChart></ResponsiveContainer></div></div>
        <div className="card card-pad"><h3 className="font-bold mb-2">Threat distribution</h3>
          {t.analysed === 0 ? <Empty title="No data yet" /> : <div className="h-56"><ResponsiveContainer><PieChart><Pie data={data.distribution.filter((d: any) => d.value)} dataKey="value" nameKey="name" innerRadius={52} outerRadius={80} paddingAngle={3} stroke="none">{data.distribution.filter((d: any) => d.value).map((d: any) => <Cell key={d.name} fill={PIE[d.name]} />)}</Pie><Tooltip {...tip} /></PieChart></ResponsiveContainer></div>}
          <div className="flex flex-wrap justify-center gap-x-4 gap-y-1">{data.distribution.map((d: any) => <span key={d.name} className="text-xs text-muted flex items-center gap-1.5"><i className="h-2.5 w-2.5 rounded-full" style={{ background: PIE[d.name] }} />{d.name.toLowerCase()} {d.value}</span>)}</div></div>
      </div>
      <div className="grid lg:grid-cols-3 gap-4">
        <div className="card card-pad"><h3 className="font-bold mb-4">Threat severity</h3><div className="h-52"><ResponsiveContainer><BarChart data={data.severity}><XAxis dataKey="name" tick={{ fontSize: 10, fill: 'rgb(var(--muted))' }} /><YAxis allowDecimals={false} width={24} tick={{ fontSize: 11, fill: 'rgb(var(--muted))' }} /><Tooltip {...tip} cursor={{ fill: 'rgb(var(--surface2))' }} />
          <Bar dataKey="value" radius={[6, 6, 0, 0]}>{data.severity.map((s: any) => <Cell key={s.name} fill={SEV_COLOR[s.name]} />)}</Bar></BarChart></ResponsiveContainer></div></div>
        <div className="card card-pad lg:col-span-2"><h3 className="font-bold mb-3">Recent security alerts</h3>
          {data.recent_alerts.length === 0 ? <Empty title="No alerts" sub="Suspicious and malicious emails appear here." /> : <div className="space-y-2">{data.recent_alerts.map((a: any) => (
            <Link key={a.investigation_id} to={`/app/investigations/${a.investigation_id}`} className="flex items-center gap-3 p-3 rounded-xl hover:bg-surface2/70 transition"><div className={`h-2.5 w-2.5 rounded-full ${a.detection.classification === 'MALICIOUS' ? 'bg-bad' : 'bg-warn'}`} />
              <div className="min-w-0 flex-1"><p className="text-sm font-semibold truncate">{a.email.subject || '(no subject)'}</p><p className="text-xs text-muted truncate">{a.email.from} · {fmt(a.created_at)}</p></div><Badge tone={CLS[a.detection.classification].c}>{a.detection.risk_score}</Badge></Link>))}</div>}</div>
      </div>
      <div className="grid lg:grid-cols-2 gap-4">
        <div className="card card-pad"><h3 className="font-bold mb-3">Quick email analysis</h3><textarea className="input !py-3 font-mono text-xs" rows={5} aria-label="Raw email source or message text" placeholder="Paste raw email source or message text…" value={quick} onChange={(e) => setQuick(e.target.value)} />
          <button className="btn-primary mt-3 w-full sm:w-auto" onClick={runQuick} disabled={qb || quick.trim().length < 5}>{qb ? <Spinner /> : <Play size={16} />}Analyse</button></div>
        <div className="card card-pad"><h3 className="font-bold mb-3">Latest threat intelligence findings</h3>
          {data.latest_intel.length === 0 ? <Empty title="No verified findings" sub="Configure API keys in .env to enable reputation lookups." /> : <div className="space-y-2">{data.latest_intel.map((x: any, i: number) => <div key={i} className="flex items-center gap-3 text-sm"><Badge tone={repTone(x.reputation)}>{x.reputation}</Badge><span className="font-mono text-xs truncate flex-1">{short(x.value, 44)}</span><span className="text-xs text-muted shrink-0">{x.source}</span></div>)}</div>}</div>
      </div>
      <div className="card card-pad"><div className="flex justify-between items-center mb-3"><h3 className="font-bold">Recent investigations</h3><Link to="/app/history" className="text-sm text-brand font-semibold">View all</Link></div>
        {data.recent_investigations.length === 0 ? <Empty title="No investigations yet" action={<Link className="btn-primary" to="/app/analyze">Analyse your first email</Link>} /> : <InvTable items={data.recent_investigations} />}</div>
    </div>
  )
}

export function InvTable({ items }: { items: any[] }) {
  return (
    <Table><thead><tr><th className="th">ID</th><th className="th">Subject / sender</th><th className="th">Verdict</th><th className="th">Risk</th><th className="th">Status</th><th className="th">Date</th></tr></thead>
      <tbody>{items.map((i) => (<tr key={i.investigation_id} className="hover:bg-surface2/50">
        <td className="td"><Link to={`/app/investigations/${i.investigation_id}`} className="text-brand font-mono text-xs font-semibold">{i.investigation_id}</Link></td>
        <td className="td max-w-[280px]"><p className="font-medium truncate">{i.email.subject || '(no subject)'}</p><p className="text-xs text-muted truncate">{i.email.from}</p></td>
        <td className="td"><ClsBadge v={i.detection.classification} /></td><td className="td font-bold">{i.detection.risk_score}</td><td className="td text-xs">{i.status}</td><td className="td text-xs text-muted whitespace-nowrap">{fmt(i.created_at)}</td></tr>))}</tbody></Table>
  )
}

export function Analyzer() {
  const [mode, setMode] = useState('upload'); const [text, setText] = useState(''); const [file, setFile] = useState<File | null>(null); const [lookups, setLookups] = useState(true)
  const [busy, setBusy] = useState(false); const [drag, setDrag] = useState(false); const [step, setStep] = useState(0); const nav = useNavigate(); const toast = useToast(); const inp = useRef<HTMLInputElement>(null)
  const { data: samples } = useLoad(() => api('/api/email/samples'))
  const STEPS = ['Parsing email', 'Phishing & spoofing rules', 'Header forensics', 'Threat-intel lookups', 'Geolocation', 'Hashing evidence']
  useEffect(() => { if (!busy) return setStep(0); const t = setInterval(() => setStep((s) => Math.min(s + 1, STEPS.length - 1)), 1100); return () => clearInterval(t) }, [busy]) // eslint-disable-line
  const q = `?lookups=${lookups}`
  const run = async (fn: () => Promise<any>) => { setBusy(true); try { const r = await fn(); toast('ok', `Investigation ${r.investigation_id} created`); nav(`/app/investigations/${r.investigation_id}`) } catch (e: any) { toast('err', e.message) } finally { setBusy(false) } }
  const submit = () => run(() => {
    if (mode === 'upload') { const fd = new FormData(); fd.append('file', file!); return api('/api/email/upload' + q, { form: fd }) }
    return api(mode === 'paste' ? '/api/email/analyze' + q : '/api/email/header-analysis' + q, { body: mode === 'paste' ? { content: text } : { headers: text } })
  })
  const onDrop = (e: DragEvent) => { e.preventDefault(); setDrag(false); const f = e.dataTransfer.files[0]; if (f) setFile(f) }
  const ready = mode === 'upload' ? !!file : text.trim().length > 4
  return (
    <div className="max-w-4xl mx-auto">
      <PageHeader title="Email Analyzer" sub="Submit an email by any method. Original content is hashed and preserved as evidence; nothing is executed or opened." />
      <div className="card card-pad">
        <Tabs value={mode} onChange={setMode} tabs={[{ id: 'upload', label: 'Upload .eml / .mbox', icon: <UploadCloud size={16} /> }, { id: 'paste', label: 'Paste content', icon: <ClipboardPaste size={16} /> }, { id: 'headers', label: 'Headers only', icon: <FileCode2 size={16} /> }]} />
        {mode === 'upload' ? (
          <label htmlFor="email-file" onDragOver={(e) => { e.preventDefault(); setDrag(true) }} onDragLeave={() => setDrag(false)} onDrop={onDrop}
            className={`block cursor-pointer rounded-2xl border-2 border-dashed p-8 sm:p-12 text-center transition focus-within:ring-2 focus-within:ring-brand/60 ${drag ? 'border-brand bg-brand/10' : 'border-line hover:border-brand/60 hover:bg-surface2/40'}`}>
            <UploadCloud className="mx-auto text-brand mb-3" size={40} />{file ? <><p className="font-semibold">{file.name}</p><p className="text-xs text-muted">{(file.size / 1024).toFixed(1)} KB · click to change</p></> : <><p className="font-semibold">Drop an .eml / .mbox file or tap to browse</p><p className="text-xs text-muted mt-1">Max 10 MB · parsed safely, never executed</p></>}
            <input id="email-file" ref={inp} type="file" accept=".eml,.mbox,.txt,message/rfc822" className="sr-only" aria-label="Choose an email file to analyze" onChange={(e) => setFile(e.target.files?.[0] || null)} /></label>
        ) : <textarea className="input !py-3 font-mono text-xs" rows={12} maxLength={mode === 'paste' ? 2_000_000 : 500_000} aria-label={mode === 'paste' ? 'Email content' : 'Email headers'} placeholder={mode === 'paste' ? 'Paste the full raw email (with headers) or just the message text…' : 'Paste the full email headers (Received, Authentication-Results, From, …)'} value={text} onChange={(e) => setText(e.target.value)} />}
        <div className="flex flex-col sm:flex-row sm:items-center justify-between gap-4 mt-5">
          <label className="flex items-start gap-3 text-sm cursor-pointer"><input type="checkbox" className="mt-1 h-4 w-4 accent-brand" checked={lookups} onChange={(e) => setLookups(e.target.checked)} /><span><b>Run external threat-intelligence lookups</b><span className="block text-xs text-muted">Sends URLs, domains, IPs and hashes (never file contents) to configured services.</span></span></label>
          <button className="btn-primary !min-h-[50px] sm:min-w-44" disabled={!ready || busy} onClick={submit}>{busy ? <Spinner /> : <Play size={18} />}Analyse email</button></div>
        {busy && <div className="mt-5 rounded-xl bg-surface2/60 p-4 border border-line"><ul className="grid sm:grid-cols-2 gap-2">{STEPS.map((s, i) => <li key={s} className={`flex items-center gap-2 text-sm ${i <= step ? 'text-ink' : 'text-muted/60'}`}>{i < step ? <ShieldCheck size={16} className="text-ok" /> : i === step ? <Spinner size={16} /> : <span className="h-4 w-4 rounded-full border border-line" />}{s}</li>)}</ul></div>}
      </div>
      <div className="mt-6 pt-5 border-t border-line border-dashed"><div className="flex items-center gap-2 mb-1 text-muted"><FlaskConical size={16} /><h3 className="font-semibold text-sm">Prefer to try it first? Use a safe demonstration email</h3></div><p className="text-xs text-muted mb-3">Harmless, pre-built samples — no upload needed.</p>
        <div className="flex flex-wrap gap-2">{(samples || []).map((s: any) => <button key={s.name} disabled={busy} className="btn-ghost !min-h-[38px] !py-1.5 !px-3 text-xs" onClick={() => run(() => api(`/api/email/samples/${s.name}${q}`, { method: 'POST' }))}>{s.label}</button>)}</div></div>
    </div>
  )
}

export function History() {
  const [f, setF] = useState({ q: '', severity: '', status: '', classification: '', date_from: '', date_to: '' }); const [page, setPage] = useState(1)
  const qs = new URLSearchParams({ ...Object.fromEntries(Object.entries(f).filter(([, v]) => v)), page: String(page), limit: '15' }).toString()
  const { data, loading, error } = useLoad(() => api('/api/investigations?' + qs), [qs])
  const set = (k: string, v: string) => { setF({ ...f, [k]: v }); setPage(1) }
  const set2 = (next: typeof f) => { setF(next); setPage(1) }
  return (
    <div>
      <PageHeader title="Investigation History" sub="Search, filter and manage all investigations."><Link to="/app/analyze" className="btn-primary">New analysis</Link></PageHeader>
      <div className="card card-pad mb-4">
        <div className="flex items-center justify-between mb-3"><h3 className="font-bold text-sm">Filters</h3>
          {(f.q || f.severity || f.status || f.classification || f.date_from || f.date_to) && <button className="text-xs font-semibold text-brand" onClick={() => set2({ q: '', severity: '', status: '', classification: '', date_from: '', date_to: '' })}>Clear filters</button>}</div>
        <div className="grid gap-3 sm:grid-cols-2 lg:grid-cols-7">
          <div className="lg:col-span-2"><label className="label" htmlFor="f-q">Search</label><div className="relative"><Search size={16} className="absolute left-3.5 top-3.5 text-muted" /><input id="f-q" className="input !pl-10" maxLength={80} placeholder="ID, subject, sender" value={f.q} onChange={(e) => set('q', e.target.value)} /></div></div>
          <div><label className="label" htmlFor="f-sev">Severity</label><select id="f-sev" className="input" value={f.severity} onChange={(e) => set('severity', e.target.value)}><option value="">Any severity</option>{['CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'INFO'].map((s) => <option key={s}>{s}</option>)}</select></div>
          <div><label className="label" htmlFor="f-st">Status</label><select id="f-st" className="input" value={f.status} onChange={(e) => set('status', e.target.value)}><option value="">Any status</option>{STATUSES.map((s) => <option key={s}>{s}</option>)}</select></div>
          <div><label className="label" htmlFor="f-classification">Classification</label><select id="f-classification" className="input" value={f.classification} onChange={(e) => set('classification', e.target.value)}><option value="">Any classification</option>{['MALICIOUS', 'SUSPICIOUS', 'SAFE', 'INCONCLUSIVE'].map((value) => <option key={value} value={value}>{value[0] + value.slice(1).toLowerCase()}</option>)}</select></div>
          <div><label className="label" htmlFor="f-from">From date</label><input id="f-from" type="date" className="input" value={f.date_from} onChange={(e) => set('date_from', e.target.value)} /></div>
          <div><label className="label" htmlFor="f-to">To date</label><input id="f-to" type="date" className="input" value={f.date_to} onChange={(e) => set('date_to', e.target.value)} /></div>
        </div></div>
      <div className="card card-pad">{loading ? <Skeleton className="h-64" /> : error ? <Empty title="Error" sub={error} /> : !data?.items.length ? <Empty title="No investigations found" sub="Try adjusting the filters." /> : <>
        <InvTable items={data.items} /><div className="flex items-center justify-between mt-4 text-sm"><span className="text-muted">{data.total} total</span>
          <div className="flex gap-2"><button className="btn-ghost" disabled={page <= 1} onClick={() => setPage(page - 1)}>Previous</button><button className="btn-ghost" disabled={page * data.limit >= data.total} onClick={() => setPage(page + 1)}>Next</button></div></div></>}</div>
    </div>
  )
}

export function Details() {
  const { id = '' } = useParams(); const nav = useNavigate(); const toast = useToast(); const { user } = useAuth()
  const { data: inv, loading, error, reload, setData } = useLoad(() => api(`/api/investigations/${id}`), [id])
  const [tab, setTab] = useState('overview'); const [note, setNote] = useState(''); const [busy, setBusy] = useState(''); const [selectedGeoIp, setSelectedGeoIp] = useState('')
  if (loading) return <div className="space-y-4"><Skeleton className="h-40" /><Skeleton className="h-72" /></div>
  if (error || !inv) return <Empty title="Investigation not found" sub={error} action={<Link to="/app/history" className="btn-ghost">Back to history</Link>} />
  const d = inv.detection, e = inv.email
  const act = async (k: string, fn: () => Promise<any>, ok: string) => { setBusy(k); try { await fn(); toast('ok', ok) } catch (x: any) { toast('err', x.message) } finally { setBusy('') } }
  const setStatus = (s: string) => act('st', async () => { await api(`/api/investigations/${id}/status`, { method: 'PATCH', body: { status: s } }); setData({ ...inv, status: s }) }, 'Status updated')
  const addNote = () => act('note', async () => { const n = await api(`/api/investigations/${id}/notes`, { body: { text: note } }); setData({ ...inv, notes: [...inv.notes, n] }); setNote('') }, 'Note added')
  const del = () => { if (confirm('Archive this investigation? The evidence ledger is retained.')) act('del', async () => { await api(`/api/investigations/${id}`, { method: 'DELETE' }); nav('/app/history') }, 'Investigation archived') }
  return (
    <div>
      <div className="card card-pad hero-bg mb-5"><div className="flex flex-col md:flex-row gap-6 md:items-center">
        <div className="mx-auto md:mx-0 shrink-0"><RiskGauge score={d.risk_score} cls={d.classification} /></div>
        <div className="min-w-0 flex-1"><div className="flex flex-wrap items-center gap-2 mb-2"><ClsBadge v={d.classification} /><Badge tone="brand">{d.severity}</Badge><Badge tone="accent">{d.category}</Badge></div>
          <h1 className="text-xl sm:text-2xl font-extrabold break-words">{e.subject || '(no subject)'}</h1><p className="text-sm text-muted break-all mt-1">{e.from || 'Sender unavailable'} · <span className="font-mono">{inv.investigation_id}</span></p>
          <p className="text-sm mt-3 max-w-2xl">{d.classification_note}</p>
          <div className="flex flex-wrap gap-2 mt-4">
            <select className="input !w-auto" value={inv.status} onChange={(x) => setStatus(x.target.value)} aria-label="Status">{STATUSES.map((s) => <option key={s}>{s}</option>)}</select>
            <button className="btn-primary" disabled={!!busy} onClick={() => act('pdf', () => download(`/api/reports/${id}/pdf`, `ThreatIntel-${id}.pdf`), 'Report downloaded')}>{busy === 'pdf' ? <Spinner /> : <FileDown size={18} />}PDF report</button>
            <button className="btn-ghost" disabled={!!busy} onClick={() => act('ai', async () => { const r = await api('/api/ai/investigate', { body: { investigation_id: id, question: '' } }); setData({ ...inv, ai_summary: r }); setTab('ai') }, 'AI summary generated')}>{busy === 'ai' ? <Spinner /> : <Sparkles size={18} />}AI summary</button>
            {(user?.role === 'admin' || inv.user_id === user?.id) && <button className="btn-danger" onClick={del}><Trash2 size={16} /></button>}</div></div></div></div>
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'overview', label: 'Overview' }, { id: 'forensics', label: 'Forensics' }, { id: 'iocs', label: `Indicators (${inv.indicators.length})` }, { id: 'geo', label: 'Geolocation' }, { id: 'evidence', label: 'Evidence' }, { id: 'ai', label: 'AI summary' }, { id: 'notes', label: `Notes (${inv.notes.length})` }]} />
      {tab === 'overview' && <div className="grid lg:grid-cols-2 gap-4">
        <div className="card card-pad lg:col-span-2"><h3 className="font-bold mb-3">Why this verdict <span className="text-xs text-muted font-normal">(rule score {d.rule_score} + verified intel {d.intel_adjustment})</span></h3>
          {d.findings.length === 0 ? <p className="text-sm text-muted">No detection rules were triggered. {d.classification === 'INCONCLUSIVE' && 'Evidence is insufficient to call the email safe.'}</p> : <div className="space-y-2.5">{d.findings.map((f: any, i: number) => (
            <div key={i} className="rounded-xl border border-line p-3.5"><div className="flex items-center justify-between gap-2"><p className="font-semibold text-sm">{f.title}</p><Badge tone={f.severity === 'high' ? 'bad' : f.severity === 'medium' ? 'warn' : 'muted'}>+{f.weight}</Badge></div>
              <ul className="mt-1.5 text-xs text-muted space-y-0.5 break-words">{f.evidence.map((x: string, j: number) => <li key={j}>• {x}</li>)}</ul></div>))}</div>}</div>
        <div className="card card-pad"><h3 className="font-bold mb-3">Recommended actions</h3><ol className="space-y-2 text-sm list-decimal pl-5">{d.recommendations.map((r: string, i: number) => <li key={i}>{r}</li>)}</ol></div>
        <div className="card card-pad"><h3 className="font-bold mb-3">Email metadata</h3><dl className="text-sm space-y-2">{[['Sender', e.from], ['Reply-To', e.reply_to.address], ['Return-Path', e.return_path.address], ['To', e.to.join(', ')], ['Date', e.date], ['Message-ID', e.message_id], ['Analyst', inv.analyst.name], ['Created', fmt(inv.created_at)]].map(([k, v]) => <div key={k} className="grid grid-cols-[96px_1fr] gap-2"><dt className="text-muted">{k}</dt><dd className="break-all">{v || '—'}</dd></div>)}</dl></div>
        {e.attachments.length > 0 && <div className="card card-pad lg:col-span-2"><h3 className="font-bold mb-3">Attachments</h3><Table><thead><tr><th className="th">File</th><th className="th">Type</th><th className="th">Flags</th><th className="th">SHA-256</th></tr></thead><tbody>{e.attachments.map((a: any, i: number) => <tr key={i}><td className="td">{a.filename}</td><td className="td text-xs">{a.detected_mime || a.declared_mime}</td><td className="td">{a.flags.length ? a.flags.map((f: string) => <Badge key={f} tone="bad">{f.replace(/_/g, ' ')}</Badge>) : <Badge tone="ok">none</Badge>}</td><td className="td font-mono text-[10px] break-all max-w-[260px]">{a.sha256}</td></tr>)}</tbody></Table></div>}
        <div className="card card-pad lg:col-span-2"><h3 className="font-bold mb-3 flex items-center gap-2"><Eye size={18} />Message body excerpt <span className="text-xs text-muted font-normal">(untrusted text — displayed as plain text only)</span></h3><pre className="text-xs whitespace-pre-wrap break-words bg-bg/60 border border-line rounded-xl p-4 max-h-72 overflow-auto font-mono">{e.body_excerpt || '(empty)'}</pre></div></div>}
      {tab === 'forensics' && <ForensicsView inv={inv} />}
      {tab === 'iocs' && <IocTable items={inv.indicators} />}
      {tab === 'geo' && <div className="space-y-4"><Suspense fallback={<Skeleton className="h-[340px]" />}><GeoMap points={inv.geo} focusPoint={inv.geo.find((point: any) => point.ip === selectedGeoIp)} height={340} /></Suspense><IpCards points={inv.geo.map((point: any) => ({ ...point, analysis_at: inv.created_at }))} onSelectIp={(point) => setSelectedGeoIp(point.ip)} /></div>}
      {tab === 'evidence' && <EvidencePanel id={id} />}
      {tab === 'ai' && <div className="card card-pad">{inv.ai_summary ? <><div className="flex items-center gap-2 mb-3"><Sparkles className="text-accent" size={18} /><h3 className="font-bold">AI-generated summary</h3><Badge tone="accent">{inv.ai_summary.source}</Badge></div><div className="text-sm whitespace-pre-wrap leading-relaxed">{inv.ai_summary.answer}</div><p className="text-xs text-muted mt-4 border-t border-line pt-3">{inv.ai_summary.disclaimer}</p></> : <Empty title="No AI summary yet" sub="Generate one — it is stored with the investigation and included in the PDF." />}</div>}
      {tab === 'notes' && <div className="space-y-4">      <div className="card card-pad"><label className="label" htmlFor="note">Add analyst note</label><textarea id="note" className="input !py-3" rows={3} maxLength={2000} value={note} onChange={(x) => setNote(x.target.value)} /><button className="btn-primary mt-3" disabled={!note.trim() || busy === 'note'} onClick={addNote}><Send size={16} />Add note</button></div>
        {inv.notes.length === 0 ? <Empty title="No notes yet" /> : inv.notes.slice().reverse().map((n: any) => <div key={n.id} className="card card-pad !py-3.5"><div className="flex items-center gap-2 text-xs text-muted mb-1"><StickyNote size={14} />{n.author} · {fmt(n.timestamp)}</div><p className="text-sm whitespace-pre-wrap">{n.text}</p></div>)}</div>}
    </div>
  )
}
