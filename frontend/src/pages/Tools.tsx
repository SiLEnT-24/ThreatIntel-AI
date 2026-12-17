import { Component, Fragment, lazy, Suspense, useState, useEffect, useRef, useMemo, FormEvent, ReactNode } from 'react'
import { Link } from 'react-router-dom'
import { Search, Bot, Send, Paperclip, UploadCloud, FileDown, Sun, Moon, KeyRound, Sparkles, ShieldCheck, Info } from 'lucide-react'
import { api, download, setToken } from '../lib/api'
import { useAuth } from '../lib/auth'
import { Badge, ClsBadge, Empty, PageHeader, Skeleton, Spinner, Table, Tabs, useLoad, useToast, repTone } from '../lib/ui'
import { fmt } from '../lib/utils'
import { ForensicsView, IocTable, IpCards, EvidencePanel, InvestigationPicker, RiskGauge } from '../components/Widgets'
import { useTheme } from '../components/Shell'

const GeoMap = lazy(() => import('../components/GeoMap').then((module) => ({ default: module.GeoMap })))

function WithInvestigation({ title, sub, children }: { title: string; sub: string; children: (inv: any) => any }) {
  const [id, setId] = useState(''); const { data, loading } = useLoad(() => (id ? api(`/api/investigations/${id}`) : Promise.resolve(null)), [id])
  return (
    <div><PageHeader title={title} sub={sub}><InvestigationPicker value={id} onChange={setId} /></PageHeader>
      {!id ? <div className="card"><Empty title="No investigation selected" sub="Analyse an email first." action={<Link to="/app/analyze" className="btn-primary">Analyse an email</Link>} /></div> : loading || !data ? <Skeleton className="h-80" /> : children(data)}</div>
  )
}

export const Forensics = () => <WithInvestigation title="Email Forensics" sub="Delivery path, authentication results, header anomalies and timeline.">{(inv) => <ForensicsView inv={inv} />}</WithInvestigation>

type NftOpenSeaMetadata = {
  floorPrice?: number | null
  collectionName?: string | null
  safelistRequestStatus?: string | null
  imageUrl?: string | null
  description?: string | null
  externalUrl?: string | null
  twitterUsername?: string | null
  discordUrl?: string | null
  bannerImageUrl?: string | null
  lastIngestedAt?: string | null
}

type NftContractMetadata = {
  address?: string | null
  name?: string | null
  symbol?: string | null
  totalSupply?: string | null
  tokenType?: string | null
  contractDeployer?: string | null
  deployedBlockNumber?: number | null
  openseaMetadata?: NftOpenSeaMetadata | null
}

function NftContractLookup() {
  const [address, setAddress] = useState('')
  const [metadata, setMetadata] = useState<NftContractMetadata | null>(null)
  const [busy, setBusy] = useState(false)
  const toast = useToast()

  const lookup = async (e: FormEvent) => {
    e.preventDefault()
    setMetadata(null)
    setBusy(true)
    try {
      const path = `/api/threat/nft-contract-metadata?contract_address=${encodeURIComponent(address.trim())}`
      setMetadata(await api<NftContractMetadata>(path))
    } catch (error: any) {
      toast('err', error.message)
    } finally {
      setBusy(false)
    }
  }

  const marketplace = metadata?.openseaMetadata
  const fields: [string, string | number | null | undefined][] = metadata ? [
    ['Contract address', metadata.address || address],
    ['Token name', metadata.name],
    ['Symbol', metadata.symbol],
    ['Token standard', metadata.tokenType],
    ['Total supply', metadata.totalSupply],
    ['Contract deployer', metadata.contractDeployer],
    ['Deployed block', metadata.deployedBlockNumber],
    ['Collection name', marketplace?.collectionName],
    ['Floor price', marketplace?.floorPrice],
    ['Safelist status', marketplace?.safelistRequestStatus],
    ['Image URL', marketplace?.imageUrl],
    ['Banner image URL', marketplace?.bannerImageUrl],
    ['External URL', marketplace?.externalUrl],
    ['Twitter username', marketplace?.twitterUsername],
    ['Discord URL', marketplace?.discordUrl],
    ['Last ingested', marketplace?.lastIngestedAt],
  ] : []

  return (
    <div className="grid lg:grid-cols-[420px_1fr] gap-4 items-start">
      <form onSubmit={lookup} className="card card-pad space-y-4">
        <div>
          <label className="label" htmlFor="nft-contract-address">Ethereum contract address</label>
          <input id="nft-contract-address" className="input font-mono text-xs" placeholder="0x..." value={address} onChange={(e) => setAddress(e.target.value)} minLength={42} maxLength={42} pattern="0x[a-fA-F0-9]{40}" autoComplete="off" spellCheck={false} required />
        </div>
        <button className="btn-primary w-full" disabled={busy}>{busy ? <Spinner /> : <Search size={18} />}Get contract metadata</button>
        <p className="text-xs text-muted">Ethereum mainnet collection metadata from Alchemy. This lookup does not assess contract security.</p>
      </form>
      <div className="card card-pad min-h-40">
        {!metadata ? <Empty title="Contract metadata appears here" /> : <div className="space-y-4">
          <div>
            <h2 className="text-lg font-bold">{marketplace?.collectionName || metadata.name || 'NFT contract'}</h2>
            {marketplace?.description && <p className="text-sm text-muted mt-1 whitespace-pre-wrap">{marketplace.description}</p>}
          </div>
          <dl className="grid sm:grid-cols-2 gap-3">
            {fields.filter(([, value]) => value !== undefined && value !== null && value !== '').map(([label, value]) => (
              <div key={label} className="min-w-0 rounded-lg border border-line p-3">
                <dt className="text-xs text-muted">{label}</dt>
                <dd className="text-sm mt-1 break-all">{value}</dd>
              </div>
            ))}
          </dl>
        </div>}
      </div>
    </div>
  )
}

export function Intel() {
  const [type, setType] = useState('url'); const [val, setVal] = useState(''); const [busy, setBusy] = useState(false); const [res, setRes] = useState<any>(null); const toast = useToast()
  const [tab, setTab] = useState('lookup'); const [id, setId] = useState(''); const { data: inv } = useLoad(() => (id ? api(`/api/investigations/${id}`) : Promise.resolve(null)), [id])
  const go = async (e: FormEvent) => { e.preventDefault(); setBusy(true); setRes(null); try { setRes(await api(`/api/threat/${type}-check`, { body: { value: val } })) } catch (x: any) { toast('err', x.message) } finally { setBusy(false) } }
  return (
    <div><PageHeader title="Threat Intelligence" sub="Check indicators against VirusTotal, AbuseIPDB and Google Safe Browsing. Unavailable sources are labelled — never guessed." />
      <Tabs value={tab} onChange={setTab} tabs={[{ id: 'lookup', label: 'Indicator lookup' }, { id: 'nft', label: 'NFT contract' }, { id: 'case', label: 'Investigation IOCs' }]} />
      {tab === 'lookup' ? <div className="grid lg:grid-cols-[420px_1fr] gap-4 items-start">
        <form onSubmit={go} className="card card-pad space-y-4"><fieldset><legend className="label">Indicator type</legend><div className="grid grid-cols-4 gap-1.5">{['url', 'domain', 'ip', 'hash'].map((t) => <button type="button" key={t} aria-pressed={type === t} onClick={() => { setType(t); setVal(''); setRes(null) }} className={`min-h-[44px] rounded-xl text-sm font-semibold capitalize border ${type === t ? 'bg-brand text-white border-brand' : 'border-line text-muted'}`}>{t}</button>)}</div></fieldset>
          <div><label className="label" htmlFor="iv">Value</label><input id="iv" required className="input font-mono text-xs" placeholder={{ url: 'https://example.com/login', domain: 'example.com', ip: '8.8.8.8', hash: 'SHA-256 / SHA-1 / MD5' }[type]} value={val} onChange={(e) => { setVal(e.target.value); setRes(null) }} /></div>
          <button className="btn-primary w-full" disabled={busy}>{busy ? <Spinner /> : <Search size={18} />}Check indicator</button><p className="text-xs text-muted">URLs are only submitted to reputation services — never visited by this platform.</p></form>
        <div className="card card-pad min-h-40">{!res ? <Empty title="Results appear here" /> : <div className="space-y-4">
          <div><p className="text-xs text-muted">Indicator</p><p className="font-mono text-sm break-all">{res.indicator}</p>{res.classification && <Badge tone="brand">{res.classification} IP</Badge>}</div>
          {res.message && <p className="text-sm rounded-xl bg-warn/10 border border-warn/30 p-3">{res.message}</p>}
          {res.results.map((r: any, i: number) => <div key={i} className="rounded-xl border border-line p-4"><div className="flex justify-between gap-2 mb-1"><b>{r.source}</b>{r.status === 'ok' ? <Badge tone={repTone(r.reputation)}>{r.reputation}</Badge> : <Badge tone="warn">{r.status.replace('_', ' ')}</Badge>}</div>
            <p className="text-sm text-muted">{r.details?.summary || r.message}</p>{r.details?.flagging_engines?.length > 0 && <p className="text-xs mt-1">Engines: {r.details.flagging_engines.join(', ')}</p>}<p className="text-[11px] text-muted mt-2">Checked {fmt(r.checked_at)}{r.details?.cached && ' · cached'}</p></div>)}
          {res.geo && res.geo.status === 'ok' && <div className="rounded-xl border border-line p-4 text-sm"><b>Approximate location:</b> {[res.geo.city, res.geo.region, res.geo.country].filter(Boolean).join(', ')} · {res.geo.isp}<p className="text-[11px] text-muted mt-1">{res.geo.note}</p></div>}</div>}</div></div>
        : tab === 'case' ? <div className="space-y-4"><InvestigationPicker value={id} onChange={setId} />{inv ? <IocTable items={inv.indicators} /> : <Skeleton className="h-60" />}</div>
          : <NftContractLookup />}
    </div>
  )
}

export function Geo() {
  const { data, loading, error, reload } = useLoad(() => api('/api/geo/overview')); const [ip, setIp] = useState(''); const [lookupResults, setLookupResults] = useState<any[]>([]); const [selectedIp, setSelectedIp] = useState(''); const toast = useToast(); const [busy, setBusy] = useState(false)
  const mapRef = useRef<HTMLDivElement>(null)
  const look = async (e: FormEvent) => {
    e.preventDefault()
    const addresses = Array.from(new Set(ip.split(/[\s,;]+/).filter(Boolean)))
    if (addresses.length > 8) { toast('err', 'Look up up to 8 IP addresses at a time.'); return }
    setBusy(true)
    try {
      const results = await Promise.allSettled(addresses.map((address) => api(`/api/geolocation/${encodeURIComponent(address)}`)))
      const found = results.flatMap((result) => result.status === 'fulfilled' ? [result.value] : [])
      setLookupResults(found)
      const failures = results.flatMap((result) => result.status === 'rejected'
        ? [result.reason instanceof Error ? result.reason.message : String(result.reason)]
        : [])
      if (failures.length) toast('err', failures.join('; '))
    } finally { setBusy(false) }
  }
  const pts = useMemo(() => {
    const byIp = new Map((data?.points || [])
      .filter((point: any) => point.classification === 'public')
      .map((point: any) => [point.ip, point]))
    lookupResults.filter((point) => point.classification === 'public').forEach((point) => byIp.set(point.ip, point))
    return Array.from(byIp.values())
  }, [data?.points, lookupResults])
  const selectIp = (point: any) => {
    setSelectedIp(point.ip)
    mapRef.current?.scrollIntoView({ behavior: 'smooth', block: 'center' })
  }
  const focusPoint = pts.find((point: any) => point.ip === selectedIp)
  return (
    <div><PageHeader title="IP Geolocation" sub="Approximate locations of IPs found across your investigations. Private and reserved addresses are never geolocated." />
      <div className="card card-pad mb-4 flex gap-2 items-start rounded-2xl"><Info size={18} className="text-brand shrink-0 mt-0.5" /><p className="text-sm text-muted">Geolocation reflects where a public IP address is registered or routed. Private/reserved IPs remain visible in the results below, marked location unavailable; they are never sent to external geolocation services or plotted.</p></div>
      <div ref={mapRef} className="relative overflow-hidden rounded-lg">
        <Suspense fallback={<Skeleton className="h-[420px]" />}><GeoMap points={pts} focusPoint={focusPoint} height={420} /></Suspense>
        {loading && <div className="absolute right-3 top-3 z-[500] rounded-full border border-line bg-surface/90 px-3 py-1.5 text-xs text-muted shadow" role="status">Loading IP locations…</div>}
      </div>
      {error && <div className="card card-pad mt-4 flex flex-wrap items-center justify-between gap-3 text-sm text-bad" role="alert"><span>Could not load saved IP locations: {error}</span><button className="btn-ghost" onClick={() => void reload()}>Retry</button></div>}
      {!loading && !error && data && <div className="mt-5"><IpCards points={data.points} onSelectIp={selectIp} /></div>}
      <form onSubmit={look} className="card card-pad mt-5"><h3 className="font-bold mb-3">Look up multiple IPs</h3><label className="label" htmlFor="geo-ips">IP addresses (up to 8)</label><div className="flex flex-col sm:flex-row gap-2"><input id="geo-ips" className="input font-mono" maxLength={512} placeholder="Separate addresses with commas or spaces" value={ip} onChange={(e) => setIp(e.target.value)} required /><button className="btn-primary" disabled={busy}>{busy ? <Spinner /> : <Search size={18} />}Locate</button></div>
        {lookupResults.length > 0 && <div className="mt-4"><IpCards points={lookupResults} onSelectIp={selectIp} /></div>}</form>
    </div>
  )
}

type AssistantMessage =
  | { role: 'user'; text: string }
  | { role: 'assistant'; answer: string }
  | { role: 'error'; answer: string }

class AssistantErrorBoundary extends Component<{ children: ReactNode }, { hasError: boolean; error: string; retryKey: number }> {
  state = { hasError: false, error: '', retryKey: 0 }

  static getDerivedStateFromError(error: Error) {
    return { hasError: true, error: error.message }
  }

  componentDidCatch(error: Error) {
    console.error('Assistant failed to render', error)
  }

  render() {
    if (this.state.hasError) {
      return <div className="card card-pad" role="alert"><h2 className="font-bold">Assistant could not be displayed</h2><p className="text-sm text-muted mt-1">Share this error message so the cause can be fixed:</p><pre className="mt-3 whitespace-pre-wrap break-words rounded-md border border-line bg-bg/60 p-3 text-xs">{this.state.error || 'Unknown rendering error'}</pre><button className="btn-ghost mt-4" onClick={() => this.setState((state) => ({ hasError: false, error: '', retryKey: state.retryKey + 1 }))}>Try again</button></div>
    }
    return <Fragment key={this.state.retryKey}>{this.props.children}</Fragment>
  }
}

export function Assistant() {
  return <AssistantErrorBoundary><AssistantChat /></AssistantErrorBoundary>
}

function AssistantChat() {
  const [mode, setMode] = useState<'general' | 'investigation'>('general')
  const [id, setId] = useState(''); const { data: inv } = useLoad(() => (id ? api(`/api/investigations/${id}`) : Promise.resolve(null)), [id])
  const [msgs, setMsgs] = useState<AssistantMessage[]>([]); const [q, setQ] = useState(''); const [busy, setBusy] = useState(false); const end = useRef<HTMLDivElement>(null); const toast = useToast()
  useEffect(() => { setMsgs([]) }, [id, mode])
  useEffect(() => { end.current?.scrollIntoView({ behavior: 'smooth' }) }, [msgs, busy])
  const ask = async (text: string) => {
    if ((mode === 'investigation' && !id) || !text.trim()) return
    setMsgs((m) => [...m, { role: 'user', text }]); setQ(''); setBusy(true)
    const controller = new AbortController()
    const timeout = window.setTimeout(() => controller.abort(), 20_000)
    try {
      const r = mode === 'investigation'
        ? await api<unknown>('/api/ai/investigate', { body: { investigation_id: id, question: text }, signal: controller.signal })
        : await api<unknown>('/api/ai/chat', { body: { question: text }, signal: controller.signal })
      if (!r || typeof r !== 'object') throw new Error('The assistant returned an invalid response.')
      const response = r as Record<string, unknown>
      if (typeof response.answer !== 'string') throw new Error('The assistant returned an invalid response.')
      const message: AssistantMessage = { role: 'assistant', answer: response.answer }
      setMsgs((m) => [...m, message])
    } catch (e) {
      const message = e instanceof Error && e.name === 'AbortError' ? 'The assistant request timed out. Check that the backend is responding and try again.' : e instanceof Error ? e.message : 'Assistant request failed. Please try again.'
      setMsgs((m) => [...m, { role: 'error', answer: message }])
      toast('err', message)
    } finally { window.clearTimeout(timeout); setBusy(false) }
  }
  const PROMPTS = mode === 'investigation'
    ? ['Explain why this email was flagged in simple terms', 'What do SPF, DKIM and DMARC mean?', 'Summarise the evidence and what I should do next', 'Explain these link and IP findings simply', 'What should I do next?']
    : ['Explain phishing in simple terms', 'What do SPF, DKIM and DMARC mean?', 'I got a suspicious email. What should I do?', 'What is a threat intelligence indicator?']
  const hasInvestigation = mode === 'investigation'
  return (
    <div><PageHeader title="AI Assistant" sub="Ask a cybersecurity question in plain language, or get an easy-to-understand explanation of an investigation."><div className="flex flex-col sm:flex-row gap-2">
      <div className="flex gap-2"><button type="button" className={mode === 'general' ? 'btn-primary' : 'btn-ghost'} aria-pressed={mode === 'general'} onClick={() => setMode('general')}>General questions</button><button type="button" className={mode === 'investigation' ? 'btn-primary' : 'btn-ghost'} aria-pressed={mode === 'investigation'} onClick={() => setMode('investigation')}>Investigation Q&amp;A</button></div>
      {hasInvestigation && <InvestigationPicker value={id} onChange={setId} />}
    </div></PageHeader>
      {hasInvestigation && !id ? <div className="card"><Empty title="Select an investigation" sub="Analyse an email first to ask questions about its findings." action={<Link to="/app/analyze" className="btn-primary">Analyse an email</Link>} /></div> : <div className={`grid ${hasInvestigation ? 'lg:grid-cols-[360px_1fr]' : ''} gap-4 items-start`}>
        {hasInvestigation && <div className="card card-pad lg:sticky lg:top-4"><div className="flex items-center gap-2 mb-3"><ShieldCheck size={18} className="text-ok" /><h3 className="font-bold">Verified findings</h3></div>
          {inv ? <><div className="flex justify-center"><RiskGauge score={inv.detection.risk_score} cls={inv.detection.classification} size={150} /></div><div className="text-center mb-3"><ClsBadge v={inv.detection.classification} /></div>
            <ul className="text-xs space-y-1.5 text-muted">{inv.detection.findings.slice(0, 6).map((f: any, i: number) => <li key={i}>• {f.title} <b className="text-ink">+{f.weight}</b></li>)}</ul>
            <p className="text-[11px] text-muted mt-3">SPF {inv.forensics.authentication.spf.result} · DKIM {inv.forensics.authentication.dkim.result} · DMARC {inv.forensics.authentication.dmarc.result}</p></> : <Skeleton className="h-60" />}</div>}
        <div className="card flex flex-col min-h-[520px]"><div className="p-4 border-b border-line flex items-center gap-2"><Sparkles size={18} className="text-accent" /><b>{hasInvestigation ? 'Investigation answers' : 'General answers'}</b><Badge tone="accent">AI-generated</Badge></div>
          <div className="flex-1 p-4 space-y-4 overflow-y-auto max-h-[60vh]">
            {msgs.length === 0 && <div><p className="text-sm text-muted mb-3">Ask a question or pick a suggestion:</p><div className="flex flex-wrap gap-2">{PROMPTS.map((p) => <button key={p} className="btn-ghost !min-h-[40px] !text-xs" onClick={() => ask(p)}>{p}</button>)}{hasInvestigation && <button className="btn-primary !min-h-[40px] !text-xs" onClick={() => ask('Write a concise investigation summary for a security analyst.')}>Generate investigation summary</button>}</div></div>}
            {msgs.map((m, i) => m.role === 'user' ? <div key={i} className="ml-auto max-w-[85%] rounded-xl rounded-br-sm bg-brand text-white px-4 py-2.5 text-sm w-fit">{m.text}</div> :
              m.role === 'error' ? <div key={i} className="max-w-[95%] rounded-xl border border-bad/30 bg-bad/10 px-4 py-3 text-sm text-bad" role="alert">{m.answer}</div> :
                <div key={i} className="max-w-[95%]"><div className="rounded-2xl rounded-bl-sm bg-surface2 border border-line px-4 py-3 text-sm whitespace-pre-wrap leading-relaxed">{m.answer}</div></div>)}
            {busy && <div className="flex items-center gap-2 text-sm text-muted"><Spinner size={16} />{hasInvestigation ? 'Reviewing the findings…' : 'Preparing a clear answer…'}</div>}<div ref={end} /></div>
          <form onSubmit={(e) => { e.preventDefault(); ask(q) }} className="p-3 border-t border-line flex gap-2"><input className="input" aria-label={hasInvestigation ? 'Question about this investigation' : 'Cybersecurity question'} placeholder={hasInvestigation ? 'Ask about this email in plain language…' : 'Ask a question — answers are explained simply…'} value={q} onChange={(e) => setQ(e.target.value)} maxLength={1000} /><button className="btn-primary !px-4" disabled={busy || !q.trim()} aria-label="Send"><Send size={18} /></button></form></div></div>}
    </div>
  )
}

export function Attachments() {
  const [file, setFile] = useState<File | null>(null); const [res, setRes] = useState<any>(null); const [busy, setBusy] = useState(false); const toast = useToast(); const inp = useRef<HTMLInputElement>(null)
  const go = async () => { if (!file) return; setBusy(true); setRes(null); try { const fd = new FormData(); fd.append('file', file); setRes(await api('/api/attachment/analyze', { form: fd })) } catch (e: any) { toast('err', e.message) } finally { setBusy(false) } }
  const a = res?.analysis
  return (
    <div className="max-w-4xl mx-auto"><PageHeader title="Attachment Analyzer" sub="The file is hashed in memory and discarded. It is never executed, stored or uploaded — only its SHA-256 is checked." />
      <div className="card card-pad"><label htmlFor="attachment-file" className="block cursor-pointer rounded-2xl border-2 border-dashed border-line hover:border-brand/60 p-8 text-center focus-within:ring-2 focus-within:ring-brand/60"><Paperclip className="mx-auto text-brand mb-2" size={34} /><p className="font-semibold">{file ? file.name : 'Tap to choose a file to inspect'}</p><p className="text-xs text-muted">Max 10 MB</p><input id="attachment-file" ref={inp} type="file" className="sr-only" aria-label="Choose attachment to analyze" onChange={(e) => { setFile(e.target.files?.[0] || null); setRes(null) }} /></label>
        <button className="btn-primary mt-4 w-full sm:w-auto" disabled={!file || busy} onClick={go}>{busy ? <Spinner /> : <UploadCloud size={18} />}Analyse attachment</button></div>
      {res && <div className="card card-pad mt-4 space-y-4"><div className="grid sm:grid-cols-2 gap-3 text-sm">{[['File name', a.filename], ['Size', a.size + ' bytes'], ['Declared MIME', a.declared_mime || '—'], ['Expected from extension', a.expected_mime || '—'], ['Detected from content', a.detected_mime || 'unknown']].map(([k, v]) => <div key={k}><p className="text-xs text-muted">{k}</p><p className="break-all">{v}</p></div>)}</div>
        <div><p className="text-xs text-muted">SHA-256</p><code className="text-xs font-mono break-all">{a.sha256}</code></div>
        <div className="flex flex-wrap gap-2">{a.high_risk_extension && <Badge tone="bad">high-risk extension</Badge>}{a.flags.map((f: string) => <Badge key={f} tone="bad">{f.replace(/_/g, ' ')}</Badge>)}{!a.flags.length && !a.high_risk_extension && <Badge tone="ok">no structural red flags</Badge>}</div>
        {res.results.map((r: any, i: number) => <div key={i} className="rounded-xl border border-line p-4"><div className="flex justify-between"><b>{r.source} · hash lookup</b>{r.status === 'ok' ? <Badge tone={repTone(r.reputation)}>{r.reputation}</Badge> : <Badge tone="warn">{r.status.replace('_', ' ')}</Badge>}</div><p className="text-sm text-muted mt-1">{r.details?.summary || r.message}</p></div>)}
        <p className="text-xs text-muted">{res.note}</p></div>}</div>
  )
}

export const Evidence = () => <WithInvestigation title="Evidence Management" sub="SHA-256 integrity, append-only event history and one-click verification.">{(inv) => <EvidencePanel id={inv.investigation_id} />}</WithInvestigation>

export function Reports() {
  const { data, loading } = useLoad(() => api('/api/investigations?limit=100')); const [busy, setBusy] = useState(''); const toast = useToast()
  const dl = async (id: string) => { setBusy(id); try { await download(`/api/reports/${id}/pdf`, `ThreatIntel-${id}.pdf`); toast('ok', 'Report downloaded') } catch (e: any) { toast('err', e.message) } finally { setBusy('') } }
  return (
    <div><PageHeader title="PDF Reports" sub="Professional forensic reports generated from stored investigation data." />
      <div className="card card-pad">{loading ? <Skeleton className="h-60" /> : !data?.items.length ? <Empty title="No investigations to report on" /> :
        <Table><thead><tr><th className="th">Investigation</th><th className="th">Subject</th><th className="th">Verdict</th><th className="th">Created</th><th className="th" /></tr></thead>
          <tbody>{data.items.map((i: any) => <tr key={i.investigation_id}><td className="td font-mono text-xs"><Link className="text-brand" to={`/app/investigations/${i.investigation_id}`}>{i.investigation_id}</Link></td><td className="td max-w-[260px] truncate">{i.email.subject || '(no subject)'}</td><td className="td"><ClsBadge v={i.detection.classification} /></td><td className="td text-xs text-muted">{fmt(i.created_at)}</td>
            <td className="td text-right"><button className="btn-ghost !min-h-[38px]" disabled={busy === i.investigation_id} onClick={() => dl(i.investigation_id)}>{busy === i.investigation_id ? <Spinner size={16} /> : <FileDown size={16} />}PDF</button></td></tr>)}</tbody></Table>}</div></div>
  )
}

export function Profile() {
  const { user, refresh } = useAuth(); const [name, setName] = useState(user?.name || ''); const [cur, setCur] = useState(''); const [nw, setNw] = useState(''); const [busy, setBusy] = useState(false); const toast = useToast()
  const save = async (e: FormEvent) => { e.preventDefault(); setBusy(true); try { const result = await api<{ token?: string }>('/api/auth/profile', { method: 'PATCH', body: { name, ...(nw ? { current_password: cur, new_password: nw } : {}) } }); if (result.token) setToken(result.token); await refresh(); setCur(''); setNw(''); toast('ok', 'Profile updated') } catch (x: any) { toast('err', x.message) } finally { setBusy(false) } }
  return (
    <div className="max-w-2xl"><PageHeader title="Profile" />
      <div className="card card-pad flex items-center gap-4 mb-4"><div className="h-16 w-16 rounded-full bg-brand grid place-items-center text-2xl font-bold text-white">{user?.name[0]?.toUpperCase()}</div><div><p className="font-bold text-lg">{user?.name}</p><p className="text-sm text-muted">{user?.email}</p><div className="mt-1"><Badge tone="accent">{user?.role}</Badge></div></div></div>
      <form onSubmit={save} className="card card-pad space-y-4"><div><label className="label" htmlFor="pn">Name</label><input id="pn" className="input" autoComplete="name" minLength={2} maxLength={80} required value={name} onChange={(e) => setName(e.target.value)} /></div>
        <div className="grid sm:grid-cols-2 gap-3"><div><label className="label" htmlFor="pc">Current password</label><input id="pc" type="password" autoComplete="current-password" className="input" maxLength={128} required={!!nw} value={cur} onChange={(e) => setCur(e.target.value)} /></div><div><label className="label" htmlFor="pw">New password</label><input id="pw" type="password" autoComplete="new-password" className="input" minLength={8} maxLength={128} pattern="(?=.*[A-Za-z])(?=.*[0-9]).{8,128}" title="Use at least 8 characters, including letters and numbers." value={nw} onChange={(e) => setNw(e.target.value)} /><p className="text-xs text-muted mt-1.5">If changing it: at least 8 characters, including letters and numbers.</p></div></div>
        <button className="btn-primary" disabled={busy}>{busy && <Spinner />}Save changes</button></form></div>
  )
}

export function Settings() {
  const { light, toggle } = useTheme(); const { user, logout } = useAuth()
  return (
    <div className="max-w-2xl space-y-4"><PageHeader title="Settings" />
      <div className="card card-pad flex items-center justify-between gap-4"><div><p className="font-semibold">Appearance</p><p className="text-sm text-muted">Switch between dark and light themes.</p></div><button className="btn-ghost" onClick={toggle}>{light ? <Moon size={18} /> : <Sun size={18} />}{light ? 'Dark' : 'Light'} mode</button></div>
      <div className="card card-pad"><p className="font-semibold flex items-center gap-2"><KeyRound size={18} />Access level</p><p className="text-sm text-muted mt-1">Role: <b className="text-ink capitalize">{user?.role}</b>. {user?.role === 'user' ? 'You can see only your own investigations.' : 'You can see all investigations.'}</p></div>
      <div className="card card-pad"><p className="font-semibold">Integrations</p><p className="text-sm text-muted mt-1">API keys are configured server-side in the backend <code>.env</code> and are never exposed to the browser. Administrators can review status in System Health.</p></div>
      <div className="card card-pad flex items-center justify-between"><div><p className="font-semibold">Sign out</p><p className="text-sm text-muted">End this session on this device.</p></div><button className="btn-danger" onClick={logout}>Log out</button></div></div>
  )
}
