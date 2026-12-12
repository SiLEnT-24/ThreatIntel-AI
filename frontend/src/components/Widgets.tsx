import { useEffect, useRef, useState } from 'react'
import { Link } from 'react-router-dom'
import L from 'leaflet'
import 'leaflet/dist/leaflet.css'
import { ArrowRight, Server, AlertTriangle, ShieldCheck, ShieldX, Clock, Copy, Check, Hash, Link2 } from 'lucide-react'
import { Badge, ResultBadge, Table, Empty, repTone, Spinner, useToast } from '../lib/ui'
import { api } from '../lib/api'
import { fmt, short, copy, CLS } from '../lib/utils'

export function RiskGauge({ score, cls, size = 170 }: { score: number; cls: string; size?: number }) {
  const r = 54, c = 2 * Math.PI * r * 0.75, col = `rgb(var(--${CLS[cls]?.c === 'muted' ? 'muted' : CLS[cls]?.c || 'brand'}))`
  return (
    <div className="relative" style={{ width: size, height: size * 0.86 }}>
      <svg viewBox="0 0 140 120" width={size} height={size * 0.86} role="img" aria-label={`Risk score ${score} of 100`}>
        <circle cx="70" cy="70" r={r} fill="none" stroke="rgb(var(--border))" strokeWidth="11" strokeLinecap="round" strokeDasharray={`${c} 999`} transform="rotate(135 70 70)" />
        <circle cx="70" cy="70" r={r} fill="none" stroke={col} strokeWidth="11" strokeLinecap="round" strokeDasharray={`${(c * score) / 100} 999`} transform="rotate(135 70 70)" style={{ transition: 'stroke-dasharray 1s ease', filter: `drop-shadow(0 0 6px ${col})` }} />
      </svg>
      <div className="absolute inset-0 flex flex-col items-center justify-center pb-3"><span className="text-4xl font-extrabold leading-none">{score}</span><span className="text-[11px] text-muted mt-1">RISK / 100</span></div>
    </div>
  )
}

export function AuthCard({ name, r }: { name: string; r: { result: string; detail: string } }) {
  const Icon = r.result === 'PASS' ? ShieldCheck : r.result === 'FAIL' ? ShieldX : AlertTriangle
  return (
    <div className="card card-pad !p-4">
      <div className="flex items-center justify-between mb-2"><span className="font-bold tracking-wide">{name}</span><ResultBadge v={r.result} /></div>
      <div className="flex gap-2 text-xs text-muted"><Icon size={15} className="shrink-0 mt-0.5" />{r.detail}</div>
    </div>
  )
}

export function ForensicsView({ inv }: { inv: any }) {
  const f = inv.forensics, a = f.authentication
  return (
    <div className="space-y-6">
      <section><h3 className="font-bold mb-3">Email authentication</h3>
        <div className="grid gap-3 sm:grid-cols-3"><AuthCard name="SPF" r={a.spf} /><AuthCard name="DKIM" r={a.dkim} /><AuthCard name="DMARC" r={a.dmarc} /></div>
        <p className="text-xs text-muted mt-2">{a.note} “UNKNOWN” means no result was present — it is not a pass.</p></section>
      <section><h3 className="font-bold mb-3">Delivery path <span className="text-muted font-normal text-sm">(origin → recipient)</span></h3>
        {f.hops.length === 0 ? <div className="card"><Empty title="No Received headers available" sub="The delivery path cannot be reconstructed from this input." /></div> : (
          <div className="flex items-stretch gap-2 overflow-x-auto pb-2">
            {f.hops.map((h: any, i: number) => (
              <div key={i} className="flex items-center gap-2 shrink-0">
                <div className="card card-pad !p-3.5 w-60"><div className="flex items-center gap-2 text-xs text-muted mb-1"><Server size={14} />Hop {h.hop}</div>
                  <p className="text-sm font-semibold break-all">{h.by || 'unknown'}</p><p className="text-xs text-muted break-all">from {h.from || '—'}</p>
                  <div className="flex flex-wrap gap-1 mt-2">{h.ips.map((p: any) => <Badge key={p.ip} tone={p.kind === 'public' ? 'brand' : 'muted'}>{p.ip} · {p.kind}</Badge>)}</div>
                  <p className="text-[11px] text-muted mt-2 flex items-center gap-1"><Clock size={12} />{fmt(h.timestamp)}</p></div>
                {i < f.hops.length - 1 && <ArrowRight className="text-brand shrink-0" size={20} />}
              </div>))}
          </div>)}</section>
      <section><h3 className="font-bold mb-3">Header anomalies & security implications</h3>
        {f.anomalies.length === 0 ? <p className="text-sm text-muted card card-pad">No header inconsistencies detected in the supplied data.</p> :
          <div className="space-y-2">{f.anomalies.map((x: any, i: number) => <div key={i} className="card card-pad !py-3 flex gap-3"><AlertTriangle size={18} className={x.severity === 'high' ? 'text-bad' : x.severity === 'medium' ? 'text-warn' : 'text-muted'} /><div><p className="text-sm">{x.message}</p><p className="text-[11px] text-muted uppercase mt-0.5">{x.severity}</p></div></div>)}</div>}</section>
      <section><h3 className="font-bold mb-3">Forensic timeline</h3>
        <ol className="relative border-l border-line ml-2 space-y-4">{f.timeline.map((t: any, i: number) => (
          <li key={i} className="ml-5"><span className={`absolute -left-[5px] h-2.5 w-2.5 rounded-full ${t.source === 'email' ? 'bg-brand' : t.source === 'intel' ? 'bg-accent' : 'bg-cyan'}`} />
            <p className="text-sm font-medium">{t.label}</p><p className="text-xs text-muted">{fmt(t.time)} · {t.source}</p></li>))}</ol></section>
    </div>
  )
}

export function IocTable({ items }: { items: any[] }) {
  const [type, setType] = useState('all'); const types = ['all', 'url', 'domain', 'ip', 'hash', 'email']
  const rows = items.filter((i) => type === 'all' || i.type === type)
  return (
    <div className="card card-pad">
      <div className="flex gap-1.5 flex-wrap mb-4">{types.map((t) => <button key={t} onClick={() => setType(t)} className={`px-3 min-h-[36px] rounded-full text-xs font-semibold capitalize border ${type === t ? 'bg-brand text-white border-brand' : 'border-line text-muted hover:text-ink'}`}>{t}</button>)}</div>
      {rows.length === 0 ? <Empty title="No indicators" /> : (
        <Table><thead><tr><th className="th">Type</th><th className="th">Indicator</th><th className="th">Source</th><th className="th">Reputation</th><th className="th">Detection details</th><th className="th">Last checked</th></tr></thead>
          <tbody>{rows.map((r, i) => (
            <tr key={i}><td className="td"><Badge tone="accent">{r.type}</Badge></td><td className="td font-mono text-xs break-all max-w-[260px]">{r.value}</td>
              <td className="td text-xs">{r.source || <span className="text-muted">n/a</span>}</td>
              <td className="td">{r.source ? (r.status === 'ok' ? <Badge tone={repTone(r.reputation)}>{r.reputation}</Badge> : <Badge tone="warn">{r.status.replace('_', ' ')}</Badge>) : <span className="text-muted text-xs">—</span>}</td>
              <td className="td text-xs text-muted max-w-[280px]">{r.details?.summary || r.message}</td><td className="td text-xs text-muted whitespace-nowrap">{fmt(r.checked_at)}</td></tr>))}</tbody></Table>)}
      <p className="text-xs text-muted mt-3">Rows marked “not configured”, “rate limited”, “timeout” or “not found” mean the check did not return a verdict. No reputation is ever assumed.</p>
    </div>
  )
}

export function GeoMap({ points, height = 380, focusPoint }: { points: any[]; height?: number; focusPoint?: any }) {
  const el = useRef<HTMLDivElement>(null)
  useEffect(() => {
    if (!el.current) return
    const map = L.map(el.current, { scrollWheelZoom: false, worldCopyJump: true, preferCanvas: true }).setView([20, 10], 2)
    const selected = focusPoint?.status === 'ok' && focusPoint.lat != null && focusPoint.lon != null ? focusPoint : null
    const visible = selected ? [...points.filter((p) => p.ip !== selected.ip), selected] : points
    const ok = visible.filter((p) => p.status === 'ok' && p.lat != null && p.lon != null)
    const col = (p: any) => (p.reputation?.reputation === 'malicious' ? '#C6473F' : p.reputation?.reputation === 'suspicious' ? '#D1980B' : '#5A8CBD')
    ok.forEach((p) => {
      const focused = selected?.ip === p.ip
      const marker = L.circleMarker([p.lat, p.lon], { radius: focused ? 12 : 9, color: focused ? '#fff' : col(p), fillColor: col(p), fillOpacity: focused ? 0.9 : 0.55, weight: focused ? 4 : 2 }).addTo(map)
        .bindPopup(`<b>${p.ip}</b><br/>${[p.city, p.region, p.country].filter(Boolean).join(', ')}<br/>${p.isp || ''}<br/><i>Approximate location</i>`)
      if (focused) marker.openPopup()
    })
    if (selected) map.setView([selected.lat, selected.lon], 6)
    else if (ok.length) map.fitBounds(L.latLngBounds(ok.map((p) => [p.lat, p.lon] as [number, number])), { padding: [40, 40], maxZoom: 6 })
    L.tileLayer('https://server.arcgisonline.com/ArcGIS/rest/services/World_Street_Map/MapServer/tile/{z}/{y}/{x}', {
      attribution: 'Tiles © Esri — Sources: Esri, HERE, Garmin, USGS, Intermap, INCREMENT P, NRCan, Esri Japan, METI, Esri China (Hong Kong), Esri Korea, Esri (Thailand), NGCC, © OpenStreetMap contributors, and the GIS User Community',
      maxZoom: 19,
      updateWhenIdle: true,
      updateWhenZooming: false,
      keepBuffer: 2,
    }).addTo(map)
    const t = setTimeout(() => map.invalidateSize(), 200)
    return () => { clearTimeout(t); map.remove() }
  }, [points, focusPoint])
  return <div ref={el} style={{ height }} className="w-full border border-line" role="region" aria-label="Map of approximate IP locations" />
}

export function IpCards({ points }: { points: any[] }) {
  if (!points.length) return <Empty title="No IP addresses extracted" sub="This email did not expose any IP addresses in its headers or links." />
  return (
    <div className="grid gap-3 sm:grid-cols-2 xl:grid-cols-3">{points.map((g, i) => (
      <div key={i} className="card card-pad !p-4"><div className="flex justify-between items-start gap-2"><p className="font-mono font-bold break-all">{g.ip}</p><Badge tone={g.classification === 'public' ? 'brand' : 'muted'}>{g.classification}</Badge></div>
        {g.status === 'ok' ? <div className="text-sm mt-2 space-y-0.5"><p>{[g.city, g.region, g.country].filter(Boolean).join(', ')}</p><p className="text-muted text-xs">{g.isp}</p><p className="text-muted text-xs">{g.asn}</p></div> : <p className="text-xs text-muted mt-2">{g.message || g.status}</p>}
        {g.reputation && <div className="mt-2"><Badge tone={repTone(g.reputation.reputation)}>AbuseIPDB: {g.reputation.reputation}</Badge></div>}
        {g.investigation_id && <Link to={`/app/investigations/${g.investigation_id}`} className="text-xs text-brand mt-2 inline-flex items-center gap-1"><Link2 size={12} />{g.investigation_id}</Link>}
        <p className="text-[10px] text-muted mt-2">Approximate location — not an attacker’s identity.</p></div>))}</div>
  )
}

export function EvidencePanel({ id }: { id: string }) {
  const [d, setD] = useState<any>(null); const [res, setRes] = useState<any>(null); const [busy, setBusy] = useState(false); const [h, setH] = useState(''); const toast = useToast()
  const load = () => api(`/api/evidence/${id}`).then(setD).catch((e) => toast('err', e.message))
  useEffect(() => { setD(null); setRes(null); load() }, [id]) // eslint-disable-line
  const verify = async () => { setBusy(true); try { const r = await api('/api/evidence/verify', { body: { investigation_id: id, sha256: h.trim() || null } }); setRes(r); toast(r.verified ? 'ok' : 'err', r.verified ? 'Evidence verified — integrity intact' : 'Integrity check FAILED'); load() } catch (e: any) { toast('err', e.message) } finally { setBusy(false) } }
  if (!d) return <div className="py-10 grid place-items-center"><Spinner size={24} /></div>
  return (
    <div className="space-y-5">
      <div className="card card-pad">
        <div className="flex flex-wrap items-center gap-2 mb-3"><Hash size={18} className="text-brand" /><h3 className="font-bold">Original evidence (SHA-256)</h3><Badge tone={d.chain.valid ? 'ok' : 'bad'}>{d.chain.valid ? 'Ledger chain valid' : 'Chain broken'}</Badge>
          {d.evidence.verification && <Badge tone={d.evidence.verification.status === 'VERIFIED' ? 'ok' : 'bad'}>{d.evidence.verification.status.replace('_', ' ')}</Badge>}</div>
        <div className="flex gap-2 items-start"><code className="text-xs font-mono break-all flex-1 bg-bg/60 rounded-lg p-3 border border-line">{d.evidence.sha256}</code>
          <button className="btn-ghost !px-3" onClick={() => { copy(d.evidence.sha256); toast('info', 'Hash copied') }} aria-label="Copy hash"><Copy size={16} /></button></div>
        <p className="text-xs text-muted mt-2">{d.evidence.size} bytes · {d.evidence.filename}</p>
        {d.evidence.anchor && <p className="text-xs text-muted mt-1">Blockchain test-network anchor: <b>{d.evidence.anchor.status.replace('_', ' ')}</b>{d.evidence.anchor.tx_hash ? <> · tx <span className="font-mono break-all">{d.evidence.anchor.tx_hash}</span></> : null}</p>}
        <div className="grid sm:grid-cols-[1fr_auto] gap-2 mt-4"><input className="input font-mono text-xs" placeholder="Optional: paste a SHA-256 to compare with the evidence" value={h} onChange={(e) => setH(e.target.value)} />
          <button className="btn-primary" onClick={verify} disabled={busy}>{busy ? <Spinner /> : <ShieldCheck size={18} />}Verify integrity</button></div>
        {res && <ul className="mt-4 space-y-2">{res.checks.map((c: any, i: number) => <li key={i} className="flex gap-2 text-sm">{c.passed ? <Check className="text-ok shrink-0" size={18} /> : <ShieldX className="text-bad shrink-0" size={18} />}<span><b>{c.name}</b><span className="text-muted text-xs block break-all">{c.detail}</span></span></li>)}</ul>}
      </div>
      <div className="card card-pad"><h3 className="font-bold mb-1">Append-only event history</h3><p className="text-xs text-muted mb-4">Each event embeds the previous event’s hash (tamper-evident hash chain — not a decentralised blockchain).</p>
        <ol className="space-y-3">{d.events.map((e: any) => (
          <li key={e.seq} className="flex gap-3"><div className="h-7 w-7 rounded-full bg-brand/15 text-brand text-xs font-bold grid place-items-center shrink-0">{e.seq}</div>
            <div className="min-w-0"><p className="text-sm font-semibold">{e.event_type.replace(/_/g, ' ')}</p><p className="text-xs text-muted">{fmt(e.timestamp)} · {e.actor}</p>
              <p className="font-mono text-[10px] text-muted break-all mt-1">hash {e.event_hash.slice(0, 32)}… ← prev {e.prev_hash.slice(0, 12)}…</p></div></li>))}</ol></div>
    </div>
  )
}

export function InvestigationPicker({ value, onChange }: { value: string; onChange: (id: string) => void }) {
  const [items, setItems] = useState<any[] | null>(null)
  useEffect(() => { api('/api/investigations?limit=100').then((r) => { setItems(r.items); if (!value && r.items[0]) onChange(r.items[0].investigation_id) }).catch(() => setItems([])) }, []) // eslint-disable-line
  if (!items) return <div className="skeleton h-11 w-full sm:w-96" />
  if (!items.length) return null
  return (
    <select className="input sm:w-[420px]" value={value} onChange={(e) => onChange(e.target.value)} aria-label="Select investigation">
      {items.map((i) => <option key={i.investigation_id} value={i.investigation_id}>{i.investigation_id} · {CLS[i.detection.classification]?.label} · {short(i.email.subject || '(no subject)', 34)}</option>)}
    </select>
  )
}
