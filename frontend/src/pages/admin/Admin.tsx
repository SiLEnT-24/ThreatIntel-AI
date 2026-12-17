import { useState } from 'react'
import { Users as UsersIcon, FolderSearch, Database, ScrollText, ShieldCheck, ShieldX } from 'lucide-react'
import { api } from '../../lib/api'
import { useAuth } from '../../lib/auth'
import { Badge, Empty, PageHeader, Skeleton, Stat, Table, useLoad, useToast } from '../../lib/ui'
import { fmt } from '../../lib/utils'

export function AdminDashboard() {
  const { data, loading } = useLoad(() => api('/api/admin/health'))
  return (
    <div><PageHeader title="Admin Dashboard" sub="Platform-wide overview." />
      {loading || !data ? <Skeleton className="h-40" /> : <div className="grid grid-cols-2 xl:grid-cols-4 gap-4"><Stat icon={<UsersIcon size={20} />} label="Users" value={data.counts.users} /><Stat icon={<FolderSearch size={20} />} label="Investigations" value={data.counts.investigations} tone="accent" /><Stat icon={<Database size={20} />} label="Ledger events" value={data.counts.evidence} tone="cyan" /><Stat icon={<ScrollText size={20} />} label="Audit entries" value={data.counts.audit_logs} tone="warn" /></div>}</div>
  )
}

export function UsersPage() {
  const { user } = useAuth(); const { data, loading, reload } = useLoad(() => api('/api/admin/users')); const toast = useToast()
  const upd = async (id: string, body: any) => { try { await api(`/api/admin/users/${id}`, { method: 'PATCH', body }); toast('ok', 'User updated'); reload() } catch (e: any) { toast('err', e.message) } }
  return (
    <div><PageHeader title="User Management" sub="Assign roles and enable or disable accounts." />
      <div className="card card-pad">{loading ? <Skeleton className="h-60" /> : <Table><thead><tr><th className="th">User</th><th className="th">Role</th><th className="th">Cases</th><th className="th">Joined</th><th className="th">Status</th></tr></thead>
        <tbody>{(data || []).map((u: any) => <tr key={u.id}><td className="td"><p className="font-semibold">{u.name}</p><p className="text-xs text-muted">{u.email}</p></td>
          <td className="td"><select className="input !min-h-[38px] !w-auto" aria-label={`Role for ${u.name}`} disabled={u.id === user?.id} value={u.role} onChange={(e) => upd(u.id, { role: e.target.value })}>{['admin', 'analyst', 'user'].map((r) => <option key={r}>{r}</option>)}</select></td>
          <td className="td">{u.investigations}</td><td className="td text-xs text-muted">{fmt(u.created_at)}</td>
          <td className="td"><button disabled={u.id === user?.id} onClick={() => upd(u.id, { is_active: !u.is_active })} className="disabled:opacity-40"><Badge tone={u.is_active ? 'ok' : 'bad'}>{u.is_active ? 'Active' : 'Disabled'}</Badge></button></td></tr>)}</tbody></Table>}</div></div>
  )
}

export function AuditPage() {
  const [action, setAction] = useState(''); const { data, loading } = useLoad(() => api('/api/admin/audit-logs' + (action ? `?action=${encodeURIComponent(action)}` : '')), [action])
  return (
    <div><PageHeader title="Audit Logs" sub="Security-relevant actions, newest first."><input className="input sm:w-64" aria-label="Filter audit logs by action" placeholder="Filter by action (e.g. login)" value={action} onChange={(e) => setAction(e.target.value)} /></PageHeader>
      <div className="card card-pad">{loading ? <Skeleton className="h-60" /> : !data?.length ? <Empty title="No log entries" /> : <Table><thead><tr><th className="th">Time</th><th className="th">User</th><th className="th">Action</th><th className="th">Investigation</th><th className="th">Detail</th></tr></thead>
        <tbody>{data.map((l: any) => <tr key={l.id}><td className="td text-xs text-muted whitespace-nowrap">{fmt(l.timestamp)}</td><td className="td text-xs">{l.user_email || '—'}</td><td className="td"><Badge tone={l.action.includes('failed') ? 'bad' : 'brand'}>{l.action}</Badge></td><td className="td font-mono text-xs">{l.investigation_id || '—'}</td><td className="td text-xs text-muted break-all max-w-[240px]">{l.detail}</td></tr>)}</tbody></Table>}</div></div>
  )
}

export function HealthPage() {
  const { data, loading } = useLoad(() => api('/api/admin/health'))
  if (loading || !data) return <Skeleton className="h-80" />
  const row = (k: string, ok: boolean, t: string) => <div key={k} className="flex items-center justify-between py-2.5 border-b border-line/60 last:border-0 text-sm"><span>{k}</span><Badge tone={ok ? 'ok' : 'warn'}>{ok ? <ShieldCheck size={12} /> : <ShieldX size={12} />}{t}</Badge></div>
  return (
    <div><PageHeader title="System Health" sub={`Checked ${fmt(data.time)}`} />
      <div className="grid lg:grid-cols-2 gap-4"><div className="card card-pad"><h3 className="font-bold mb-2">Services</h3>{row('Database', data.database.connected, data.database.mock ? 'in-memory (mock)' : data.database.connected ? 'connected' : 'unreachable')}
        {Object.entries(data.integrations).map(([k, v]: any) => row(k, v !== 'not configured', v))}</div>
        <div className="card card-pad"><h3 className="font-bold mb-2">Security posture</h3>{row('JWT secret from environment', data.security.jwt_secret_from_env, data.security.jwt_secret_from_env ? 'yes' : 'random (set JWT_SECRET)')}
          <div className="py-2.5 text-sm border-b border-line/60"><p className="text-muted text-xs">CORS origins</p><p className="font-mono text-xs break-all">{data.security.cors_origins.join(', ')}</p></div><div className="py-2.5 text-sm"><span className="text-muted">Max upload:</span> {data.security.max_upload_mb} MB</div></div></div></div>
  )
}
