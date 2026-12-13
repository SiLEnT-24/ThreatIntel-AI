import { createContext, useContext, useState, useCallback, ReactNode, useEffect, useRef } from 'react'
import { CheckCircle2, AlertTriangle, Info, X, Loader2, Inbox } from 'lucide-react'
import { CLS } from './utils'

type T = { id: number; kind: 'ok' | 'err' | 'info'; msg: string }
const ToastCtx = createContext<(kind: T['kind'], msg: string) => void>(() => {})
export const useToast = () => useContext(ToastCtx)
export function ToastProvider({ children }: { children: ReactNode }) {
  const [list, setList] = useState<T[]>([])
  const push = useCallback((kind: T['kind'], msg: string) => {
    const id = Date.now() + Math.random(); setList((l) => [...l, { id, kind, msg }]); setTimeout(() => setList((l) => l.filter((x) => x.id !== id)), 4800)
  }, [])
  return (
    <ToastCtx.Provider value={push}>
      {children}
      <div className="fixed z-[2000] bottom-4 right-4 left-4 sm:left-auto sm:w-96 space-y-2 pointer-events-none" aria-live="polite">
        {list.map((t) => (
          <div key={t.id} className="pointer-events-auto card card-pad !py-3 flex gap-3 items-start animate-fade shadow-xl">
            {t.kind === 'ok' ? <CheckCircle2 className="text-ok shrink-0" size={18} /> : t.kind === 'err' ? <AlertTriangle className="text-bad shrink-0" size={18} /> : <Info className="text-brand shrink-0" size={18} />}
            <p className="text-sm flex-1">{t.msg}</p>
            <button onClick={() => setList((l) => l.filter((x) => x.id !== t.id))} aria-label="Dismiss"><X size={16} className="text-muted" /></button>
          </div>
        ))}
      </div>
    </ToastCtx.Provider>
  )
}

export const Spinner = ({ size = 18 }: { size?: number }) => <Loader2 size={size} className="animate-spin" />
export const Skeleton = ({ className = 'h-24' }: { className?: string }) => <div className={`skeleton ${className}`} />
export function Badge({ tone = 'muted', children }: { tone?: string; children: ReactNode }) {
  const m: Record<string, string> = { ok: 'bg-ok/15 text-ok border-ok/30', bad: 'bg-bad/15 text-bad border-bad/30', warn: 'bg-warn/15 text-warn border-warn/30', brand: 'bg-brand/15 text-brand border-brand/30', accent: 'bg-accent/15 text-accent border-accent/30', muted: 'bg-muted/10 text-muted border-line' }
  return <span className={`inline-flex items-center gap-1 rounded-full border px-2.5 py-0.5 text-[11px] font-semibold whitespace-nowrap ${m[tone] || m.muted}`}>{children}</span>
}
export const ClsBadge = ({ v }: { v: string }) => <Badge tone={CLS[v]?.c}>{CLS[v]?.label || v}</Badge>
export const ResultBadge = ({ v }: { v: string }) => <Badge tone={v === 'PASS' ? 'ok' : v === 'FAIL' ? 'bad' : v === 'NONE' ? 'warn' : 'muted'}>{v}</Badge>
export function repTone(r: string) { return r === 'malicious' ? 'bad' : r === 'suspicious' ? 'warn' : r === 'clean' ? 'ok' : 'muted' }

export function PageHeader({ title, sub, children }: { title: string; sub?: string; children?: ReactNode }) {
  return (
    <div className="flex flex-col sm:flex-row sm:items-end justify-between gap-3 mb-5 sm:mb-6">
      <div><h1 className="text-2xl sm:text-3xl font-extrabold tracking-tight">{title}</h1>{sub && <p className="text-sm text-muted mt-1 max-w-2xl">{sub}</p>}</div>
      <div className="flex flex-wrap gap-2">{children}</div>
    </div>
  )
}
export function Empty({ title, sub, action }: { title: string; sub?: string; action?: ReactNode }) {
  return <div className="text-center py-12 px-4"><Inbox className="mx-auto text-muted mb-3" size={36} /><p className="font-semibold">{title}</p>{sub && <p className="text-sm text-muted mt-1">{sub}</p>}{action && <div className="mt-4">{action}</div>}</div>
}
export function Stat({ icon, label, value, tone = 'brand' }: { icon: ReactNode; label: string; value: ReactNode; tone?: string }) {
  const m: Record<string, string> = { brand: 'text-brand bg-brand/10', ok: 'text-ok bg-ok/10', bad: 'text-bad bg-bad/10', warn: 'text-warn bg-warn/10', accent: 'text-accent bg-accent/10', cyan: 'text-cyan bg-cyan/10', muted: 'text-muted bg-muted/10' }
  return (
    <div className="card card-pad flex items-center gap-3.5">
      <div className={`h-11 w-11 rounded-xl grid place-items-center shrink-0 ${m[tone]}`}>{icon}</div>
      <div className="min-w-0"><p className="text-2xl font-extrabold leading-none">{value}</p><p className="text-xs text-muted mt-1.5 truncate">{label}</p></div>
    </div>
  )
}
export function Tabs({ tabs, value, onChange }: { tabs: { id: string; label: string; icon?: ReactNode }[]; value: string; onChange: (id: string) => void }) {
  return (
    <div className="flex gap-1 overflow-x-auto border-b border-line mb-5" role="tablist">
      {tabs.map((t) => (
        <button key={t.id} role="tab" aria-selected={value === t.id} onClick={() => onChange(t.id)}
          className={`flex items-center gap-2 px-4 min-h-[44px] text-sm font-semibold whitespace-nowrap border-b-2 -mb-px transition ${value === t.id ? 'border-brand text-ink' : 'border-transparent text-muted hover:text-ink'}`}>{t.icon}{t.label}</button>
      ))}
    </div>
  )
}
export const Table = ({ children }: { children: ReactNode }) => <div className="overflow-x-auto"><table className="w-full min-w-[560px]">{children}</table></div>

export function useLoad<T>(fn: () => Promise<T>, deps: any[] = []) {
  const [data, setData] = useState<T | null>(null); const [error, setError] = useState(''); const [loading, setLoading] = useState(true)
  const requestId = useRef(0)
  const reload = useCallback(() => {
    const id = ++requestId.current
    setLoading(true)
    setError('')
    return fn()
      .then((value) => { if (id === requestId.current) setData(value) })
      .catch((e) => { if (id === requestId.current) setError(e instanceof Error ? e.message : 'Request failed') })
      .finally(() => { if (id === requestId.current) setLoading(false) })
  }, deps) // eslint-disable-line
  useEffect(() => {
    void reload()
    return () => { requestId.current += 1 }
  }, [reload])
  return { data, error, loading, reload, setData }
}
