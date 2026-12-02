export const fmt = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—')
export const short = (s: string, n = 60) => (s && s.length > n ? s.slice(0, n - 1) + '…' : s || '—')
export const CLS: Record<string, { c: string; label: string }> = {
  MALICIOUS: { c: 'bad', label: 'Malicious' }, SUSPICIOUS: { c: 'warn', label: 'Suspicious' }, SAFE: { c: 'ok', label: 'Safe' }, INCONCLUSIVE: { c: 'muted', label: 'Inconclusive' },
}
export const SEV_COLOR: Record<string, string> = { CRITICAL: '#ef4444', HIGH: '#f97316', MEDIUM: '#f59e0b', LOW: '#38bdf8', INFO: '#94a3b8' }
export const STATUSES = ['New', 'Under Investigation', 'Confirmed Threat', 'Resolved', 'False Positive']
export const copy = (t: string) => navigator.clipboard?.writeText(t)
