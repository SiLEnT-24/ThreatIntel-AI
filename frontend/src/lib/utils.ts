export const fmt = (iso?: string | null) => (iso ? new Date(iso).toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' }) : '—')
export const short = (s: string, n = 60) => (s && s.length > n ? s.slice(0, n - 1) + '…' : s || '—')
export const CLS: Record<string, { c: string; label: string }> = {
  MALICIOUS: { c: 'bad', label: 'Malicious' }, SUSPICIOUS: { c: 'warn', label: 'Suspicious' }, SAFE: { c: 'ok', label: 'Safe' }, INCONCLUSIVE: { c: 'muted', label: 'Inconclusive' },
}
export const SEV_COLOR: Record<string, string> = { CRITICAL: '#C6473F', HIGH: '#C4882E', MEDIUM: '#D1980B', LOW: '#5A8CBD', INFO: '#8B93A4' }
export const STATUSES = ['New', 'Under Investigation', 'Confirmed Threat', 'Resolved', 'False Positive']
export const copy = (t: string) => navigator.clipboard?.writeText(t)
