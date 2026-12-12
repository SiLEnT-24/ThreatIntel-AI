export const BASE: string = (import.meta as any).env.VITE_API_URL || 'http://localhost:8000'
const KEY = 'ti_token'
export const getToken = () => localStorage.getItem(KEY)
export const setToken = (t: string | null) => (t ? localStorage.setItem(KEY, t) : localStorage.removeItem(KEY))

export class ApiError extends Error { status: number; constructor(m: string, s: number) { super(m); this.status = s } }

async function parse(res: Response) {
  if (res.status === 401 && getToken()) { setToken(null); window.dispatchEvent(new Event('ti:logout')) }
  if (res.ok) return res
  let msg = `Request failed (${res.status})`
  try {
    const j = await res.json()
    msg = typeof j.detail === 'string' ? j.detail : Array.isArray(j.detail) ? j.detail.map((d: any) => (d.msg || '').replace('Value error, ', '')).join('; ') : msg
  } catch { /* non-JSON */ }
  throw new ApiError(msg, res.status)
}

export async function api<T = any>(path: string, o: { method?: string; body?: unknown; form?: FormData; signal?: AbortSignal } = {}): Promise<T> {
  const headers: Record<string, string> = {}
  const t = getToken(); if (t) headers.Authorization = `Bearer ${t}`
  if (o.body !== undefined) headers['Content-Type'] = 'application/json'
  let res: Response
  try {
    res = await fetch(BASE + path, { method: o.method || (o.body !== undefined || o.form ? 'POST' : 'GET'), headers, body: o.form ?? (o.body !== undefined ? JSON.stringify(o.body) : undefined), signal: o.signal })
  } catch (e) {
    if (e instanceof Error && e.name === 'AbortError') throw e
    throw new ApiError('Cannot reach the server. Check your connection or that the backend is running.', 0)
  }
  return (await parse(res)).json()
}

export async function download(path: string, filename: string) {
  const t = getToken()
  const res = await parse(await fetch(BASE + path, { headers: t ? { Authorization: `Bearer ${t}` } : {} }))
  const url = URL.createObjectURL(await res.blob())
  const a = Object.assign(document.createElement('a'), { href: url, download: filename }); a.click(); URL.revokeObjectURL(url)
}
