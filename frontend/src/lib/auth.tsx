import { createContext, useContext, useEffect, useState, ReactNode, useCallback } from 'react'
import { api, getToken, setToken } from './api'

export type User = { id: string; name: string; email: string; role: 'admin' | 'analyst' | 'user'; created_at: string }
type Ctx = { user: User | null; loading: boolean; login: (e: string, p: string) => Promise<void>; register: (n: string, e: string, p: string) => Promise<void>; logout: () => void; refresh: () => Promise<void> }
const AuthCtx = createContext<Ctx>(null as any)
export const useAuth = () => useContext(AuthCtx)

export function AuthProvider({ children }: { children: ReactNode }) {
  const [user, setUser] = useState<User | null>(null)
  const [loading, setLoading] = useState(!!getToken())
  const refresh = useCallback(async () => { try { setUser(await api('/api/auth/profile')) } catch { setUser(null) } finally { setLoading(false) } }, [])
  useEffect(() => { if (getToken()) refresh(); const f = () => setUser(null); window.addEventListener('ti:logout', f); return () => window.removeEventListener('ti:logout', f) }, [refresh])
  const done = (r: any) => { setToken(r.token); setUser(r.user) }
  return (
    <AuthCtx.Provider value={{ user, loading, refresh,
      login: async (email, password) => done(await api('/api/auth/login', { body: { email, password } })),
      register: async (name, email, password) => done(await api('/api/auth/register', { body: { name, email, password } })),
      logout: () => { setToken(null); setUser(null) } }}>
      {children}
    </AuthCtx.Provider>
  )
}
