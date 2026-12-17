import { useState, useEffect, ReactNode } from 'react'
import { NavLink, Outlet, useLocation, Link, Navigate } from 'react-router-dom'
import { LayoutDashboard, MailSearch, Network, ShieldAlert, Globe2, Bot, Paperclip, History, Database, FileText, User as UserIcon, Settings, Users, ScrollText, HeartPulse, ShieldCheck, Menu, X, Sun, Moon, LogOut, Gauge } from 'lucide-react'
import { useAuth } from '../lib/auth'
import { Spinner } from '../lib/ui'

export function useTheme() {
  const [light, setLight] = useState(document.documentElement.classList.contains('light'))
  useEffect(() => {
    const sync = () => setLight(document.documentElement.classList.contains('light'))
    window.addEventListener('ti:theme-change', sync)
    return () => window.removeEventListener('ti:theme-change', sync)
  }, [])
  const toggle = () => {
    const next = !document.documentElement.classList.contains('light')
    document.documentElement.classList.toggle('light', next)
    setLight(next)
    try { localStorage.setItem('ti_theme', next ? 'light' : 'dark') } catch { /* ignore */ }
    window.dispatchEvent(new Event('ti:theme-change'))
  }
  return { light, toggle }
}
export const ThemeButton = () => { const { light, toggle } = useTheme(); return <button onClick={toggle} className="btn-ghost !px-3" aria-label="Toggle theme">{light ? <Moon size={18} /> : <Sun size={18} />}</button> }
export const Logo = ({ size = 34 }: { size?: number }) => (
  <span className="flex items-center gap-2.5 font-bold tracking-tight">
    <span className="grid place-items-center rounded-md bg-brand" style={{ width: size, height: size }}><ShieldCheck size={size * 0.56} className="text-white" /></span>
    <span>ThreatIntel <span className="accent-text">AI</span></span>
  </span>
)

const NAV = [
  { g: 'Investigate', items: [['/app', 'Dashboard', LayoutDashboard], ['/app/analyze', 'Email Analyzer', MailSearch], ['/app/forensics', 'Email Forensics', Network], ['/app/intel', 'Threat Intelligence', ShieldAlert], ['/app/geo', 'IP Geolocation', Globe2], ['/app/assistant', 'AI Assistant', Bot], ['/app/attachments', 'Attachment Analyzer', Paperclip]] },
  { g: 'Cases', items: [['/app/history', 'Investigation History', History], ['/app/evidence', 'Evidence Management', Database], ['/app/reports', 'PDF Reports', FileText]] },
  { g: 'Account', items: [['/app/profile', 'Profile', UserIcon], ['/app/settings', 'Settings', Settings]] },
] as const
const ADMIN = [['/app/admin', 'Admin Dashboard', Gauge], ['/app/admin/users', 'User Management', Users], ['/app/admin/audit', 'Audit Logs', ScrollText], ['/app/admin/health', 'System Health', HeartPulse]] as const

function NavList({ onNav }: { onNav: () => void }) {
  const { user } = useAuth()
  const groups = user?.role === 'admin' ? [...NAV, { g: 'Administration', items: ADMIN }] : NAV
  return (
    <nav className="space-y-5">
      {groups.map((g) => (
        <div key={g.g}>
          <p className="px-3 mb-1.5 text-[10px] font-bold uppercase tracking-widest text-muted/80">{g.g}</p>
          {g.items.map(([to, label, Icon]: any) => (
            <NavLink key={to} to={to} end={to === '/app' || to === '/app/admin'} onClick={onNav}
              className={({ isActive }) => `flex items-center gap-3 px-3 min-h-[44px] rounded-md text-sm font-medium transition ${isActive ? 'bg-surface2 text-ink bar-left' : 'text-muted hover:text-ink hover:bg-surface2/60'}`}>
              <Icon size={18} />{label}
            </NavLink>
          ))}
        </div>
      ))}
    </nav>
  )
}

export function AppShell() {
  const { user, loading, logout } = useAuth(); const [open, setOpen] = useState(false); const loc = useLocation()
  useEffect(() => { setOpen(false) }, [loc.pathname])
  if (loading) return <div className="min-h-screen grid place-items-center"><Spinner size={28} /></div>
  if (!user) return <Navigate to="/login" replace state={{ from: loc.pathname }} />
  const side = (
    <div className="flex flex-col h-full">
      <div className="px-5 h-16 flex items-center shrink-0"><Link to="/"><Logo /></Link></div>
      <div className="flex-1 overflow-y-auto px-3 pb-4"><NavList onNav={() => setOpen(false)} /></div>
      <div className="p-3 border-t border-line shrink-0">
        <div className="flex items-center gap-3 px-2 mb-2"><div className="h-9 w-9 rounded-full bg-brand grid place-items-center font-bold text-white text-sm">{user.name[0]?.toUpperCase()}</div>
          <div className="min-w-0"><p className="text-sm font-semibold truncate">{user.name}</p><p className="text-[11px] text-muted capitalize">{user.role}</p></div></div>
        <button onClick={logout} className="btn-ghost w-full"><LogOut size={16} />Log out</button>
      </div>
    </div>
  )
  return (
    <div className="min-h-screen lg:grid lg:grid-cols-[272px_1fr]">
      <aside className="hidden lg:block sticky top-0 h-screen bg-surface/80 backdrop-blur border-r border-line">{side}</aside>
      <header className="lg:hidden sticky top-0 z-40 h-14 px-4 flex items-center justify-between bg-surface/90 backdrop-blur border-b border-line" style={{ paddingTop: 'env(safe-area-inset-top)' }}>
        <button onClick={() => setOpen(true)} className="btn-ghost !px-3" aria-label="Open menu"><Menu size={20} /></button>
        <Logo size={28} /><ThemeButton />
      </header>
      {open && <div className="lg:hidden fixed inset-0 z-50"><div className="absolute inset-0 bg-black/60" onClick={() => setOpen(false)} />
        <div className="absolute left-0 top-0 bottom-0 w-[82%] max-w-xs bg-surface border-r border-line animate-fade"><button onClick={() => setOpen(false)} className="absolute right-3 top-3 btn-ghost !px-2.5 !min-h-[36px]" aria-label="Close menu"><X size={18} /></button>{side}</div></div>}
      <main className="min-w-0">
        <div className="hidden lg:flex justify-end px-8 pt-5"><ThemeButton /></div>
        <div className="p-4 sm:p-6 lg:px-8 lg:pt-3 max-w-[1400px] mx-auto animate-fade"><Outlet /></div>
      </main>
    </div>
  )
}

export function AdminOnly({ children }: { children: ReactNode }) {
  const { user } = useAuth(); return user?.role === 'admin' ? <>{children}</> : <Navigate to="/app" replace />
}
