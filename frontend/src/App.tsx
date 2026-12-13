import { lazy, Suspense, useEffect } from 'react'
import { Routes, Route, Navigate, useLocation } from 'react-router-dom'
import { AppShell, AdminOnly } from './components/Shell'
import { Skeleton } from './lib/ui'

const PublicLayout = lazy(() => import('./pages/Public').then((m) => ({ default: m.PublicLayout })))
const Home = lazy(() => import('./pages/Public').then((m) => ({ default: m.Home })))
const About = lazy(() => import('./pages/Public').then((m) => ({ default: m.About })))
const Contact = lazy(() => import('./pages/Public').then((m) => ({ default: m.Contact })))
const Login = lazy(() => import('./pages/Public').then((m) => ({ default: m.Login })))
const Register = lazy(() => import('./pages/Public').then((m) => ({ default: m.Register })))
const Dashboard = lazy(() => import('./pages/Core').then((m) => ({ default: m.Dashboard })))
const Analyzer = lazy(() => import('./pages/Core').then((m) => ({ default: m.Analyzer })))
const History = lazy(() => import('./pages/Core').then((m) => ({ default: m.History })))
const Details = lazy(() => import('./pages/Core').then((m) => ({ default: m.Details })))
const Forensics = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Forensics })))
const Intel = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Intel })))
const Geo = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Geo })))
const Assistant = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Assistant })))
const Attachments = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Attachments })))
const Evidence = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Evidence })))
const Reports = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Reports })))
const Profile = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Profile })))
const Settings = lazy(() => import('./pages/Tools').then((m) => ({ default: m.Settings })))
const AdminDashboard = lazy(() => import('./pages/admin/Admin').then((m) => ({ default: m.AdminDashboard })))
const UsersPage = lazy(() => import('./pages/admin/Admin').then((m) => ({ default: m.UsersPage })))
const AuditPage = lazy(() => import('./pages/admin/Admin').then((m) => ({ default: m.AuditPage })))
const HealthPage = lazy(() => import('./pages/admin/Admin').then((m) => ({ default: m.HealthPage })))

function PageLoading() {
  return <div className="space-y-4" role="status" aria-label="Loading page">
    <span className="sr-only">Loading page</span>
    <Skeleton className="h-10 w-64" />
    <Skeleton className="h-40" />
    <Skeleton className="h-72" />
  </div>
}

const page = (element: JSX.Element) => <Suspense fallback={<PageLoading />}>{element}</Suspense>

function ScrollToHash() {
  const { hash, pathname } = useLocation()
  useEffect(() => { if (hash) setTimeout(() => document.getElementById(hash.slice(1))?.scrollIntoView({ behavior: 'smooth' }), 60); else window.scrollTo({ top: 0, behavior: 'smooth' }) }, [hash, pathname])
  return null
}
const A = ({ children }: { children: JSX.Element }) => <AdminOnly>{children}</AdminOnly>

export default function App() {
  return (
    <>
      <ScrollToHash />
      <Routes>
        <Route element={page(<PublicLayout />)}>
          <Route index element={page(<Home />)} /><Route path="about" element={page(<About />)} /><Route path="contact" element={page(<Contact />)} />
          <Route path="login" element={page(<Login />)} /><Route path="register" element={page(<Register />)} />
        </Route>
        <Route path="app" element={<AppShell />}>
          <Route index element={page(<Dashboard />)} /><Route path="analyze" element={page(<Analyzer />)} /><Route path="forensics" element={page(<Forensics />)} />
          <Route path="intel" element={page(<Intel />)} /><Route path="geo" element={page(<Geo />)} /><Route path="assistant" element={page(<Assistant />)} /><Route path="attachments" element={page(<Attachments />)} />
          <Route path="history" element={page(<History />)} /><Route path="investigations/:id" element={page(<Details />)} /><Route path="evidence" element={page(<Evidence />)} /><Route path="reports" element={page(<Reports />)} />
          <Route path="profile" element={page(<Profile />)} /><Route path="settings" element={page(<Settings />)} />
          <Route path="admin" element={<A>{page(<AdminDashboard />)}</A>} /><Route path="admin/users" element={<A>{page(<UsersPage />)}</A>} /><Route path="admin/audit" element={<A>{page(<AuditPage />)}</A>} /><Route path="admin/health" element={<A>{page(<HealthPage />)}</A>} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  )
}
