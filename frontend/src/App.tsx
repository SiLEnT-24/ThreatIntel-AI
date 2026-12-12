import { useEffect } from 'react'
import { Routes, Route, Navigate, useLocation } from 'react-router-dom'
import { AppShell, AdminOnly } from './components/Shell'
import { PublicLayout, Home, About, Contact, Login, Register } from './pages/Public'
import { Dashboard, Analyzer, History, Details } from './pages/Core'
import { Forensics, Intel, Geo, Assistant, Attachments, Evidence, Reports, Profile, Settings } from './pages/Tools'
import { AdminDashboard, UsersPage, AuditPage, HealthPage } from './pages/admin/Admin'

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
        <Route element={<PublicLayout />}>
          <Route index element={<Home />} /><Route path="about" element={<About />} /><Route path="contact" element={<Contact />} />
          <Route path="login" element={<Login />} /><Route path="register" element={<Register />} />
        </Route>
        <Route path="app" element={<AppShell />}>
          <Route index element={<Dashboard />} /><Route path="analyze" element={<Analyzer />} /><Route path="forensics" element={<Forensics />} />
          <Route path="intel" element={<Intel />} /><Route path="geo" element={<Geo />} /><Route path="assistant" element={<Assistant />} /><Route path="attachments" element={<Attachments />} />
          <Route path="history" element={<History />} /><Route path="investigations/:id" element={<Details />} /><Route path="evidence" element={<Evidence />} /><Route path="reports" element={<Reports />} />
          <Route path="profile" element={<Profile />} /><Route path="settings" element={<Settings />} />
          <Route path="admin" element={<A><AdminDashboard /></A>} /><Route path="admin/users" element={<A><UsersPage /></A>} /><Route path="admin/audit" element={<A><AuditPage /></A>} /><Route path="admin/health" element={<A><HealthPage /></A>} />
        </Route>
        <Route path="*" element={<Navigate to="/" replace />} />
      </Routes>
    </>
  )
}
