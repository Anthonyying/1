import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import { Shell } from './components/Shell'
import { Loading } from './components/States'
import { AccountPage } from './features/account/AccountPage'
import { AuditPage } from './features/admin/AuditPage'
import { UsersPage } from './features/admin/UsersPage'
import { AlertsPage } from './features/alerts/AlertsPage'
import { AssistantPage } from './features/assistant/AssistantPage'
import { LoginPage } from './features/login/LoginPage'
import { ImportPage } from './features/logs/ImportPage'
import { LogsPage } from './features/logs/LogsPage'
import { ReportsPage } from './features/reports/ReportsPage'
import { useAuth } from './lib/auth'

// ECharts is most of the bundle, so only the pages with charts load it.
const DashboardPage = lazy(() => import('./features/dashboard/DashboardPage'))
const ReportPage = lazy(() => import('./features/reports/ReportPage'))

export function App() {
  const { user, checking } = useAuth()
  if (checking) return <Loading label="正在確認登入狀態" />
  if (!user) return <LoginPage />
  return (
    <Routes>
      <Route element={<Shell />}>
        <Route
          index
          element={
            <Suspense fallback={<Loading label="正在載入儀表板" />}>
              <DashboardPage />
            </Suspense>
          }
        />
        <Route path="alerts" element={<AlertsPage />} />
        <Route path="alerts/:alertId" element={<AlertsPage />} />
        <Route path="logs" element={<LogsPage />} />
        <Route path="logs/import" element={<ImportPage />} />
        <Route path="logs/:logId" element={<LogsPage />} />
        <Route path="account" element={<AccountPage />} />
        {user.role === 'admin' && (
          <>
            <Route path="admin" element={<Navigate to="/admin/users" replace />} />
            <Route path="admin/users" element={<UsersPage />} />
            <Route path="admin/audit" element={<AuditPage />} />
          </>
        )}
        <Route path="assistant" element={<AssistantPage />} />
        <Route path="reports" element={<ReportsPage />} />
        <Route
          path="reports/:reportId"
          element={
            <Suspense fallback={<Loading label="正在載入報告" />}>
              <ReportPage />
            </Suspense>
          }
        />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
