import { lazy, Suspense } from 'react'
import { Navigate, Route, Routes } from 'react-router'
import { Shell } from './components/Shell'
import { Loading } from './components/States'
import { AlertsPage } from './features/alerts/AlertsPage'
import { AssistantPage } from './features/assistant/AssistantPage'
import { LoginPage } from './features/login/LoginPage'
import { useAuth } from './lib/auth'

// ECharts is most of the bundle and only the dashboard needs it.
const DashboardPage = lazy(() => import('./features/dashboard/DashboardPage'))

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
        <Route path="assistant" element={<AssistantPage />} />
        <Route path="*" element={<Navigate to="/" replace />} />
      </Route>
    </Routes>
  )
}
