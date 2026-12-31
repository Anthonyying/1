import { Tabs } from '../../components/Tabs'

export const AdminTabs = () => (
  <Tabs
    label="系統管理選單"
    links={[
      { to: '/admin/users', label: '使用者' },
      { to: '/admin/audit', label: '審計日誌' },
    ]}
  />
)
