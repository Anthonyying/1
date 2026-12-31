import { Tabs } from '../../components/Tabs'

export const LogsTabs = () => (
  <Tabs
    label="日誌選單"
    links={[
      { to: '/logs', label: '搜尋' },
      { to: '/logs/import', label: '匯入' },
    ]}
  />
)
