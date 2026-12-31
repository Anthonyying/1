import { expect, test, type Locator, type Page } from '@playwright/test'

const username = process.env.E2E_USERNAME ?? 'admin'
const password = process.env.E2E_PASSWORD ?? ''

test.beforeAll(() => {
  if (!password) throw new Error('Set E2E_PASSWORD to the password of the seeded administrator.')
})

async function login(page: Page, name = username, secret = password) {
  await page.goto('/')
  await page.getByLabel('使用者名稱').fill(name)
  await page.getByLabel('密碼').fill(secret)
  await page.getByRole('button', { name: '登入' }).click()
  await expect(page.getByRole('heading', { name: '監控總覽' })).toBeVisible()
}

async function openFirstAlert(page: Page) {
  await page.getByRole('link', { name: '警報管理' }).click()
  await page.getByTestId('alert-row').first().click()
  const detail = page.getByRole('complementary', { name: '警報詳情' })
  await expect(detail.getByLabel('處理狀態')).toBeVisible()
  return detail
}

test('rejects a wrong password', async ({ page }) => {
  await page.goto('/')
  await page.getByLabel('使用者名稱').fill(username)
  await page.getByLabel('密碼').fill('definitely-wrong')
  await page.getByRole('button', { name: '登入' }).click()
  await expect(page.getByRole('alert')).toBeVisible()
  await expect(page.getByRole('heading', { name: '登入監控平台' })).toBeVisible()
})

test('keeps the session on reload and ends it on logout', async ({ page }) => {
  await login(page)
  await page.reload()
  await expect(page.getByRole('heading', { name: '監控總覽' })).toBeVisible()
  await page.getByRole('button', { name: '登出' }).click()
  await expect(page.getByRole('heading', { name: '登入監控平台' })).toBeVisible()
  await page.goto('/alerts')
  await expect(page.getByRole('heading', { name: '登入監控平台' })).toBeVisible()
})

test('dashboard shows the numbers the API returned', async ({ page }) => {
  await login(page)
  const response = page.waitForResponse((r) => r.url().includes('/dashboard/summary'))
  const trend = page.waitForResponse((r) => r.url().includes('/dashboard/logins'))
  await page.getByRole('button', { name: '30 天' }).click()
  const summary = await (await response).json()
  expect((await (await trend).json()).points).toHaveLength(30)
  expect(summary.total_events).toBeGreaterThan(0)
  for (const level of ['critical', 'high', 'medium', 'low']) {
    await expect(page.getByTestId(`count-${level}`)).toHaveText(
      summary.by_severity[level].toLocaleString('zh-TW'),
    )
  }
  for (const title of ['安全事件時間軸', '流量趨勢', '登入趨勢']) {
    await expect(page.getByRole('region', { name: title }).locator('svg path').first()).toBeAttached()
  }
  await expect(page.getByText('即時更新中', { exact: true })).toBeAttached()
})

test('filters and searches alerts', async ({ page }) => {
  await login(page)
  await page.getByRole('link', { name: '警報管理' }).click()
  await expect(page.getByTestId('alert-row').first()).toBeVisible()
  const rows = page.getByTestId('alert-row')
  const title = await rows.first().getByRole('button').innerText()

  await page.getByRole('button', { name: '高', exact: true }).click()
  await expect(page).toHaveURL(/severity=high/)
  await expect(rows.filter({ hasNotText: '高' })).toHaveCount(0)
  await page.getByRole('button', { name: '清除篩選' }).click()

  await page.getByLabel('搜尋警報').fill(title)
  await expect(page).toHaveURL(/q=/)
  await expect(rows.first()).toContainText(title)
  await page.getByLabel('搜尋警報').fill('no-such-alert-zzz')
  await expect(page.getByText('沒有符合條件的警報')).toBeVisible()
})

// The server only accepts some moves, so pick any that the list offers.
async function changeStatus(detail: Locator) {
  const status = detail.getByLabel('處理狀態')
  const current = await status.inputValue()
  const options = await status
    .locator('option')
    .evaluateAll((all) => all.map((o) => (o as HTMLOptionElement).value))
  const next = options.find((value) => value !== current && value !== 'closed')!
  await status.selectOption(next)
  await expect(status).toBeEnabled()
  await expect(status).toHaveValue(next)
  return next
}

test('saves status, note and false positive mark', async ({ page }) => {
  await login(page)
  const detail = await openFirstAlert(page)
  const next = await changeStatus(detail)

  const note = `e2e ${Date.now()}`
  await detail.getByLabel('新增處理紀錄').fill(note)
  await detail.getByRole('button', { name: '新增紀錄' }).click()
  await expect(detail.getByText(note)).toBeVisible()

  await page.reload()
  await expect(detail.getByLabel('處理狀態')).toHaveValue(next)
  await expect(detail.getByText(note)).toBeVisible()

  await detail.getByRole('button', { name: '標記為誤報' }).click()
  await detail.getByLabel('原因').fill('e2e 測試')
  await detail.getByRole('button', { name: '標記為誤報' }).click()
  await expect(detail.getByRole('button', { name: '取消誤報標記' })).toBeVisible()
  await expect(detail.getByLabel('處理狀態')).toHaveValue('closed')
  await expect(detail.getByLabel('處理狀態')).toBeDisabled()

  await page.reload()
  await detail.getByRole('button', { name: '取消誤報標記' }).click()
  await detail.getByLabel('原因').fill('e2e 還原')
  await detail.getByRole('button', { name: '取消誤報標記' }).click()
  await expect(detail.getByRole('button', { name: '標記為誤報' })).toBeVisible()
  await expect(detail.getByLabel('處理狀態')).toHaveValue('investigating')
})

test('another session sees a change without reloading', async ({ page, browser }) => {
  await login(page)
  const detail = await openFirstAlert(page)
  const context = await browser.newContext()
  const other = await context.newPage()
  await login(other)
  await other.goto(new URL(page.url()).pathname)
  await expect(other.getByText('即時更新中', { exact: true })).toBeAttached()
  const status = other.getByLabel('處理狀態')
  await expect(status).toBeVisible()
  const next = await changeStatus(detail)
  await expect(status).toHaveValue(next)
  await context.close()
})

test('assistant answers from stored events and explains one', async ({ page }) => {
  await login(page)
  await page.getByRole('link', { name: 'AI 助手' }).click()
  await expect(page.getByTestId('ai-mode')).toContainText('模擬模式')
  await page.getByLabel('輸入問題').fill('過去 30 天有哪些未處理的事件？')
  await page.getByRole('button', { name: '送出問題' }).click()
  await expect(page.getByTestId('ai-answer')).toContainText(/共有 \d+ 個事件/)
  await page.getByTestId('ai-answer').getByRole('link').first().click()

  const detail = page.getByRole('complementary', { name: '警報詳情' })
  await detail.getByRole('button', { name: '分析這個警報' }).click()
  await expect(detail.getByTestId('ai-analysis')).toContainText('處理建議')
})

test('assigns an alert and filters by assignee', async ({ page }) => {
  await login(page)
  const detail = await openFirstAlert(page)
  const title = await detail.getByRole('heading').first().innerText()
  const assignee = detail.getByLabel('負責人')
  await assignee.selectOption({ index: 0 })
  await expect(assignee).toBeEnabled()
  await assignee.selectOption({ index: 1 })
  await expect(detail.getByText(/負責人改為/).first()).toBeVisible()
  await detail.getByRole('button', { name: '關閉詳情' }).click()

  await page.getByLabel('負責人篩選').selectOption({ index: 1 })
  await expect(page).toHaveURL(/assignee_id=/)
  await expect(page.getByTestId('alert-row').filter({ hasText: title })).toHaveCount(1)
  await page.getByTestId('alert-row').first().click()
  await assignee.selectOption('')
  await expect(detail.getByText('移除了負責人').first()).toBeVisible()
})

test('searches logs, shows one and analyses a selection', async ({ page }) => {
  await login(page)
  await page.getByRole('link', { name: '日誌', exact: true }).click()
  const rows = page.getByTestId('log-row')
  await expect(rows.first()).toBeVisible()
  await page.getByLabel('類別').selectOption('auth')
  await expect(page).toHaveURL(/category=auth/)
  await expect(rows.filter({ hasNotText: '身分驗證' })).toHaveCount(0)
  await rows.first().getByRole('button').click()
  await expect(page.getByRole('complementary', { name: '日誌詳情' })).toContainText('原始日誌')
  await page.getByRole('button', { name: '關閉詳情' }).click()

  await rows.nth(0).getByRole('checkbox').check()
  await rows.nth(1).getByRole('checkbox').check()
  await expect(page.getByTestId('selection-count')).toContainText('已選取 2 筆')
  await page.getByRole('button', { name: '用 AI 分析' }).click()
  await expect(page.getByTestId('ai-analysis')).toContainText('選取的 2 筆日誌')
  await rows.nth(1).getByRole('checkbox').uncheck()
  await expect(page.getByText('選取的日誌已變更')).toBeVisible()

  await page.getByLabel('搜尋日誌').fill('no-such-log-zzz')
  await expect(page.getByText('沒有符合條件的日誌')).toBeVisible()
})

test('an administrator manages a user, who can change the password but not administer', async ({
  page,
  browser,
}) => {
  const account = `e2e-${Date.now()}`
  const first = 'first-password-e2e'
  const second = 'second-password-e2e'
  await login(page)
  await page.getByRole('link', { name: '系統管理', exact: true }).click()
  await page.getByRole('button', { name: '新增使用者' }).click()
  const form = page.getByRole('form', { name: '新增使用者' })
  await form.getByLabel('帳號').fill(account)
  await form.getByLabel('顯示名稱').fill('瀏覽器測試')
  await form.getByLabel('初始密碼').fill(first)
  await form.getByRole('button', { name: '建立使用者' }).click()
  await expect(form).toBeHidden()

  const context = await browser.newContext()
  const other = await context.newPage()
  await login(other, account, first)
  await expect(other.getByRole('link', { name: '系統管理', exact: true })).toHaveCount(0)
  await other.goto('/admin/users')
  await expect(other.getByRole('heading', { name: '監控總覽' })).toBeVisible()
  await other.goto('/logs/import')
  await expect(other.getByText('只有管理員能匯入日誌')).toBeVisible()
  await other.getByRole('link', { name: '瀏覽器測試' }).click()
  await other.getByLabel('目前的密碼').fill(first)
  await other.getByLabel('新密碼').fill(second)
  await other.getByLabel('再輸入一次').fill(second)
  await other.getByRole('button', { name: '變更密碼' }).click()
  await expect(other.getByText('密碼已變更')).toBeVisible()
  await login(other, account, second)

  await page.getByRole('button', { name: `編輯 ${account}` }).click()
  await page.getByLabel('允許登入').uncheck()
  await page.getByRole('button', { name: '儲存變更' }).click()
  await expect(page.getByTestId('user-row').filter({ hasText: account })).toContainText('已停用')
  await other.goto('/')
  await expect(other.getByRole('heading', { name: '登入監控平台' })).toBeVisible()
  await context.close()

  await page.getByRole('link', { name: '審計日誌' }).click()
  await page.getByLabel('操作', { exact: true }).selectOption('user.update')
  const entry = page.getByTestId('audit-row').first()
  await expect(entry).toContainText('修改使用者')
  await entry.getByText('詳細資料').click()
  await expect(entry).toContainText('"active"')
})

test('imports logs, raises an alert and explains rejected imports', async ({ page }) => {
  // A new address each run, so the detections are never merged into those of an earlier run.
  const byte = () => 1 + Math.floor(Math.random() * 250)
  const ip = `10.${byte()}.${byte()}.${byte()}`
  const start = Date.now() - 10 * 60_000
  const attack = Array.from({ length: 20 }, (_, n) => {
    const at = new Date(start + n * 5_000)
    const month = at.toLocaleString('en-US', { month: 'short', timeZone: 'UTC' })
    const day = String(at.getUTCDate()).padStart(2)
    const time = at.toISOString().slice(11, 19)
    return `${month} ${day} ${time} e2e sshd[1]: Failed password for root from ${ip} port 52022 ssh2`
  }).join('\n')

  await login(page)
  await page.goto('/logs/import')
  const submit = page.getByRole('button', { name: '匯入並偵測' })
  const result = page.getByTestId('import-result')
  const upload = async (sourceType: string) => {
    await page
      .getByLabel('日誌檔案')
      .setInputFiles({ name: 'e2e-auth.log', mimeType: 'text/plain', buffer: Buffer.from(attack) })
    await page.getByLabel('來源類型').selectOption(sourceType)
    await page.getByLabel('日誌時區').selectOption('UTC')
    await submit.click()
  }
  await upload('web')
  await expect(page.getByRole('alert')).toContainText('第 1 行')
  await upload('ssh')
  await expect(result).toContainText('已寫入 20 筆日誌')
  await expect(result).toContainText(/新增 [1-9]\d* 個警報/)
  await expect(page.getByTestId('batch-row').first()).toContainText('e2e-auth.log')
  await upload('ssh')
  await expect(page.getByRole('alert')).toBeVisible()
  await expect(result).toBeHidden()

  await page.getByLabel('貼上日誌').check()
  await page.getByLabel('日誌內容').fill(`${attack.split('\n')[0]}\n\nnot a log line`)
  await submit.click()
  await expect(result).toContainText('已寫入 1 筆日誌')
  await expect(result).toContainText('1 筆無法解析')

  await page.goto(`/alerts?q=${ip}`)
  await expect(page.getByTestId('alert-row').first()).toContainText(ip)
  await page.goto(`/logs?q=${ip}`)
  await expect(page.getByTestId('log-total')).toContainText('21')
})
