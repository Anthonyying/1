import { expect, test, type Page } from '@playwright/test'
import { readFile } from 'node:fs/promises'

const username = process.env.E2E_USERNAME ?? 'admin'
const password = process.env.E2E_PASSWORD ?? ''

async function openReports(page: Page) {
  await page.goto('/')
  await page.getByLabel('使用者名稱').fill(username)
  await page.getByLabel('密碼').fill(password)
  await page.getByRole('button', { name: '登入' }).click()
  await page.getByRole('link', { name: '報告中心' }).click()
  await expect(page.getByRole('heading', { name: '報告中心' })).toBeVisible()
}

for (const type of ['每日安全報告', '威脅分析報告', '異常登入報告', 'IP 風險分析']) {
  test(`generates and downloads: ${type}`, async ({ page }) => {
    await openReports(page)
    await page.getByRole('radio', { name: type }).check()
    if (type !== '每日安全報告') await page.getByRole('button', { name: '過去 7 天' }).click()
    const created = page.waitForResponse((r) => r.request().method() === 'POST' && r.url().endsWith('/reports'))
    await page.getByRole('button', { name: '產生報告' }).click()
    const report = await (await created).json()
    await expect(page.getByRole('heading', { level: 1, name: report.title })).toBeVisible()
    for (const section of report.sections)
      await expect(page.getByRole('region', { name: section.title, exact: true })).toBeVisible()

    for (const [format, start] of [
      ['PDF', '%PDF-'],
      ['CSV', '\ufeff報告,'],
    ]) {
      const saving = page.waitForEvent('download')
      await page.getByRole('button', { name: `下載 ${format}` }).click()
      const file = await saving
      expect(file.suggestedFilename()).toBe(`${report.title.replaceAll(' ', '_')}.${format.toLowerCase()}`)
      expect((await readFile(await file.path())).toString('utf8').startsWith(start)).toBe(true)
    }

    await page.getByRole('link', { name: '返回報告列表' }).click()
    await page.getByLabel('報告類型').selectOption({ label: type })
    await expect(page.getByTestId('report-row').first()).toContainText(report.title)
    await expect(page.getByTestId('report-row').filter({ hasNotText: type })).toHaveCount(0)
  })
}

test('refuses an unusable period before sending it', async ({ page }) => {
  await openReports(page)
  await page.getByRole('radio', { name: '威脅分析報告' }).check()
  await page.getByLabel('開始日期').fill('2020-01-01')
  await expect(page.getByText('一份報告最多包含 31 天。')).toBeVisible()
  await expect(page.getByRole('button', { name: '產生報告' })).toBeDisabled()
})

test('says so when a report does not exist', async ({ page }) => {
  await openReports(page)
  await page.goto('/reports/00000000-0000-0000-0000-000000000000')
  await expect(page.getByText('找不到這份報告')).toBeVisible()
})
