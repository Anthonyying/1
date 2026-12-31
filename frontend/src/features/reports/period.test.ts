import { expect, it } from 'vitest'
import { addDays, periodError, toPeriod } from './period'

it('moves across month and year ends', () => {
  expect(addDays('2026-12-31', 1)).toBe('2027-01-01')
  expect(addDays('2028-03-01', -1)).toBe('2028-02-29')
})

it('covers the whole last day', () => {
  const { from, to } = toPeriod('2026-12-28', '2026-12-28')
  expect(Date.parse(to) - Date.parse(from)).toBe(24 * 3_600_000)
  expect(new Date(from).getHours()).toBe(0)
})

it('explains an unusable period', () => {
  const today = '2026-12-29'
  expect(periodError('2026-12-01', '2026-12-29', today)).toBeNull()
  expect(periodError('2026-11-29', '2026-12-29', today)).toBeNull()
  expect(periodError('2026-11-28', '2026-12-29', today)).toContain('31 天')
  expect(periodError('2026-12-29', '2026-12-28', today)).toContain('不能晚於')
  expect(periodError('2026-12-29', '2026-12-30', today)).toContain('未來')
  expect(periodError('', '2026-12-28', today)).toContain('請選擇')
})
