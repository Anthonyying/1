/** Days are calendar days in the browser's time zone, written as YYYY-MM-DD like a date input. */

export function toDay(date: Date): string {
  const pad = (value: number) => String(value).padStart(2, '0')
  return `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}`
}

function midnight(day: string, offset = 0): Date {
  const [year, month, date] = day.split('-').map(Number) as [number, number, number]
  // The constructor handles month ends and daylight saving; adding 24 hours would not.
  return new Date(year, month - 1, date + offset)
}

export const addDays = (day: string, days: number) => toDay(midnight(day, days))

/** Whole days, both included. */
export function toPeriod(first: string, last: string): { from: string; to: string } {
  return { from: midnight(first).toISOString(), to: midnight(last, 1).toISOString() }
}

export const MAX_DAYS = 31

export function periodError(first: string, last: string, today: string): string | null {
  if (!first || !last) return '請選擇日期。'
  if (first > last) return '開始日期不能晚於結束日期。'
  if (last > today) return '不能選擇未來的日期。'
  if (addDays(first, MAX_DAYS - 1) < last) return `一份報告最多包含 ${MAX_DAYS} 天。`
  return null
}
