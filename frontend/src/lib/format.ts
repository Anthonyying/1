const dateTime = new Intl.DateTimeFormat('zh-TW', {
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  hour12: false,
})
const exact = new Intl.DateTimeFormat('zh-TW', {
  year: 'numeric',
  month: '2-digit',
  day: '2-digit',
  hour: '2-digit',
  minute: '2-digit',
  second: '2-digit',
  hour12: false,
})
const number = new Intl.NumberFormat('zh-TW')

export const formatTime = (iso: string) => dateTime.format(new Date(iso))
/** With year and seconds, for log and audit entries. */
export const formatExact = (iso: string) => exact.format(new Date(iso))
export const formatNumber = (value: number) => number.format(value)

export const hoursAgo = (hours: number) => new Date(Date.now() - hours * 3_600_000).toISOString()

const UNITS = ['B', 'KB', 'MB', 'GB', 'TB']
export function formatBytes(bytes: number): string {
  const power = bytes < 1 ? 0 : Math.min(UNITS.length - 1, Math.floor(Math.log2(bytes) / 10))
  const value = bytes / 1024 ** power
  return `${value.toFixed(power === 0 || value >= 100 ? 0 : 1)} ${UNITS[power]}`
}

/** Sentence comparing this period with the one before it. */
export function describeChange(current: number, previous: number): string {
  if (previous === 0) return current === 0 ? '與前一時段相同' : '前一時段沒有事件'
  const percent = Math.round(((current - previous) / previous) * 100)
  if (percent === 0) return '與前一時段相同'
  return `比前一時段${percent > 0 ? '多' : '少'} ${Math.abs(percent)}%`
}
