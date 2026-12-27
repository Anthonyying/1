const dateTime = new Intl.DateTimeFormat("zh-TW", {
  month: "2-digit",
  day: "2-digit",
  hour: "2-digit",
  minute: "2-digit",
  hour12: false,
});
const number = new Intl.NumberFormat("zh-TW");

export const formatTime = (iso: string) => dateTime.format(new Date(iso));
export const formatNumber = (value: number) => number.format(value);

/** Sentence comparing this period with the one before it. */
export function describeChange(current: number, previous: number): string {
  if (previous === 0) return current === 0 ? "與前一時段相同" : "前一時段沒有警報";
  const percent = Math.round(((current - previous) / previous) * 100);
  if (percent === 0) return "與前一時段相同";
  return `比前一時段${percent > 0 ? "多" : "少"} ${Math.abs(percent)}%`;
}
