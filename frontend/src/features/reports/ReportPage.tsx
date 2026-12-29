import { useMutation, useQuery } from '@tanstack/react-query'
import { useMemo, type ReactNode } from 'react'
import { Link, useParams } from 'react-router'
import { download, request } from '../../api/client'
import type {
  AlertStatus,
  Report,
  ReportColumn,
  ReportSection,
  ReportValue,
  ReportValueType,
  Severity,
} from '../../api/types'
import { axisStyle, Chart, timeAxis, tooltipStyle } from '../../components/Chart'
import { SeverityTag, StatusTag } from '../../components/Severity'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { formatBytes, formatNumber } from '../../lib/format'
import { detectorLabel, eventTypeLabel, severityColor } from '../../lib/labels'

const SERIES_COLORS = ['#338ced', '#e76624', '#00a888']
const NUMERIC: ReportValueType[] = ['number', 'bytes', 'percent']

function timeFormat(timeZone: string) {
  // The report's own zone, so the page shows the same times as the PDF.
  const format = new Intl.DateTimeFormat('zh-TW', {
    timeZone,
    year: 'numeric',
    month: '2-digit',
    day: '2-digit',
    hour: '2-digit',
    minute: '2-digit',
    hourCycle: 'h23',
  })
  return (iso: string) => format.format(new Date(iso))
}
type FormatTime = ReturnType<typeof timeFormat>

function formatFigure(value: number, type: ReportValueType): string {
  if (type === 'bytes') return formatBytes(value)
  return type === 'percent' ? `${value}%` : formatNumber(value)
}

function Cell({ value, column, time }: { value: ReportValue; column: ReportColumn; time: FormatTime }) {
  if (value === null || value === '') return <span className="text-muted">無</span>
  if (typeof value === 'number') return formatFigure(value, column.type)
  switch (column.type) {
    case 'time':
      return time(value)
    case 'severity':
      return <SeverityTag severity={value as Severity} />
    case 'alert_status':
      return <StatusTag status={value as AlertStatus} />
    case 'event_type':
      return eventTypeLabel(value)
    case 'detector':
      return detectorLabel(value)
  }
  if (column.key === 'source_ip')
    return (
      <Link to={`/alerts?q=${encodeURIComponent(value)}`} className="hover:underline">
        {value}
      </Link>
    )
  return value
}

function SectionTable({ section, time }: { section: ReportSection; time: FormatTime }) {
  const align = (column: ReportColumn) =>
    NUMERIC.includes(column.type) ? 'text-right tabular-nums' : 'text-left'
  const size = (column: ReportColumn) => {
    if (column.type === 'time') return 'whitespace-nowrap tabular-nums'
    return ['title', 'reasons', 'steps'].includes(column.key)
      ? 'min-w-40 break-words whitespace-pre-line'
      : 'max-w-60 break-words'
  }
  return (
    // Focusable, so a keyboard can scroll it too.
    <div className="max-h-[32rem] overflow-auto" tabIndex={0} role="group" aria-label={`${section.title}表格`}>
      <table className="w-full text-sm">
        <thead className="sticky top-0 bg-panel text-muted">
          <tr>
            {section.columns.map((column) => (
              <th
                key={column.key}
                className={`py-1.5 pr-5 font-medium whitespace-nowrap ${align(column)}`}
              >
                {column.label}
              </th>
            ))}
          </tr>
        </thead>
        <tbody>
          {section.rows.map((row, index) => (
            <tr key={index} className="border-t border-line align-top">
              {section.columns.map((column) => (
                <td key={column.key} className={`py-1.5 pr-5 ${align(column)} ${size(column)}`}>
                  <Cell value={row[column.key] ?? null} column={column} time={time} />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}

function SectionChart({ section, time }: { section: ReportSection; time: FormatTime }) {
  const option = useMemo(() => {
    const [timeColumn, ...series] = section.columns
    const format = (value: number) => formatFigure(value, series[0].type)
    const stacked = section.chart === 'stacked'
    // Categories in the report's zone; a time axis would use the browser's.
    const times = section.rows.map((row) => time(String(row[timeColumn.key])))
    const daily = times.length > 1 && new Set(times.map((text) => text.slice(-5))).size === 1
    return {
      grid: { left: 8, right: 16, top: 34, bottom: 4, containLabel: true },
      legend: {
        top: 0,
        left: 0,
        icon: 'roundRect',
        itemWidth: 14,
        itemHeight: stacked ? 10 : 3,
        itemGap: 24,
        textStyle: { color: '#9fb0bd' },
      },
      tooltip: { ...tooltipStyle, trigger: 'axis', valueFormatter: format },
      xAxis: {
        ...timeAxis,
        type: 'category',
        boundaryGap: stacked,
        data: times,
        axisLabel: {
          ...axisStyle.axisLabel,
          formatter: (text: string) => (daily ? text.slice(5, 10) : text.slice(-5)),
        },
      },
      yAxis: {
        type: 'value',
        minInterval: 1,
        ...axisStyle,
        axisLine: { show: false },
        axisLabel: { ...axisStyle.axisLabel, formatter: format },
      },
      series: series.map((column, index) => ({
        name: column.label,
        type: stacked ? 'bar' : 'line',
        stack: stacked ? 'total' : undefined,
        barMaxWidth: 24,
        showSymbol: false,
        symbolSize: 8,
        lineStyle: { width: 2 },
        color: stacked ? severityColor[column.key as Severity] : SERIES_COLORS[index],
        itemStyle: stacked ? { borderColor: '#17222c', borderWidth: 1 } : undefined,
        data: section.rows.map((row) => row[column.key]),
      })),
    }
  }, [section, time])
  return (
    <>
      <Chart option={option} height={240} label={`${section.title}圖表`} />
      <details className="mt-2 text-sm">
        <summary className="text-muted">查看資料表</summary>
        <SectionTable section={section} time={time} />
      </details>
    </>
  )
}

function Section({ section, time }: { section: ReportSection; time: FormatTime }) {
  const empty = section.chart
    ? section.rows.every((row) => section.columns.slice(1).every((column) => !row[column.key]))
    : section.rows.length === 0
  let body: ReactNode
  if (empty) body = <p className="text-sm text-muted">這段期間沒有資料。</p>
  else if (section.chart) body = <SectionChart section={section} time={time} />
  else body = <SectionTable section={section} time={time} />
  return (
    <section aria-label={section.title} className="min-w-0 rounded-lg border border-line bg-panel p-4">
      <h2>{section.title}</h2>
      {section.note && !empty && <p className="text-[13px] text-muted">{section.note}</p>}
      <div className="mt-3">{body}</div>
    </section>
  )
}

function Content({ report }: { report: Report }) {
  const time = useMemo(() => timeFormat(report.timezone), [report.timezone])
  const save = useMutation({
    mutationFn: (format: 'pdf' | 'csv') =>
      download(`/reports/${report.id}/download`, `${report.title.replaceAll(' ', '_')}.${format}`, {
        format,
      }),
  })
  return (
    <>
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div>
          <h1>{report.title}</h1>
          <p className="mt-1 text-sm text-muted">
            期間 {time(report.period_start)} 至 {time(report.period_end)}（{report.timezone} 時間）
            <br />
            {report.created_by?.display_name ?? '系統自動'}於 {time(report.created_at)} 產生
          </p>
        </div>
        <div className="flex gap-2">
          {(['pdf', 'csv'] as const).map((format) => (
            <button
              key={format}
              type="button"
              className={`btn ${format === 'pdf' ? 'btn-primary' : ''}`}
              disabled={save.isPending}
              onClick={() => save.mutate(format)}
            >
              {save.isPending && save.variables === format ? '準備中…' : `下載 ${format.toUpperCase()}`}
            </button>
          ))}
        </div>
      </div>
      {save.error && <ErrorNote error={save.error} />}
      {report.warnings.map((warning) => (
        <p
          key={warning}
          role="note"
          className="rounded-md border border-medium/60 bg-medium/10 px-4 py-3 text-sm"
        >
          {warning}
        </p>
      ))}
      <p className="max-w-[70ch]">{report.summary}</p>
      <dl className="grid grid-cols-2 gap-x-6 gap-y-4 sm:grid-cols-3 lg:grid-cols-5">
        {report.metrics.map((metric) => (
          <div key={metric.label} className="flex flex-col-reverse justify-end border-t border-line pt-2">
            <dt className="text-sm text-muted">{metric.label}</dt>
            <dd className="text-2xl font-semibold">{formatFigure(metric.value, metric.type)}</dd>
          </div>
        ))}
      </dl>
      {report.sections.map((section) => (
        <Section key={section.title} section={section} time={time} />
      ))}
    </>
  )
}

export default function ReportPage() {
  const { reportId } = useParams()
  const report = useQuery({
    queryKey: ['reports', 'detail', reportId],
    queryFn: () => request<Report>(`/reports/${reportId}`),
    // A report is a snapshot and never changes.
    staleTime: Infinity,
  })
  return (
    <div className="space-y-4">
      <Link to="/reports" className="text-sm text-muted hover:text-ink">
        返回報告列表
      </Link>
      {report.isPending && <Loading label="正在載入報告" />}
      {report.error &&
        ('status' in report.error && (report.error.status === 404 || report.error.status === 422) ? (
          <Empty title="找不到這份報告">連結可能不完整。</Empty>
        ) : (
          <ErrorNote error={report.error} onRetry={() => void report.refetch()} />
        ))}
      {report.data && <Content report={report.data} />}
    </div>
  )
}
