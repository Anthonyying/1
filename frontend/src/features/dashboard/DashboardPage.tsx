import { keepPreviousData, useQuery, type UseQueryResult } from '@tanstack/react-query'
import { useMemo, useState, type ReactNode } from 'react'
import { Link, useNavigate, useSearchParams } from 'react-router'
import { request, type Query } from '../../api/client'
import { SEVERITIES, type Summary, type ThreatType, type TimelineItem, type Trend } from '../../api/types'
import { axisStyle, Chart, timeAxis, tooltipStyle } from '../../components/Chart'
import { SeverityBars, SeverityTag, StatusTag } from '../../components/Severity'
import { Empty, ErrorNote, Loading } from '../../components/States'
import { describeChange, formatBytes, formatNumber, formatTime, hoursAgo } from '../../lib/format'
import { eventTypeLabel, severityColor, severityLabel } from '../../lib/labels'

const RANGES = [
  { hours: 1, label: '1 小時' },
  { hours: 24, label: '24 小時' },
  { hours: 168, label: '7 天' },
  { hours: 720, label: '30 天' },
]

const TIMELINE_LIMIT = 500

/** Both ends are sent, so the range is an exact number of buckets with no sliver at the end. */
function useDashboard<T>(name: string, hours: number, extra: Query = {}) {
  return useQuery({
    queryKey: ['dashboard', name, hours],
    queryFn: () =>
      request<T>(`/dashboard/${name}`, { query: { from: hoursAgo(hours), to: hoursAgo(0), ...extra } }),
    placeholderData: keepPreviousData,
    // Log volume changes without an alert, so poll as well as listening to the socket.
    refetchInterval: 30_000,
  })
}

function Panel<T>({
  title,
  note,
  query,
  isEmpty,
  className = '',
  children,
}: {
  title: string
  note?: string
  query: UseQueryResult<T, Error>
  isEmpty: (data: T) => boolean
  className?: string
  children: (data: T) => ReactNode
}) {
  return (
    <section aria-label={title} className={`min-w-0 rounded-lg border border-line bg-panel p-4 ${className}`}>
      <h2>{title}</h2>
      {note && <p className="text-[13px] text-muted">{note}</p>}
      <div className="mt-3">
        {query.data === undefined ? (
          query.error ? (
            <ErrorNote error={query.error} onRetry={() => void query.refetch()} />
          ) : (
            <Loading />
          )
        ) : isEmpty(query.data) ? (
          <Empty title="這段時間沒有資料">匯入日誌或放寬時間範圍後，圖表會顯示在這裡。</Empty>
        ) : (
          children(query.data)
        )}
      </div>
    </section>
  )
}

function DataTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <details className="mt-2 text-sm">
      <summary className="text-muted">查看資料表</summary>
      <div className="mt-2 max-h-56 overflow-auto">
        <table className="w-full text-left tabular-nums">
          <thead className="text-muted">
            <tr>
              {head.map((cell) => (
                <th key={cell} className="py-1 pr-4 font-medium">
                  {cell}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {rows.map((row, index) => (
              <tr key={index} className="border-t border-line">
                {row.map((cell, column) => (
                  <td key={column} className="py-1 pr-4">
                    {cell}
                  </td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </details>
  )
}

function TrendChart<K extends string>({
  data,
  series,
  label,
  format = formatNumber,
}: {
  data: Trend<K>
  series: { key: K; name: string; color: string }[]
  label: string
  format?: (value: number) => string
}) {
  const option = useMemo(
    () => ({
      grid: { left: 8, right: 16, top: series.length > 1 ? 34 : 12, bottom: 4, containLabel: true },
      legend: {
        show: series.length > 1,
        top: 0,
        left: 0,
        icon: 'roundRect',
        itemWidth: 14,
        itemHeight: 3,
        itemGap: 24,
        textStyle: { color: '#9fb0bd' },
      },
      tooltip: { ...tooltipStyle, trigger: 'axis', valueFormatter: (value: number) => format(value) },
      xAxis: timeAxis,
      yAxis: {
        type: 'value',
        minInterval: 1,
        ...axisStyle,
        axisLine: { show: false },
        axisLabel: { ...axisStyle.axisLabel, formatter: format },
      },
      series: series.map(({ key, name, color }) => ({
        name,
        type: 'line',
        showSymbol: false,
        symbolSize: 8,
        color,
        lineStyle: { width: 2 },
        data: data.points.map((point) => [point.ts, point[key]]),
      })),
    }),
    [data, series, format],
  )
  return (
    <>
      <Chart option={option} height={240} label={label} />
      <DataTable
        head={['時間', ...series.map((item) => item.name)]}
        rows={data.points.map((point) => [
          formatTime(point.ts),
          ...series.map(({ key }) => format(point[key])),
        ])}
      />
    </>
  )
}

type TrafficKey = 'requests' | 'bytes_in' | 'bytes_out'
const requestSeries: { key: TrafficKey; name: string; color: string }[] = [
  { key: 'requests', name: '網站請求數', color: '#338ced' },
]
const byteSeries: { key: TrafficKey; name: string; color: string }[] = [
  { key: 'bytes_in', name: '流入', color: '#338ced' },
  { key: 'bytes_out', name: '流出', color: '#e76624' },
]
const loginSeries = [
  { key: 'failure' as const, name: '登入失敗', color: '#e76624' },
  { key: 'success' as const, name: '登入成功', color: '#338ced' },
  { key: 'anomalous' as const, name: '異常登入', color: '#00a888' },
]

/** Four lanes, one per level: when things happened and how bad they were, in one look. */
function TimelineChart({ data, hours, end }: { data: TimelineItem[]; hours: number; end: number }) {
  const navigate = useNavigate()
  const option = useMemo(
    () => ({
      grid: { left: 8, right: 16, top: 8, bottom: 4, containLabel: true },
      tooltip: {
        ...tooltipStyle,
        trigger: 'item',
        formatter: ({ data: point }: { data: { item: TimelineItem } }) =>
          [
            point.item.title,
            `${severityLabel[point.item.severity]}風險，${eventTypeLabel(point.item.event_type)}`,
            formatTime(point.item.last_seen),
            point.item.source_ip ?? '',
          ]
            .filter(Boolean)
            .join('\n'),
      },
      xAxis: { ...timeAxis, min: end - hours * 3_600_000, max: end },
      yAxis: {
        type: 'category',
        inverse: true,
        data: SEVERITIES.map((level) => severityLabel[level]),
        ...axisStyle,
        axisLine: { show: false },
        axisLabel: { color: '#e6edf2', fontSize: 13 },
        splitLine: { show: true, lineStyle: { color: '#23323e' } },
      },
      series: [
        {
          type: 'scatter',
          symbol: 'roundRect',
          symbolSize: [6, 26],
          cursor: 'pointer',
          data: data.map((item) => ({
            value: [item.last_seen, severityLabel[item.severity]],
            item,
            itemStyle: { color: severityColor[item.severity], borderColor: '#17222c', borderWidth: 1 },
          })),
        },
      ],
    }),
    [data, hours, end],
  )
  return (
    <>
      <Chart
        option={option}
        height={196}
        label="安全事件時間軸，依風險等級分列"
        onSelect={(point) => {
          const { alert_id } = (point as { item: TimelineItem }).item
          if (alert_id) void navigate(`/alerts/${alert_id}`)
        }}
      />
      {data.length === TIMELINE_LIMIT && (
        <p className="mt-1 text-[13px] text-muted">
          事件較多，圖上只顯示最新的 {formatNumber(TIMELINE_LIMIT)} 個。
        </p>
      )}
    </>
  )
}

function ThreatTypes({ data }: { data: ThreatType[] }) {
  const largest = Math.max(...data.map((row) => row.count))
  return (
    <ul className="space-y-3">
      {data.map((row) => (
        <li key={row.event_type}>
          <Link
            to={`/alerts?event_type=${encodeURIComponent(row.event_type)}`}
            className="group block text-sm"
          >
            <span className="flex justify-between gap-3">
              <span className="min-w-0 break-words group-hover:underline">
                {eventTypeLabel(row.event_type)}
              </span>
              <span className="tabular-nums">{formatNumber(row.count)}</span>
            </span>
            <span
              className="mt-1 block h-2 rounded-r bg-accent"
              style={{ width: `${Math.max(1, (row.count / largest) * 100)}%` }}
            />
          </Link>
        </li>
      ))}
    </ul>
  )
}

function Overview({ data }: { data: Summary }) {
  return (
    <div className="grid gap-x-10 gap-y-4 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-end">
      <div>
        <p className="text-2xl leading-snug font-semibold">
          {data.open_alerts === 0 ? (
            '目前沒有未解決的警報'
          ) : (
            <>
              <Link
                className="underline decoration-line underline-offset-4 hover:decoration-muted"
                to="/alerts?status=open&status=investigating"
              >
                {formatNumber(data.open_alerts)} 個警報尚未解決
              </Link>
              {data.open_critical_alerts > 0 &&
                `，其中 ${formatNumber(data.open_critical_alerts)} 個屬於嚴重等級`}
            </>
          )}
        </p>
        <p className="mt-1 text-sm text-muted">
          這段時間偵測到 {formatNumber(data.total_events)} 個安全事件，
          {describeChange(data.total_events, data.previous_events)}。共收到 {formatNumber(data.log_count)}{' '}
          筆日誌。
        </p>
      </div>
      <dl className="grid grid-cols-4 divide-x divide-line">
        {SEVERITIES.map((level) => (
          <div key={level} className="flex flex-col-reverse px-3 first:pl-0 sm:px-5">
            <dt className="flex items-center gap-1.5 text-sm text-muted">
              <SeverityBars severity={level} />
              {severityLabel[level]}
            </dt>
            <dd>
              <Link
                to={`/alerts?severity=${level}`}
                className="text-2xl font-semibold hover:underline"
                data-testid={`count-${level}`}
              >
                {formatNumber(data.by_severity[level])}
              </Link>
            </dd>
          </div>
        ))}
      </dl>
    </div>
  )
}

export default function DashboardPage() {
  const [params, setParams] = useSearchParams()
  const requested = Number(params.get('hours'))
  const hours = RANGES.some((range) => range.hours === requested) ? requested : 24
  const summary = useDashboard<Summary>('summary', hours)
  const traffic = useDashboard<Trend<TrafficKey>>('traffic', hours)
  const logins = useDashboard<Trend<'failure' | 'success' | 'anomalous'>>('logins', hours)
  const threats = useDashboard<ThreatType[]>('threat-types', hours)
  const timeline = useDashboard<TimelineItem[]>('timeline', hours, { limit: TIMELINE_LIMIT })
  const [measure, setMeasure] = useState<'requests' | 'bytes'>('requests')

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1>監控總覽</h1>
        <div role="group" aria-label="時間範圍" className="flex rounded-md border border-line p-0.5">
          {RANGES.map((range) => (
            <button
              key={range.hours}
              type="button"
              aria-pressed={range.hours === hours}
              onClick={() => setParams({ hours: String(range.hours) }, { replace: true })}
              className={`rounded px-3 py-1 text-sm ${range.hours === hours ? 'bg-raised text-ink' : 'text-muted hover:text-ink'}`}
            >
              {range.label}
            </button>
          ))}
        </div>
      </div>
      {summary.data ? (
        <Overview data={summary.data} />
      ) : summary.error ? (
        <ErrorNote error={summary.error} onRetry={() => void summary.refetch()} />
      ) : (
        <Loading />
      )}
      <Panel
        title="安全事件時間軸"
        note="每一格是一個事件。點選可開啟對應的警報，低風險事件不會建立警報。"
        query={timeline}
        isEmpty={(data) => data.length === 0}
      >
        {(data) => <TimelineChart data={data} hours={hours} end={timeline.dataUpdatedAt} />}
      </Panel>
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel
          title="流量趨勢"
          className="lg:col-span-2"
          query={traffic}
          isEmpty={(data) =>
            data.points.every((point) => point.requests + point.bytes_in + point.bytes_out === 0)
          }
        >
          {(data) => (
            <>
              <div role="group" aria-label="流量單位" className="mb-2 flex gap-1.5">
                {(
                  [
                    ['requests', '請求數'],
                    ['bytes', '資料量'],
                  ] as const
                ).map(([value, name]) => (
                  <button
                    key={value}
                    type="button"
                    aria-pressed={measure === value}
                    onClick={() => setMeasure(value)}
                    className={`rounded border px-2.5 py-0.5 text-sm ${measure === value ? 'border-accent bg-accent/20 text-ink' : 'border-line text-muted hover:text-ink'}`}
                  >
                    {name}
                  </button>
                ))}
              </div>
              {measure === 'requests' ? (
                <TrendChart data={data} series={requestSeries} label="網站請求數趨勢" />
              ) : (
                <TrendChart
                  data={data}
                  series={byteSeries}
                  label="流入與流出資料量趨勢"
                  format={formatBytes}
                />
              )}
            </>
          )}
        </Panel>
        <Panel title="威脅類型" query={threats} isEmpty={(data) => data.length === 0}>
          {(data) => <ThreatTypes data={data} />}
        </Panel>
        <Panel
          title="登入趨勢"
          note="登入失敗突然增加，可能代表有人在猜密碼。"
          className="lg:col-span-2"
          query={logins}
          isEmpty={(data) =>
            data.points.every((point) => point.failure + point.success + point.anomalous === 0)
          }
        >
          {(data) => <TrendChart data={data} series={loginSeries} label="登入失敗、成功與異常次數趨勢" />}
        </Panel>
        <Panel title="最新事件" query={timeline} isEmpty={(data) => data.length === 0}>
          {(data) => (
            <ul className="divide-y divide-line text-sm">
              {data.slice(0, 6).map((item) => (
                <li key={item.id} className="py-2 first:pt-0">
                  {item.alert_id ? (
                    <Link to={`/alerts/${item.alert_id}`} className="block break-words hover:underline">
                      {item.title}
                    </Link>
                  ) : (
                    <span className="block break-words">{item.title}</span>
                  )}
                  <span className="mt-1 flex flex-wrap items-center gap-x-3 text-[13px] text-muted">
                    <SeverityTag severity={item.severity} />
                    {item.alert_status && <StatusTag status={item.alert_status} />}
                    {formatTime(item.last_seen)}
                  </span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  )
}
