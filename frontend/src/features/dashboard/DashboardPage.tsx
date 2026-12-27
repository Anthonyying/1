import { keepPreviousData, useQuery, type UseQueryResult } from "@tanstack/react-query";
import { useMemo, type ReactNode } from "react";
import { Link, useNavigate, useSearchParams } from "react-router";
import { request } from "../../api/client";
import { SEVERITIES, type Summary, type ThreatType, type Timeline, type TimelineItem, type Trend } from "../../api/types";
import { axisStyle, Chart, tooltipStyle } from "../../components/Chart";
import { SeverityBars, SeverityTag, StatusTag } from "../../components/Severity";
import { Empty, ErrorNote, Loading } from "../../components/States";
import { describeChange, formatNumber, formatTime } from "../../lib/format";
import { alertTypeLabel, severityColor, severityLabel } from "../../lib/labels";

const RANGES = [
  { hours: 1, label: "1 小時" },
  { hours: 24, label: "24 小時" },
  { hours: 168, label: "7 天" },
  { hours: 720, label: "30 天" },
];

function useDashboard<T>(name: string, hours: number) {
  return useQuery({
    queryKey: ["dashboard", name, hours],
    queryFn: () => request<T>(`/dashboard/${name}`, { query: { hours } }),
    placeholderData: keepPreviousData,
    // Log volume changes without an alert, so poll as well as listening to the socket.
    refetchInterval: 30_000,
  });
}

function Panel<T>({ title, note, query, isEmpty, className = "", children }: {
  title: string;
  note?: string;
  query: UseQueryResult<T, Error>;
  isEmpty: (data: T) => boolean;
  className?: string;
  children: (data: T) => ReactNode;
}) {
  return (
    <section aria-label={title} className={`min-w-0 rounded-lg border border-line bg-panel p-4 ${className}`}>
      <h2>{title}</h2>
      {note && <p className="text-[13px] text-muted">{note}</p>}
      <div className="mt-3">
        {query.data === undefined
          ? query.error ? <ErrorNote error={query.error} onRetry={() => void query.refetch()} /> : <Loading />
          : isEmpty(query.data) ? <Empty title="這段時間沒有資料">匯入日誌或放寬時間範圍後，圖表會顯示在這裡。</Empty> : children(query.data)}
      </div>
    </section>
  );
}

function DataTable({ head, rows }: { head: string[]; rows: (string | number)[][] }) {
  return (
    <details className="mt-2 text-sm">
      <summary className="text-muted">查看資料表</summary>
      <div className="mt-2 max-h-56 overflow-auto">
        <table className="w-full text-left tabular-nums">
          <thead className="text-muted"><tr>{head.map((cell) => <th key={cell} className="py-1 pr-4 font-medium">{cell}</th>)}</tr></thead>
          <tbody>{rows.map((row, index) => <tr key={index} className="border-t border-line">{row.map((cell, column) => <td key={column} className="py-1 pr-4">{cell}</td>)}</tr>)}</tbody>
        </table>
      </div>
    </details>
  );
}

function TrendChart<K extends string>({ data, series, label }: {
  data: Trend<K>;
  series: { key: K; name: string; color: string }[];
  label: string;
}) {
  const option = useMemo(() => ({
    grid: { left: 8, right: 16, top: 34, bottom: 4, containLabel: true },
    legend: { top: 0, left: 0, icon: "roundRect", itemWidth: 14, itemHeight: 3, textStyle: { color: "#9fb0bd" } },
    tooltip: { ...tooltipStyle, trigger: "axis" },
    xAxis: { type: "time", ...axisStyle, splitLine: { show: false } },
    yAxis: { type: "value", minInterval: 1, ...axisStyle, axisLine: { show: false } },
    series: series.map(({ key, name, color }) => ({
      name, type: "line", showSymbol: false, symbolSize: 8, color, lineStyle: { width: 2 },
      data: data.points.map((point) => [point.time, point[key]]),
    })),
  }), [data, series]);
  return (
    <>
      <Chart option={option} height={240} label={label} />
      <DataTable head={["時間", ...series.map((item) => item.name)]}
        rows={data.points.map((point) => [formatTime(point.time), ...series.map(({ key }) => formatNumber(point[key]))])} />
    </>
  );
}

const trafficSeries = [
  { key: "web_requests" as const, name: "網站請求", color: "#338ced" },
  { key: "other_logs" as const, name: "其他日誌", color: "#e76624" },
];
const loginSeries = [
  { key: "failed" as const, name: "登入失敗", color: "#e76624" },
  { key: "succeeded" as const, name: "登入成功", color: "#338ced" },
];

/** Four lanes, one per level: when things happened and how bad they were, in one look. */
function TimelineChart({ data }: { data: Timeline }) {
  const navigate = useNavigate();
  const option = useMemo(() => ({
    grid: { left: 8, right: 16, top: 8, bottom: 4, containLabel: true },
    tooltip: {
      ...tooltipStyle,
      trigger: "item",
      formatter: ({ data: point }: { data: { item: TimelineItem } }) =>
        [point.item.title, `${severityLabel[point.item.severity]}風險，${alertTypeLabel(point.item.alert_type)}`, formatTime(point.item.occurred_at), point.item.source_ip ?? ""].filter(Boolean).join("\n"),
    },
    xAxis: { type: "time", min: data.start, max: data.end, ...axisStyle, splitLine: { show: false } },
    yAxis: { type: "category", inverse: true, data: SEVERITIES.map((level) => severityLabel[level]), ...axisStyle, axisLine: { show: false }, axisLabel: { color: "#e6edf2", fontSize: 13 }, splitLine: { show: true, lineStyle: { color: "#23323e" } } },
    series: [{
      type: "scatter", symbol: "roundRect", symbolSize: [6, 26], cursor: "pointer",
      data: data.items.map((item) => ({
        value: [item.occurred_at, severityLabel[item.severity]], item,
        itemStyle: { color: severityColor[item.severity], borderColor: "#17222c", borderWidth: 1 },
      })),
    }],
  }), [data]);
  return (
    <>
      <Chart option={option} height={196} label="安全事件時間軸，依風險等級分列"
        onSelect={(point) => void navigate(`/alerts/${(point as { item: TimelineItem }).item.alert_id}`)} />
      {data.total > data.items.length && <p className="mt-1 text-[13px] text-muted">圖上是最新的 {formatNumber(data.items.length)} 個警報，這段時間共有 {formatNumber(data.total)} 個。</p>}
    </>
  );
}

function ThreatTypes({ data }: { data: ThreatType[] }) {
  const largest = Math.max(...data.map((row) => row.count));
  return (
    <ul className="space-y-3">
      {data.map((row) => (
        <li key={row.alert_type}>
          <Link to={`/alerts?alert_type=${encodeURIComponent(row.alert_type)}`} className="group block text-sm">
            <span className="flex justify-between gap-3">
              <span className="min-w-0 break-words group-hover:underline">{alertTypeLabel(row.alert_type)}</span>
              <span className="tabular-nums">{formatNumber(row.count)}</span>
            </span>
            <span className="mt-1 block h-2 rounded-r bg-accent" style={{ width: `${Math.max(1, (row.count / largest) * 100)}%` }} />
          </Link>
        </li>
      ))}
    </ul>
  );
}

function Overview({ data }: { data: Summary }) {
  return (
    <div className="grid gap-x-10 gap-y-4 lg:grid-cols-[minmax(0,1fr)_auto] lg:items-end">
      <div>
        <p className="text-2xl leading-snug font-semibold">
          {data.unresolved_total === 0
            ? "目前沒有未解決的警報"
            : <><Link className="underline decoration-line underline-offset-4 hover:decoration-muted" to="/alerts?status=open&status=investigating">{formatNumber(data.unresolved_total)} 個警報尚未解決</Link>{data.unresolved_critical > 0 && `，其中 ${formatNumber(data.unresolved_critical)} 個屬於嚴重等級`}</>}
        </p>
        <p className="mt-1 text-sm text-muted">
          這段時間新增 {formatNumber(data.alerts_total)} 個警報，{describeChange(data.alerts_total, data.previous_total)}。共分析 {formatNumber(data.logs_total)} 筆日誌。
        </p>
      </div>
      <dl className="grid grid-cols-4 divide-x divide-line">
        {SEVERITIES.map((level) => (
          <div key={level} className="flex flex-col-reverse px-3 first:pl-0 sm:px-5">
            <dt className="flex items-center gap-1.5 text-sm text-muted"><SeverityBars severity={level} />{severityLabel[level]}</dt>
            <dd><Link to={`/alerts?severity=${level}`} className="text-2xl font-semibold hover:underline" data-testid={`count-${level}`}>{formatNumber(data.by_severity[level])}</Link></dd>
          </div>
        ))}
      </dl>
    </div>
  );
}

export default function DashboardPage() {
  const [params, setParams] = useSearchParams();
  const requested = Number(params.get("hours"));
  const hours = RANGES.some((range) => range.hours === requested) ? requested : 24;
  const summary = useDashboard<Summary>("summary", hours);
  const traffic = useDashboard<Trend<"web_requests" | "other_logs">>("traffic-trend", hours);
  const logins = useDashboard<Trend<"failed" | "succeeded">>("login-trend", hours);
  const threats = useDashboard<ThreatType[]>("threat-types", hours);
  const timeline = useDashboard<Timeline>("timeline", hours);

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <h1>監控總覽</h1>
        <div role="group" aria-label="時間範圍" className="flex rounded-md border border-line p-0.5">
          {RANGES.map((range) => (
            <button key={range.hours} type="button" aria-pressed={range.hours === hours}
              onClick={() => setParams({ hours: String(range.hours) }, { replace: true })}
              className={`rounded px-3 py-1 text-sm ${range.hours === hours ? "bg-raised text-ink" : "text-muted hover:text-ink"}`}>
              {range.label}
            </button>
          ))}
        </div>
      </div>
      {summary.data ? <Overview data={summary.data} /> : summary.error ? <ErrorNote error={summary.error} onRetry={() => void summary.refetch()} /> : <Loading />}
      <Panel title="安全事件時間軸" note="每一格是一個警報，點選可查看詳情。" query={timeline} isEmpty={(data) => data.items.length === 0}>
        {(data) => <TimelineChart data={data} />}
      </Panel>
      <div className="grid gap-4 lg:grid-cols-3">
        <Panel title="流量趨勢" note="以收到的日誌筆數計算" className="lg:col-span-2" query={traffic} isEmpty={(data) => data.points.every((point) => point.web_requests + point.other_logs === 0)}>
          {(data) => <TrendChart data={data} series={trafficSeries} label="網站請求與其他日誌數量趨勢" />}
        </Panel>
        <Panel title="威脅類型" query={threats} isEmpty={(data) => data.length === 0}>
          {(data) => <ThreatTypes data={data} />}
        </Panel>
        <Panel title="登入趨勢" note="登入失敗突然增加，可能代表有人在猜密碼。" className="lg:col-span-2" query={logins} isEmpty={(data) => data.points.every((point) => point.failed + point.succeeded === 0)}>
          {(data) => <TrendChart data={data} series={loginSeries} label="登入失敗與成功次數趨勢" />}
        </Panel>
        <Panel title="最新警報" query={timeline} isEmpty={(data) => data.items.length === 0}>
          {(data) => (
            <ul className="divide-y divide-line text-sm">
              {data.items.slice(0, 6).map((item) => (
                <li key={item.alert_id} className="py-2 first:pt-0">
                  <Link to={`/alerts/${item.alert_id}`} className="block break-words hover:underline">{item.title}</Link>
                  <span className="mt-1 flex flex-wrap items-center gap-x-3 text-[13px] text-muted"><SeverityTag severity={item.severity} /><StatusTag status={item.status} />{formatTime(item.occurred_at)}</span>
                </li>
              ))}
            </ul>
          )}
        </Panel>
      </div>
    </div>
  );
}
