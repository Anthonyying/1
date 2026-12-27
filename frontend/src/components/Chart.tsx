import { BarChart, LineChart, ScatterChart } from 'echarts/charts'
import { GridComponent, LegendComponent, TooltipComponent } from 'echarts/components'
import { init, use as register, type EChartsCoreOption } from 'echarts/core'
import { SVGRenderer } from 'echarts/renderers'
import { useEffect, useRef } from 'react'

register([BarChart, LineChart, ScatterChart, GridComponent, LegendComponent, TooltipComponent, SVGRenderer])

export const axisStyle = {
  axisLine: { lineStyle: { color: '#3a4d5c' } },
  axisTick: { show: false },
  axisLabel: { color: '#9fb0bd', fontSize: 12, hideOverlap: true },
  splitLine: { lineStyle: { color: '#23323e' } },
}
/** Plain strings avoid ECharts' larger "primary" label style. */
export const timeAxis = {
  ...axisStyle,
  type: 'time' as const,
  splitLine: { show: false },
  axisLabel: {
    ...axisStyle.axisLabel,
    formatter: {
      year: '{MM}/{dd}',
      month: '{MM}/{dd}',
      day: '{MM}/{dd}',
      hour: '{HH}:{mm}',
      minute: '{HH}:{mm}',
    },
  },
}
export const tooltipStyle = {
  backgroundColor: '#1f2d39',
  borderColor: '#2b3c4a',
  textStyle: { color: '#e6edf2', fontSize: 13 },
  // Titles and IPs come from logs an attacker can write, so never build tooltip HTML.
  renderMode: 'richText' as const,
  confine: true,
}

interface Props {
  option: EChartsCoreOption
  height: number
  label: string
  onSelect?: (data: unknown) => void
}

export function Chart({ option, height, label, onSelect }: Props) {
  const element = useRef<HTMLDivElement>(null)
  const chart = useRef<ReturnType<typeof init>>(null)
  const select = useRef(onSelect)

  useEffect(() => {
    select.current = onSelect
  }, [onSelect])
  useEffect(() => {
    const instance = init(element.current!, undefined, { renderer: 'svg' })
    chart.current = instance
    instance.on('click', (event) => select.current?.(event.data))
    const observer = new ResizeObserver(() => instance.resize())
    observer.observe(element.current!)
    return () => {
      observer.disconnect()
      instance.dispose()
    }
  }, [])
  useEffect(() => {
    chart.current?.setOption(
      {
        animation: !matchMedia('(prefers-reduced-motion: reduce)').matches,
        animationDuration: 300,
        textStyle: { fontFamily: getComputedStyle(document.body).fontFamily },
        ...option,
      },
      { notMerge: true },
    )
  }, [option])

  return <div ref={element} role="img" aria-label={label} style={{ height }} className="w-full" />
}
