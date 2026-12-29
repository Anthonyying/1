import { useSearchParams } from 'react-router'

export const PAGE_SIZE = 20

export const PERIODS = [
  { value: '1', label: '過去 1 小時' },
  { value: '24', label: '過去 24 小時' },
  { value: '168', label: '過去 7 天' },
  { value: '720', label: '過去 30 天' },
]

/** The API matches text loosely and addresses exactly, so a full address goes to its own filter. */
export const isIp = (text: string) => /^(\d{1,3}(\.\d{1,3}){3}|[\da-f]*:[\da-f:.]+)$/i.test(text)

/** List filters kept in the address bar, so a filtered view can be reloaded or shared. */
export function useUrlFilters() {
  const [params, setParams] = useSearchParams()
  const change = (edit: (next: URLSearchParams) => void) =>
    setParams(
      (current) => {
        const next = new URLSearchParams(current)
        next.delete('page')
        edit(next)
        return next
      },
      { replace: true },
    )
  return {
    params,
    page: Math.max(1, Number(params.get('page')) || 1),
    filtered: [...params.keys()].some((key) => key !== 'sort' && key !== 'page'),
    suffix: params.size ? `?${params}` : '',
    setPage: (page: number) => change((next) => next.set('page', String(page))),
    setOne: (name: string, value: string) =>
      change((next) => (value ? next.set(name, value) : next.delete(name))),
    toggle: (name: string, value: string) =>
      change((next) => {
        const values = next.getAll(name)
        next.delete(name)
        for (const item of values.includes(value) ? values.filter((v) => v !== value) : [...values, value])
          next.append(name, item)
      }),
    clear: () => setParams({}, { replace: true }),
  }
}
