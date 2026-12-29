const BASE = '/api/v1'
const TOKEN_KEY = 'sentinel.token'

export class ApiError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
    /** Field errors of a rejected form. */
    readonly details: { field: string; message: string }[] = [],
  ) {
    super(message)
  }
}

// sessionStorage: the token ends with the tab and is never written to disk long-term.
export const token = {
  get: () => sessionStorage.getItem(TOKEN_KEY),
  set: (value: string) => sessionStorage.setItem(TOKEN_KEY, value),
  clear: () => sessionStorage.removeItem(TOKEN_KEY),
}

let onUnauthorized: () => void = () => {}
export function setUnauthorizedHandler(handler: () => void) {
  onUnauthorized = handler
}

export type Query = Record<string, string | number | boolean | string[] | undefined>

export function toQueryString(query: Query): string {
  const params = new URLSearchParams()
  for (const [key, value] of Object.entries(query)) {
    if (value === undefined || value === '') continue
    for (const item of Array.isArray(value) ? value : [value]) params.append(key, String(item))
  }
  const text = params.toString()
  return text ? `?${text}` : ''
}

async function toError(response: Response): Promise<ApiError> {
  const body = await response.json().catch(() => null)
  if (body?.error) {
    const { code, message, details } = body.error
    return new ApiError(response.status, code, message, Array.isArray(details) ? details : [])
  }
  if (response.status === 404) return new ApiError(404, 'not_found', '後端尚未提供這個端點，或資料不存在。')
  return new ApiError(response.status, 'http_error', `伺服器回應 ${response.status}，請稍後再試。`)
}

interface Options {
  method?: string
  body?: unknown
  query?: Query
}

async function send(path: string, options: Options): Promise<Response> {
  const headers: Record<string, string> = {}
  const current = token.get()
  if (current) headers.Authorization = `Bearer ${current}`
  // The browser sets the multipart boundary itself.
  const form = options.body instanceof FormData ? options.body : undefined
  if (options.body !== undefined && !form) headers['Content-Type'] = 'application/json'

  let response: Response
  try {
    response = await fetch(BASE + path + toQueryString(options.query ?? {}), {
      method: options.method ?? 'GET',
      headers,
      body: form ?? (options.body === undefined ? undefined : JSON.stringify(options.body)),
    })
  } catch {
    throw new ApiError(0, 'network_error', '連不上後端服務，請確認它正在執行。')
  }
  if (!response.ok) {
    if (response.status === 401 && current) onUnauthorized()
    throw await toError(response)
  }
  return response
}

export async function request<T>(path: string, options: Options = {}): Promise<T> {
  const response = await send(path, options)
  return response.status === 204 ? (undefined as T) : ((await response.json()) as T)
}

/** Saves a file. A plain link cannot send the token, which must also never appear in a URL. */
export async function download(path: string, filename: string, query?: Query): Promise<void> {
  const response = await send(path, { query })
  const url = URL.createObjectURL(await response.blob())
  const link = document.createElement('a')
  link.href = url
  link.download = filename
  link.click()
  // Revoking at once can cancel the download in some browsers.
  setTimeout(() => URL.revokeObjectURL(url), 60_000)
}
