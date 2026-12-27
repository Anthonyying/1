import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { render, screen } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import { App } from './App'

function renderApp() {
  render(
    <QueryClientProvider client={new QueryClient()}>
      <App />
    </QueryClientProvider>,
  )
}

describe('App', () => {
  afterEach(() => vi.unstubAllGlobals())

  it('後端健康時顯示已連線', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('{}', { status: 200 })))
    renderApp()
    expect(await screen.findByText('後端狀態：已連線')).toBeInTheDocument()
  })

  it('後端回傳錯誤時顯示無法連線', async () => {
    vi.stubGlobal('fetch', vi.fn().mockResolvedValue(new Response('', { status: 502 })))
    renderApp()
    expect(await screen.findByText('後端狀態：無法連線')).toBeInTheDocument()
  })
})
