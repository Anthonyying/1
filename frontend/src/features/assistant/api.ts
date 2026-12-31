import { useMutation, useQuery } from '@tanstack/react-query'
import { request } from '../../api/client'
import type { AiStatus, Analysis, ChatTurn, QueryAnswer } from '../../api/types'

export const useAiStatus = () =>
  useQuery({ queryKey: ['ai', 'status'], queryFn: () => request<AiStatus>('/ai/status'), staleTime: 300_000 })

export const useEventAnalysis = () =>
  useMutation({
    mutationFn: (eventId: string) => request<Analysis>(`/ai/events/${eventId}/analysis`, { method: 'POST' }),
  })

export const askAssistant = (question: string, history: ChatTurn[]) =>
  request<QueryAnswer>('/ai/query', { method: 'POST', body: { question, history } })
