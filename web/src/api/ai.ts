import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { AiSettings, AiSettingsUpdate, AiTest } from './types'

const aiKey = ['ai'] as const

/** The provider and limits of the AI analysis, without the API key. */
export function useAiSettings() {
  return useQuery({ queryKey: aiKey, queryFn: () => request<AiSettings>('/api/ai') })
}

export function useUpdateAiSettings() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (update: AiSettingsUpdate) => request<AiSettings>('/api/ai', { method: 'PATCH', body: JSON.stringify(update) }),
    onSuccess: (settings) => queryClient.setQueryData(aiKey, settings),
  })
}

/** Asks the saved provider a short question; fails with `ai_failed` and what went wrong. Its tokens count. */
export function useTestAi() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<AiTest>('/api/ai/test', { method: 'POST' }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: aiKey }),
  })
}
