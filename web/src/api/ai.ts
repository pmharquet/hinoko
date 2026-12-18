import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { AiActionRun, AiAnalysis, AiFeedback, AiSent, AiSettings, AiSettingsUpdate, AiTest, AlertDetail } from './types'

const aiKey = ['ai'] as const

/** The provider and limits of the AI analysis, without the API key. */
export function useAiSettings() {
  return useQuery({ queryKey: aiKey, queryFn: () => request<AiSettings>('/api/ai') })
}

/** Whether the tokens of the day or the month are used up: automatic analyses stop, on-demand ones still run. */
export const budgetReached = (ai: AiSettings) => ai.used_today >= ai.daily_tokens || ai.used_this_month >= ai.monthly_tokens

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

const running = (analyses?: AiAnalysis[]) => (analyses?.some((a) => a.status === 'running') ? 2_000 : false)

export const alertDetailKey = (id: string) => ['alerts', id] as const

/** An alert with its context and analyses; polled while one runs, and while the hub waits for it to end after an action. */
export function useAlertDetail(id: string) {
  return useQuery({
    queryKey: alertDetailKey(id),
    queryFn: () => request<AlertDetail>(`/api/alerts/${id}`),
    refetchInterval: (q) => running(q.state.data?.analyses) || (q.state.data?.applied.some((r) => r.outcome === 'checking') ? 30_000 : false),
  })
}

export const deploymentAnalysesKey = (id: string) => ['deployments', id, 'analyses'] as const

/** The analyses of a deployment; polled while one runs. */
export function useDeploymentAnalyses(id: string) {
  return useQuery({
    queryKey: deploymentAnalysesKey(id),
    queryFn: () => request<AiAnalysis[]>(`/api/deployments/${id}/analyses`),
    refetchInterval: (q) => running(q.state.data),
  })
}

/** Starts an analysis of `/api/alerts/{id}` or `/api/deployments/{id}` (`path`), in `language`. */
export function useAnalyze(path: string, queryKey: readonly unknown[]) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (language: string) => request<AiAnalysis>(`${path}/analyze`, { method: 'POST', body: JSON.stringify({ language }) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey }),
  })
}

export function useFeedback(id: string, queryKey: readonly unknown[]) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (feedback: AiFeedback | null) => request<void>(`/api/ai/analyses/${id}/feedback`, { method: 'PUT', body: JSON.stringify({ feedback }) }),
    onSuccess: () => queryClient.invalidateQueries({ queryKey }),
  })
}

/** Exactly what an analysis sent to the provider. */
export function useSent(id: string, enabled: boolean) {
  return useQuery({ queryKey: ['ai', 'sent', id], queryFn: () => request<AiSent>(`/api/ai/analyses/${id}/sent`), enabled, staleTime: Infinity })
}

/** Applies proposal `index` of analysis `id`, once, while its alert is open. */
export function useApplyAction(id: string, index: number, queryKey: readonly unknown[]) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<AiActionRun>(`/api/ai/analyses/${id}/actions/${index}`, { method: 'POST' }),
    // A refusal may mean the alert ended or the proposal was applied elsewhere: show the alert as it is now.
    onSettled: () => queryClient.invalidateQueries({ queryKey }),
  })
}
