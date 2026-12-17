import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { McpToken, McpTokenSecret, NewMcpToken } from './types'

/** The tokens AI clients read the hub with over MCP: the account's own, or every account's (`all`, for administrators). */
const url = (all?: boolean) => (all ? '/api/security/mcp-tokens' : '/api/me/mcp-tokens')
const key = (all?: boolean) => ['mcp-tokens', !!all]

export function useMcpTokens(all?: boolean) {
  return useQuery({ queryKey: key(all), queryFn: () => request<McpToken[]>(url(all)) })
}

/** Answers the token, shown once. */
export function useCreateMcpToken() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (token: NewMcpToken) => request<McpTokenSecret>(url(), { method: 'POST', body: JSON.stringify(token) }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['mcp-tokens'] }),
  })
}

export function useRevokeMcpToken(all?: boolean) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`${url(all)}/${id}`, { method: 'DELETE' }),
    onSettled: () => queryClient.invalidateQueries({ queryKey: ['mcp-tokens'] }),
  })
}
