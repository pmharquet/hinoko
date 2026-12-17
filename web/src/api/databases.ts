import { keepPreviousData, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { request } from './auth'
import type { DatabaseAnswer, DatabaseAsk, DatabaseLocation, DatabaseLoginInput, ProjectDatabases } from './types'

const databasesKey = (projectId: string) => ['databases', projectId] as const

/** The project's database servers and SQLite files. */
export function useProjectDatabases(projectId: string, enabled: boolean) {
  return useQuery({
    queryKey: databasesKey(projectId),
    enabled,
    queryFn: () => request<ProjectDatabases>(`/api/projects/${projectId}/databases`),
    retry: false,
    refetchOnWindowFocus: false,
  })
}

const read = (projectId: string, location: DatabaseLocation, database: string | null, ask: DatabaseAsk) =>
  request<DatabaseAnswer>(`/api/projects/${projectId}/databases/read`, { method: 'POST', body: JSON.stringify({ location, database, ask }) })

/** Tables, a table's structure or a page of its rows; the last answer stays while the next one loads. */
export function useDatabaseRead(projectId: string, location: DatabaseLocation, database: string | null, ask: DatabaseAsk | null) {
  return useQuery({
    queryKey: [...databasesKey(projectId), location, database, ask],
    enabled: !!ask,
    queryFn: () => read(projectId, location, database, ask!),
    retry: false,
    refetchOnWindowFocus: false,
    placeholderData: keepPreviousData,
  })
}

/** Runs a query: only when asked, since each run is recorded in the activity log. */
export function useDatabaseQuery(projectId: string, location: DatabaseLocation, database: string | null) {
  return useMutation({ mutationFn: (sql: string) => read(projectId, location, database, { kind: 'query', sql }) })
}

/** Saves the sign-in of a container, or forgets it (`password` null), then lists the databases again. */
export function useDatabaseLogin(projectId: string) {
  const client = useQueryClient()
  return useMutation({
    mutationFn: ({ container, user, password }: Omit<DatabaseLoginInput, 'password'> & { password: string | null }) => {
      const path = `/api/projects/${projectId}/databases/login`
      return password === null
        ? request<void>(`${path}?container=${encodeURIComponent(container)}`, { method: 'DELETE' })
        : request<void>(path, { method: 'PUT', body: JSON.stringify({ container, user, password }) })
    },
    onSuccess: () => client.invalidateQueries({ queryKey: databasesKey(projectId) }),
  })
}
