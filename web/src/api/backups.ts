import { type QueryClient, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { isRunning } from '../lib/backup'
import { request } from './auth'
import type { BackupSchedule, BackupScheduleUpdate, BackupStep, BackupSummary } from './types'

export const backupsKey = ['backups'] as const
export const backupSchedulesKey = ['backups', 'schedules'] as const
export const backupProgressKey = (id: string) => ['backups', id, 'progress'] as const

/** Where a running backup or restore stands, as last reported by the agent. */
export interface BackupProgress {
  step: BackupStep
  done: number
  total: number
}

/** Every project's backups, newest first; kept up to date by the live event stream. */
export function useBackups() {
  return useQuery({
    queryKey: backupsKey,
    queryFn: () => request<BackupSummary[]>('/api/backups'),
  })
}

/** Every project's backup schedule (projects without one are not backed up on their own). */
export function useBackupSchedules() {
  return useQuery({
    queryKey: backupSchedulesKey,
    queryFn: () => request<BackupSchedule[]>('/api/backups/schedules'),
  })
}

/** The latest progress of a running backup or restore, if any came in. */
export function useBackupProgress(id: string) {
  return useQuery<BackupProgress | null>({
    queryKey: backupProgressKey(id),
    queryFn: () => null,
    staleTime: Infinity,
  }).data
}

export function useStartBackup(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: () => request<BackupSummary>(`/api/projects/${projectId}/backups`, { method: 'POST' }),
    onSuccess: (backup) => upsertBackup(queryClient, backup),
  })
}

export function useRestoreBackup() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: ({ id, confirm }: { id: string; confirm: string }) =>
      request<BackupSummary>(`/api/backups/${id}/restore`, { method: 'POST', body: JSON.stringify({ confirm }) }),
    onSuccess: (backup) => upsertBackup(queryClient, backup),
  })
}

export function useDeleteBackup() {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (id: string) => request<void>(`/api/backups/${id}`, { method: 'DELETE' }),
    onSuccess: (_, id) => removeBackup(queryClient, id),
  })
}

export function useSetBackupSchedule(projectId: string) {
  const queryClient = useQueryClient()
  return useMutation({
    mutationFn: (body: BackupScheduleUpdate) =>
      request<BackupSchedule>(`/api/projects/${projectId}/backup-schedule`, { method: 'PUT', body: JSON.stringify(body) }),
    onSuccess: (schedule) => upsertSchedule(queryClient, schedule),
  })
}

/** Puts a backup at its place in the list, newest first. */
export function upsertBackup(queryClient: QueryClient, backup: BackupSummary) {
  const before = queryClient.getQueryData<BackupSummary[]>(backupsKey)?.find((b) => b.id === backup.id)
  queryClient.setQueryData<BackupSummary[]>(backupsKey, (list) =>
    list?.some((b) => b.id === backup.id) ? list.map((b) => (b.id === backup.id ? backup : b)) : list && [backup, ...list],
  )
  // A run starts with no progress, and an ended one keeps none.
  if (!isRunning(backup) || (before && !isRunning(before))) queryClient.setQueryData(backupProgressKey(backup.id), null)
}

export function removeBackup(queryClient: QueryClient, id: string) {
  queryClient.setQueryData<BackupSummary[]>(backupsKey, (list) => list?.filter((b) => b.id !== id))
  queryClient.removeQueries({ queryKey: backupProgressKey(id) })
}

export function upsertSchedule(queryClient: QueryClient, schedule: BackupSchedule) {
  queryClient.setQueryData<BackupSchedule[]>(backupSchedulesKey, (list) =>
    list?.some((s) => s.project_id === schedule.project_id)
      ? list.map((s) => (s.project_id === schedule.project_id ? schedule : s))
      : list && [...list, schedule],
  )
}

export function backupProgressed(queryClient: QueryClient, id: string, progress: BackupProgress) {
  queryClient.setQueryData(backupProgressKey(id), progress)
}
