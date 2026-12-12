import type { BackupSummary, ProjectSummary, ServerSummary } from '../api/types'
import type { Tone } from './tones'

/** Why a project cannot be backed up right now, if it cannot. */
export type BackupBlock = 'notReady' | 'serverOffline' | 'backupRunning'

export function backupBlock(project: ProjectSummary, server: ServerSummary | undefined, busy: boolean): BackupBlock | undefined {
  if (project.state !== 'ready' || !project.found) return 'notReady'
  if (!server?.online) return 'serverOffline'
  if (busy) return 'backupRunning'
  return undefined
}

/** A backup, or a restore of it, is running. */
export const isRunning = (backup: BackupSummary) => backup.status === 'running' || backup.restore?.status === 'running'

/** What a backup's row shows as its status, once. */
export function backupStatus(backup: BackupSummary): { key: 'running' | 'restoring' | 'succeeded' | 'failed'; tone: Tone } {
  if (backup.restore?.status === 'running') return { key: 'restoring', tone: 'encours' }
  if (backup.status === 'running') return { key: 'running', tone: 'encours' }
  if (backup.status === 'failed') return { key: 'failed', tone: 'panne' }
  return { key: 'succeeded', tone: 'ok' }
}
