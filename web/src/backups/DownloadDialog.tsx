import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useDownloadBackup } from '../api/backups'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CONFIRM, FIELD, SECONDARY } from '../lib/styles'

/** Downloads a backup's file, a project's archive or a dump of the hub database, once the password is typed again. */
export function DownloadDialog({
  kind,
  backup,
  onClose,
}: {
  kind: 'project' | 'hub'
  backup: { id: string; started_at: string; size: number | null }
  onClose: () => void
}) {
  const { t } = useTranslation()
  const format = useFormat()
  const apiError = useApiError()
  const download = useDownloadBackup(kind)
  const [password, setPassword] = useState('')
  const errorText = (error: Error) => {
    if (error instanceof HttpError && error.status === 403) return t('profile.errors.wrongPassword')
    if (error instanceof HttpError && error.status === 429) return t('profile.errors.tooMany')
    return apiError(error)
  }
  const values = { date: format.dateTime(backup.started_at), size: backup.size === null ? '—' : format.bytes(backup.size) }

  return (
    <Dialog
      title={t('backups.downloadTitle')}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="download-backup" className={CONFIRM} disabled={!password || download.isPending}>
            {t('backups.download')}
          </button>
        </>
      }
    >
      <form
        id="download-backup"
        className="flex flex-col gap-3"
        onSubmit={(e) => {
          e.preventDefault()
          if (password) download.mutate({ id: backup.id, password }, { onSuccess: onClose })
        }}
      >
        <p>{kind === 'hub' ? t('hubBackups.downloadBody', values) : t('backups.downloadBody', values)}</p>
        {kind === 'hub' && (
          <p className="text-muted">
            {t('hubBackups.secretKey')} <DocsLink section="backUpAndRestore" />
          </p>
        )}
        <label className="flex flex-col gap-2">
          <span>{t('settings.members.yourPassword')}</span>
          <input className={FIELD} type="password" value={password} onChange={(e) => setPassword(e.target.value)} autoComplete="current-password" autoFocus required />
        </label>
        {download.isError && (
          <p role="alert" className="text-panne" title={download.error instanceof HttpError ? download.error.detail : undefined}>
            {errorText(download.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}
