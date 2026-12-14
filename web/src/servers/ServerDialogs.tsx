import { type FormEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useCancelPending, useRemoveServer, useRenameServer, useRotateToken } from '../api/servers'
import type { ServerSummary } from '../api/types'
import { CodeBlock } from '../components/CodeBlock'
import { Dialog } from '../components/Dialog'
import { useApiError } from '../lib/apiError'
import { BUTTON, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { AgentSetup, HttpsFirst, removeAgentCommand } from './AgentSetup'
import { useCanSetupAgent } from './useCanSetupAgent'

const bold = { b: <span className="font-medium text-fg" /> }

export function RenameServerDialog({ server, onClose }: { server: ServerSummary; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const [name, setName] = useState(server.name)
  const rename = useRenameServer(server.id)
  const changed = name.trim() && name.trim() !== server.name

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (changed) rename.mutate({ name: name.trim() }, { onSuccess: onClose })
  }

  return (
    <Dialog title={t('servers.renameTitle')} onClose={onClose} className="max-w-[460px]">
      <form onSubmit={submit} className="flex flex-col gap-3">
        <label htmlFor={fieldId} className="text-[12px] text-muted">
          {t('servers.name')}
        </label>
        <input
          id={fieldId}
          className={FIELD}
          value={name}
          maxLength={64}
          autoComplete="off"
          spellCheck={false}
          onChange={(e) => {
            setName(e.target.value)
            rename.reset()
          }}
        />
        <p className="text-[11.5px] text-muted">{t('servers.renameHint')}</p>
        {rename.isError && (
          <p role="alert" className="text-panne">
            {errorText(rename.error)}
          </p>
        )}
        <button type="submit" className={`${BUTTON} mt-1`} disabled={!changed || rename.isPending}>
          {t('common.save')}
        </button>
      </form>
    </Dialog>
  )
}

/** Replaces the token of a server, or of a pending one whose instructions were closed. */
export function RotateTokenDialog({ server, pending, onClose }: { server?: ServerSummary; pending?: string; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const rotate = useRotateToken(server ? { id: server.id } : { pending: pending ?? '' })
  const name = server?.name ?? pending ?? ''
  const canSetup = useCanSetupAgent()

  if (rotate.data)
    return (
      <Dialog
        // A new dialog, not the form's: focus moves into it (the form's button is gone).
        key="setup"
        title={t(server ? 'servers.rotatedTitle' : 'addServer.setupTitle', { name })}
        onClose={onClose}
        className="max-w-[680px]"
        footer={
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('addServer.done')}
          </button>
        }
      >
        <AgentSetup credentials={rotate.data} replacing={!!server} onOpen={onClose} />
      </Dialog>
    )

  return (
    <Dialog
      title={t('servers.rotateTitle', { name })}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={rotate.isPending || !canSetup} onClick={() => rotate.mutate()}>
            {t('servers.rotate')}
          </button>
        </>
      }
    >
      <p>{server ? t('servers.rotateBody') : t('servers.rotatePendingBody')}</p>
      {!canSetup && (
        <div className="mt-2">
          <HttpsFirst />
        </div>
      )}
      {server?.tunnel_up !== undefined && <p className="mt-2 text-muted">{t('servers.rotateVpn')}</p>}
      {rotate.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(rotate.error)}
        </p>
      )}
    </Dialog>
  )
}

export function RemoveServerDialog({ server, onClose, onRemoved }: { server: ServerSummary; onClose: () => void; onRemoved?: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const remove = useRemoveServer()
  return (
    <Dialog
      title={t('servers.removeTitle', { name: server.name })}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button
            type="button"
            className={DANGER}
            disabled={remove.isPending}
            // Not `mutate`'s callbacks: removing the server from the cache may unmount this dialog first.
            onClick={() =>
              remove.mutateAsync(server.id).then(
                () => {
                  onClose()
                  onRemoved?.()
                },
                () => {},
              )
            }
          >
            {t('servers.remove')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey="servers.removeBody" values={{ name: server.name }} components={bold} />
      </p>
      <p className="mt-3 mb-2 text-muted">{t('servers.removeHint')}</p>
      <CodeBlock code={removeAgentCommand} />
      {remove.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(remove.error)}
        </p>
      )}
    </Dialog>
  )
}

export function CancelPendingDialog({ name, onClose }: { name: string; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const cancel = useCancelPending()
  return (
    <Dialog
      title={t('servers.cancelTitle', { name })}
      onClose={onClose}
      className="max-w-[460px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('servers.keep')}
          </button>
          <button type="button" className={DANGER} disabled={cancel.isPending} onClick={() => cancel.mutateAsync(name).then(onClose, () => {})}>
            {t('servers.cancelConfirm')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey="servers.cancelBody" values={{ name }} components={bold} />
      </p>
      {cancel.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(cancel.error)}
        </p>
      )}
    </Dialog>
  )
}
