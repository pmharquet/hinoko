import { Plus } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { useAddServer } from '../api/servers'
import { Dialog } from '../components/Dialog'
import { useApiError } from '../lib/apiError'
import { BUTTON, FIELD, SECONDARY } from '../lib/styles'
import { AgentSetup, HttpsFirst } from './AgentSetup'
import { useCanSetupAgent } from './useCanSetupAgent'

/** Names a new server, then shows how to install its agent with the token issued for it. */
export function AddServerDialog({ onClose }: { onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const fieldId = useId()
  const [name, setName] = useState('')
  const add = useAddServer()
  const canSetup = useCanSetupAgent()

  if (add.data)
    return (
      <Dialog
        // A new dialog, not the form's: focus moves into it (the form's button is gone).
        key="setup"
        title={t('addServer.setupTitle', { name: add.data.name })}
        onClose={onClose}
        className="max-w-[680px]"
        footer={
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('addServer.done')}
          </button>
        }
      >
        <AgentSetup credentials={add.data} onOpen={onClose} />
      </Dialog>
    )

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (name.trim()) add.mutate({ name: name.trim() })
  }

  if (!canSetup)
    return (
      <Dialog title={t('addServer.title')} onClose={onClose} className="max-w-[460px]">
        <HttpsFirst />
      </Dialog>
    )

  return (
    <Dialog title={t('addServer.title')} onClose={onClose} className="max-w-[460px]">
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
          placeholder={t('servers.namePlaceholder')}
          onChange={(e) => {
            setName(e.target.value)
            add.reset()
          }}
        />
        <p className="text-[11.5px] text-muted">{t('addServer.nameHint')}</p>
        {add.isError && (
          <p role="alert" className="text-panne">
            {errorText(add.error)}
          </p>
        )}
        <button type="submit" className={`${BUTTON} mt-1`} disabled={!name.trim() || add.isPending}>
          {t('addServer.create')}
        </button>
      </form>
    </Dialog>
  )
}

export function AddServerButton({ onClick }: { onClick: () => void }) {
  const { t } = useTranslation()
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex shrink-0 items-center gap-2 rounded-md bg-braise px-3 py-[7px] font-medium text-bg transition-opacity hover:opacity-90"
    >
      <Plus className="size-[14px]" strokeWidth={2} />
      {t('servers.add')}
    </button>
  )
}
