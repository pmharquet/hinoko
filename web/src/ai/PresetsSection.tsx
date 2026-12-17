import { type FormEvent, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import type { AiPreset } from '../api/types'
import { usePresets, useSavePreset } from '../api/workspaces'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Field, Outcome, Section } from '../components/FormParts'
import { BUTTON, CONFIRM, DANGER, FIELD, SECONDARY } from '../lib/styles'
import { parseList } from '../lib/workspaces'
import { useAiError } from './useAiError'

/** The AI agents workspaces can run: the built-in presets, and custom ones to add, change or delete. */
export function PresetsSection() {
  const { t } = useTranslation()
  const aiError = useAiError()
  const { data: presets, error } = usePresets()
  // `null`: a new preset.
  const [editing, setEditing] = useState<AiPreset | null | undefined>(undefined)
  const [deleting, setDeleting] = useState<AiPreset | null>(null)

  return (
    <Section
      title={t('aiWorkspaces.presets.title')}
      hint={
        <>
          {t('aiWorkspaces.presets.hint')} <DocsLink section="aiPresets" />
        </>
      }
    >
      {!presets ? (
        <p className="text-muted">{error ? aiError(error) : t('common.loading')}</p>
      ) : (
        <ul className="flex flex-col divide-y divide-line rounded-md border border-line">
          {presets.map((p) => (
            <li key={p.id} className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 py-3">
              <div className="min-w-0 flex-1">
                <p className="flex flex-wrap items-center gap-2 font-medium">
                  <span className="truncate">{p.name}</span>
                  {p.builtin && <span className="rounded-md bg-veille/12 px-2 py-[2px] text-[11px] font-medium text-veille">{t('aiWorkspaces.presets.builtin')}</span>}
                </p>
                <p className="mt-[2px] truncate font-mono text-[11px] text-muted">
                  {[p.command, p.image, ...p.key_vars, ...p.token_vars].filter(Boolean).join(' · ')}
                </p>
              </div>
              {!p.builtin && (
                <>
                  <button type="button" className={SECONDARY} onClick={() => setEditing(p)}>
                    {t('apps.edit')}
                  </button>
                  <button type="button" className={SECONDARY} onClick={() => setDeleting(p)}>
                    {t('common.delete')}
                  </button>
                </>
              )}
            </li>
          ))}
        </ul>
      )}
      <button type="button" className={BUTTON} onClick={() => setEditing(null)}>
        {t('aiWorkspaces.presets.add')}
      </button>
      {editing !== undefined && <PresetDialog preset={editing} onClose={() => setEditing(undefined)} />}
      {deleting && <DeleteDialog preset={deleting} onClose={() => setDeleting(null)} />}
    </Section>
  )
}

function PresetDialog({ preset, onClose }: { preset: AiPreset | null; onClose: () => void }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const save = useSavePreset()
  const [name, setName] = useState(preset?.name ?? '')
  const [image, setImage] = useState(preset?.image ?? '')
  const [command, setCommand] = useState(preset?.command ?? '')
  const [keyVars, setKeyVars] = useState(preset?.key_vars.join(' ') ?? '')
  const [tokenVars, setTokenVars] = useState(preset?.token_vars.join(' ') ?? '')
  const [stateDirs, setStateDirs] = useState(preset?.state_dirs.join(' ') ?? '')
  const valid = !!name.trim() && !!command.trim()

  const submit = (e: FormEvent) => {
    e.preventDefault()
    if (!valid) return
    const input = {
      name: name.trim(),
      image: image.trim() || undefined,
      command: command.trim(),
      key_vars: parseList(keyVars),
      token_vars: parseList(tokenVars),
      state_dirs: parseList(stateDirs),
    }
    save.mutate({ id: preset?.id, input }, { onSuccess: onClose })
  }
  const lists = [
    [t('aiWorkspaces.presets.keyVars'), keyVars, setKeyVars, 'ANTHROPIC_API_KEY'],
    [t('aiWorkspaces.presets.tokenVars'), tokenVars, setTokenVars, 'CLAUDE_CODE_OAUTH_TOKEN'],
    [t('aiWorkspaces.presets.stateDirs'), stateDirs, setStateDirs, '.claude'],
  ] as const

  return (
    <Dialog
      title={preset ? t('aiWorkspaces.presets.editTitle', { name: preset.name }) : t('aiWorkspaces.presets.add')}
      onClose={onClose}
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form="ai-preset" className={CONFIRM} disabled={!valid || save.isPending}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form id="ai-preset" onSubmit={submit} className="flex flex-col gap-3">
        <Field label={t('common.name')}>
          <input className={FIELD} value={name} maxLength={60} onChange={(e) => setName(e.target.value)} placeholder="Gemini CLI" autoComplete="off" required />
        </Field>
        <Field label={t('aiWorkspaces.presets.command')}>
          <input className={`${FIELD} font-mono`} value={command} onChange={(e) => setCommand(e.target.value)} placeholder="gemini" autoComplete="off" spellCheck={false} required />
        </Field>
        <Field label={t('aiWorkspaces.presets.image')} note={<span className="text-[11px] text-muted">{t('aiWorkspaces.presets.imageHint')}</span>}>
          <input className={`${FIELD} font-mono`} value={image} onChange={(e) => setImage(e.target.value)} autoComplete="off" spellCheck={false} />
        </Field>
        {lists.map(([label, value, setValue, example]) => (
          <Field key={label} label={label}>
            <input className={`${FIELD} font-mono`} value={value} onChange={(e) => setValue(e.target.value)} placeholder={example} autoComplete="off" spellCheck={false} />
          </Field>
        ))}
        <p className="text-[11.5px] text-muted">{t('aiWorkspaces.presets.listHint')}</p>
        <Outcome error={aiError(save.error, { invalid_name: t('aiWorkspaces.presets.nameInvalid') })} />
      </form>
    </Dialog>
  )
}

function DeleteDialog({ preset, onClose }: { preset: AiPreset; onClose: () => void }) {
  const { t } = useTranslation()
  const aiError = useAiError()
  const save = useSavePreset()
  return (
    <Dialog
      title={t('aiWorkspaces.presets.deleteTitle', { name: preset.name })}
      onClose={onClose}
      className="max-w-[440px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={DANGER} disabled={save.isPending} onClick={() => save.mutate({ id: preset.id, input: null }, { onSuccess: onClose })}>
            {t('common.delete')}
          </button>
        </>
      }
    >
      <p>
        <Trans i18nKey="aiWorkspaces.presets.deleteBody" values={{ name: preset.name }} components={{ b: <span className="font-medium" /> }} />
      </p>
      <Outcome error={aiError(save.error)} />
    </Dialog>
  )
}
