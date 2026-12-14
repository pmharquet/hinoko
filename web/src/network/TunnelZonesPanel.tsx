import { X } from 'lucide-react'
import { type FormEvent, useId, useState } from 'react'
import { Trans, useTranslation } from 'react-i18next'
import { useSetTunnelZones, useTunnelZones } from '../api/vpn'
import type { TunnelZones } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Empty, ListSection } from '../components/ListSection'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CONFIRM, DANGER, FIELD, SECONDARY } from '../lib/styles'

const strong = { b: <span className="font-medium text-fg" /> }
/** The root certificate devices of the tunnel trust, to install. */
const rootLink = { a: <a href="/api/vpn/ca.crt" download className="underline decoration-dotted underline-offset-2 hover:text-braise" /> }

/** A zone to add or remove, waiting for confirmation. */
type Change = { kind: 'add' | 'remove'; zone: string }

/** The domains the tunnel's root certificate vouches for, and that root to install on devices. Shown in tunnel-only mode. */
export function TunnelZonesPanel() {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const { data: zones, error } = useTunnelZones(true)
  const fieldId = useId()
  const [zone, setZone] = useState('')
  const [change, setChange] = useState<Change | null>(null)

  const submit = (e: FormEvent) => {
    e.preventDefault()
    const value = zone.trim().toLowerCase()
    if (value && !zones?.zones.includes(value)) setChange({ kind: 'add', zone: value })
  }

  return (
    <ListSection title={t('network.zones.title')} hint={t('network.zones.hint')}>
      {!zones ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : (
        <div className="flex flex-col gap-3 px-5 py-4">
          {zones.zones.length === 0 ? (
            <p className="text-attention">{t('network.zones.empty')}</p>
          ) : (
            <ul className="flex flex-wrap gap-2">
              {zones.zones.map((z) => (
                <li key={z} className="flex items-center gap-1 rounded-md border border-line py-[2px] pr-[2px] pl-2 font-mono text-[11.5px]">
                  {z}
                  <button
                    type="button"
                    className="grid size-5 place-items-center rounded text-muted transition-colors hover:text-fg"
                    title={t('network.zones.remove', { zone: z })}
                    aria-label={t('network.zones.remove', { zone: z })}
                    onClick={() => setChange({ kind: 'remove', zone: z })}
                  >
                    <X className="size-[12px]" />
                  </button>
                </li>
              ))}
            </ul>
          )}
          <form onSubmit={submit} className="flex flex-wrap items-center gap-2">
            <label htmlFor={fieldId} className="sr-only">
              {t('network.zones.field')}
            </label>
            <input
              id={fieldId}
              className={`${FIELD} min-w-0 flex-1 font-mono text-[12.5px]`}
              placeholder={t('network.zones.placeholder')}
              value={zone}
              onChange={(e) => setZone(e.target.value)}
              autoComplete="off"
              spellCheck={false}
            />
            <button type="submit" className={SECONDARY} disabled={!zone.trim()}>
              {t('network.zones.add')}
            </button>
          </form>
          <p className="text-[11.5px] text-muted">
            {zones.root_replaced_at && (
              <>
                <Trans i18nKey="network.zones.root" values={{ date: format.date(zones.root_replaced_at) }} components={rootLink} />{' '}
              </>
            )}
            <DocsLink section="tunnelZones" />
          </p>
        </div>
      )}
      {change && zones && (
        <ChangeDialog
          change={change}
          zones={zones}
          onClose={() => setChange(null)}
          onDone={() => {
            setChange(null)
            if (change.kind === 'add') setZone('')
          }}
        />
      )}
    </ListSection>
  )
}

/** Adding or removing a zone, once the new root it makes is told. */
function ChangeDialog({ change, zones, onClose, onDone }: { change: Change; zones: TunnelZones; onClose: () => void; onDone: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const set = useSetTunnelZones()
  const adding = change.kind === 'add'
  const next = adding ? [...zones.zones, change.zone] : zones.zones.filter((z) => z !== change.zone)
  return (
    <Dialog
      title={t(adding ? 'network.zones.addTitle' : 'network.zones.removeTitle', { zone: change.zone })}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="button" className={adding ? CONFIRM : DANGER} disabled={set.isPending} onClick={() => set.mutate({ zones: next }, { onSuccess: onDone })}>
            {adding ? t('network.zones.add') : t('network.zones.removeConfirm')}
          </button>
        </>
      }
    >
      <div className="flex flex-col gap-3">
        {!adding && (
          <p>
            <Trans i18nKey="network.zones.removeBody" values={{ zone: change.zone }} components={strong} />
          </p>
        )}
        {/* Without a zone left, there is no root at all. */}
        {next.length > 0 && <p>{t('network.zones.newRoot')}</p>}
      </div>
      {set.isError && (
        <p role="alert" className="mt-3 text-panne">
          {errorText(set.error)}
        </p>
      )}
    </Dialog>
  )
}
