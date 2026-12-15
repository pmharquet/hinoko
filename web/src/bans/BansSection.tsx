import { Ban as BanIcon } from 'lucide-react'
import { useId, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { HttpError } from '../api/auth'
import { useBan, useBans, useLiftBan, useSetBanAllowlist, useSetBanRule } from '../api/bans'
import type { AutoBanRule, Ban, BanServer } from '../api/types'
import { Dialog } from '../components/Dialog'
import { DocsLink } from '../components/DocsLink'
import { Dropdown } from '../components/Dropdown'
import { Empty, ListSection } from '../components/ListSection'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { useFormat } from '../lib/format'
import { CONFIRM, DANGER, FIELD, SECONDARY } from '../lib/styles'
import type { Tone } from '../lib/tones'
import { useNow } from '../lib/useNow'

/** How long a ban lasts, in minutes: 1 hour, 24 hours, 7 days, 30 days (`MAX_BAN_MINUTES`). */
const DURATIONS = [60, 24 * 60, 7 * 24 * 60, 30 * 24 * 60]
const DEFAULT_DURATION = 24 * 60
/** The bounds of the automatic rule, as the hub checks them (`MAX_AUTO_BAN_ATTEMPTS`, `MAX_AUTO_BAN_WINDOW_MINUTES`). */
const RULE_ATTEMPTS = { min: 1, max: 10_000 }
const RULE_WINDOW = { min: 1, max: 24 * 60 }

const inRange = (value: string, { min, max }: { min: number; max: number }) => {
  const n = Number(value)
  return value.trim() !== '' && Number.isInteger(n) && n >= min && n <= max
}

/** A number of minutes in the largest unit that divides it: 10 minutes, 3 hours, 7 days. */
function useDuration() {
  const { t } = useTranslation()
  return (m: number) =>
    m % (24 * 60) === 0
      ? t('security.bans.days', { count: m / (24 * 60) })
      : m % 60 === 0
        ? t('security.bans.hours', { count: m / 60 })
        : t('security.bans.minutes', { count: m })
}

/** The addresses typed, one per line or separated by commas or spaces. */
function addressList(text: string): string[] {
  return text.split(/[\s,]+/).filter(Boolean)
}

/** Banned addresses: the bans in force, each server's firewall and the addresses never banned. */
export function BansSection() {
  const { t } = useTranslation()
  const errorText = useApiError()
  const { data, error } = useBans()
  const [banning, setBanning] = useState(false)
  const [editing, setEditing] = useState(false)
  const [ruling, setRuling] = useState(false)
  const now = useNow(30_000)
  const duration = useDuration()

  return (
    <ListSection
      title={t('security.bans.title')}
      hint={t('security.bans.hint')}
      action={
        <button type="button" className={SECONDARY} disabled={!data} onClick={() => setBanning(true)}>
          {t('security.bans.ban')}
        </button>
      }
    >
      {!data ? (
        <Empty>{error ? errorText(error) : t('common.loading')}</Empty>
      ) : (
        <>
          {data.bans.length === 0 ? (
            <Empty>{t('security.bans.empty')}</Empty>
          ) : (
            <ul className="flex flex-col divide-y divide-line">
              {data.bans.map((ban) => (
                <BanRow key={ban.address} ban={ban} now={now} />
              ))}
            </ul>
          )}
          {data.servers.length > 0 && <Firewalls servers={data.servers} />}
          <div className="flex flex-wrap items-start gap-x-4 gap-y-2 border-t border-line px-5 py-3">
            <div className="min-w-0 flex-1">
              <p className="font-medium">{t('security.bans.rule.title')}</p>
              <p className="mt-[2px] text-[12px] text-muted">
                {data.rule.enabled
                  ? t('security.bans.rule.on', { count: data.rule.attempts, window: duration(data.rule.window_minutes), duration: duration(data.rule.ban_minutes) })
                  : t('security.bans.rule.off')}{' '}
                <DocsLink section="automaticBans" />
              </p>
            </div>
            <button type="button" className={SECONDARY} onClick={() => setRuling(true)}>
              {t('security.bans.allowlist.edit')}
            </button>
          </div>
          <div className="flex flex-wrap items-start gap-x-4 gap-y-2 border-t border-line px-5 py-3">
            <div className="min-w-0 flex-1">
              <p className="font-medium">{t('security.bans.allowlist.title')}</p>
              <p className="mt-[2px] text-[12px] text-muted">{t('security.bans.allowlist.body')}</p>
              <p className={`mt-1 font-mono text-[12px] break-all ${data.allowlist.length === 0 ? 'text-muted' : ''}`}>
                {data.allowlist.length > 0 ? data.allowlist.join(', ') : t('security.bans.allowlist.empty')}
              </p>
            </div>
            <button type="button" className={SECONDARY} onClick={() => setEditing(true)}>
              {t('security.bans.allowlist.edit')}
            </button>
          </div>
        </>
      )}
      {banning && data && <BanDialog yourAddress={data.your_address} onClose={() => setBanning(false)} />}
      {editing && data && <AllowlistDialog allowlist={data.allowlist} onClose={() => setEditing(false)} />}
      {ruling && data && <RuleDialog rule={data.rule} onClose={() => setRuling(false)} />}
    </ListSection>
  )
}

function BanRow({ ban, now }: { ban: Ban; now: number }) {
  const { t } = useTranslation()
  const format = useFormat()
  const errorText = useApiError()
  const lift = useLiftBan()
  const when = format.ago(ban.since, now)

  return (
    <li className="flex flex-wrap items-center gap-x-4 gap-y-2 px-5 py-3">
      <BanIcon className="size-4 shrink-0 text-panne" strokeWidth={1.5} aria-hidden="true" />
      <div className="min-w-0 flex-1">
        <p className="truncate font-mono font-medium">{ban.address}</p>
        <p className="mt-[2px] text-[11px] text-muted">
          <span title={format.dateTime(ban.since)}>
            {ban.automatic
              ? t('security.bans.bannedAutomatically', { when })
              : ban.by
                ? t('security.bans.bannedBy', { name: ban.by, when })
                : t('security.bans.banned', { when })}
          </span>
          {' · '}
          {t('security.bans.until', { date: format.dateTime(ban.until) })}
        </p>
        {lift.error && (
          <p role="alert" className="mt-1 text-[12px] text-panne">
            {errorText(lift.error)}
          </p>
        )}
      </div>
      <button
        type="button"
        className={SECONDARY}
        disabled={lift.isPending}
        aria-label={t('security.bans.liftNamed', { address: ban.address })}
        onClick={() => lift.mutate(ban.address)}
      >
        {t('security.bans.lift')}
      </button>
    </li>
  )
}

/** What each server's firewall holds of the bans. */
function Firewalls({ servers }: { servers: BanServer[] }) {
  const { t } = useTranslation()
  return (
    <div className="border-t border-line px-5 py-3">
      <p className="font-medium">{t('security.bans.firewalls')}</p>
      <p className="mt-[2px] text-[12px] text-muted">{t('security.bans.firewallsBody')}</p>
      <p className="mt-[2px] text-[11px] text-muted">
        <DocsLink section="bans" />
      </p>
      <ul className="mt-2 flex flex-wrap gap-x-4 gap-y-2">
        {servers.map((server) => (
          <FirewallItem key={server.server_id} server={server} />
        ))}
      </ul>
    </div>
  )
}

function FirewallItem({ server }: { server: BanServer }) {
  const { t } = useTranslation()
  const state: { label: string; tone: Tone; detail?: string } = !server.online
    ? { label: t('status.offlineServer'), tone: 'panne' }
    : server.outdated
      ? { label: t('security.bans.outdated'), tone: 'surveiller' }
      : server.applying
        ? { label: t('security.bans.applying'), tone: 'encours' }
        : server.firewall?.state === 'applied'
          ? { label: t('security.bans.applied'), tone: 'ok' }
          : server.firewall?.state === 'off'
            ? { label: t('security.bans.firewallOff'), tone: 'veille' }
            : server.firewall?.state === 'failed'
              ? { label: t('security.bans.failed'), tone: 'panne', detail: server.firewall.message }
              : { label: t('security.bans.noAnswer'), tone: 'surveiller' }
  return (
    <li className="flex min-w-0 items-center gap-2" title={state.detail}>
      <span className="truncate">{server.name}</span>
      <StatusPill tone={state.tone} flame>
        {state.label}
      </StatusPill>
    </li>
  )
}

/** Bans an address typed in, or `address` when given. */
export function BanDialog({ yourAddress, address: given, onClose }: { yourAddress: string | null; address?: string; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const id = useId()
  const [address, setAddress] = useState(given ?? '')
  const [minutes, setMinutes] = useState(String(DEFAULT_DURATION))
  const ban = useBan()
  const duration = useDuration()

  return (
    <Dialog
      title={given ? t('security.bans.banTitle', { address: given }) : t('security.bans.ban')}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={`${id}-form`} className={DANGER} disabled={ban.isPending || address.trim() === ''}>
            {t('security.bans.dialog.confirm')}
          </button>
        </>
      }
    >
      <form
        id={`${id}-form`}
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (address.trim() !== '') ban.mutate({ address: address.trim(), minutes: Number(minutes) }, { onSuccess: onClose })
        }}
      >
        <p>{t('security.bans.dialog.body')}</p>
        {!given && (
          <div className="flex flex-col gap-1">
            <label htmlFor={`${id}-address`} className="text-[11px] text-muted">
              {t('security.bans.dialog.address')}
            </label>
            <input
              id={`${id}-address`}
              className={`${FIELD} font-mono`}
              value={address}
              placeholder="203.0.113.7"
              autoComplete="off"
              autoCapitalize="none"
              spellCheck={false}
              aria-invalid={ban.error instanceof HttpError}
              aria-describedby={yourAddress ? `${id}-yours` : undefined}
              onChange={(e) => {
                setAddress(e.target.value)
                ban.reset()
              }}
            />
            {yourAddress && (
              <p id={`${id}-yours`} className="text-[11px] text-muted">
                {t('security.bans.dialog.yours', { address: yourAddress })}
              </p>
            )}
          </div>
        )}
        <div className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">{t('security.bans.dialog.duration')}</span>
          <Dropdown
            label={t('security.bans.dialog.duration')}
            value={minutes}
            onChange={setMinutes}
            options={DURATIONS.map((m) => ({ value: String(m), label: duration(m) }))}
          />
        </div>
        {ban.error && (
          <p role="alert" className="text-[12px] text-panne">
            {errorText(ban.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}

/** Turns the automatic rule on or off, and sets its attempts, window and duration. */
function RuleDialog({ rule, onClose }: { rule: AutoBanRule; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const id = useId()
  const duration = useDuration()
  const [enabled, setEnabled] = useState(rule.enabled)
  const [attempts, setAttempts] = useState(String(rule.attempts))
  const [windowMinutes, setWindowMinutes] = useState(String(rule.window_minutes))
  const [minutes, setMinutes] = useState(String(rule.ban_minutes))
  const save = useSetBanRule()
  const attemptsValid = inRange(attempts, RULE_ATTEMPTS)
  const windowValid = inRange(windowMinutes, RULE_WINDOW)
  // A duration set through the API stays a choice.
  const durations = [...new Set([...DURATIONS, rule.ban_minutes])].sort((a, b) => a - b)
  const next: AutoBanRule = { enabled, attempts: Number(attempts), window_minutes: Number(windowMinutes), ban_minutes: Number(minutes) }
  const same = JSON.stringify(next) === JSON.stringify(rule)
  const edit = (set: (value: string) => void) => (e: React.ChangeEvent<HTMLInputElement>) => {
    set(e.target.value)
    save.reset()
  }

  return (
    <Dialog
      title={t('security.bans.rule.title')}
      onClose={onClose}
      className="max-w-[480px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={`${id}-form`} className={CONFIRM} disabled={save.isPending || same || !attemptsValid || !windowValid}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form
        id={`${id}-form`}
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (!same && attemptsValid && windowValid) save.mutate(next, { onSuccess: onClose })
        }}
      >
        <p>{t('security.bans.rule.dialogBody')}</p>
        <label className="flex items-start gap-2">
          <input
            type="checkbox"
            className="mt-[3px] accent-braise"
            checked={enabled}
            onChange={(e) => {
              setEnabled(e.target.checked)
              save.reset()
            }}
          />
          <span>{t('security.bans.rule.enabled')}</span>
        </label>
        <div className="flex flex-wrap gap-x-6 gap-y-3">
          <div className="flex flex-col gap-1">
            <label htmlFor={`${id}-attempts`} className="text-[11px] text-muted">
              {t('security.bans.rule.attempts')}
            </label>
            <input
              id={`${id}-attempts`}
              className={`${FIELD} w-32`}
              type="number"
              inputMode="numeric"
              step={1}
              {...RULE_ATTEMPTS}
              value={attempts}
              disabled={!enabled}
              onChange={edit(setAttempts)}
              required
            />
            {attempts !== '' && !attemptsValid && <p className="text-[11px] text-attention">{t('settings.alerts.range', RULE_ATTEMPTS)}</p>}
          </div>
          <div className="flex flex-col gap-1">
            <label htmlFor={`${id}-window`} className="text-[11px] text-muted">
              {t('security.bans.rule.window')}
            </label>
            <input
              id={`${id}-window`}
              className={`${FIELD} w-32`}
              type="number"
              inputMode="numeric"
              step={1}
              {...RULE_WINDOW}
              value={windowMinutes}
              disabled={!enabled}
              onChange={edit(setWindowMinutes)}
              required
            />
            {windowMinutes !== '' && !windowValid && <p className="text-[11px] text-attention">{t('settings.alerts.range', RULE_WINDOW)}</p>}
          </div>
        </div>
        <div className="flex flex-col gap-1">
          <span className="text-[11px] text-muted">{t('security.bans.dialog.duration')}</span>
          <Dropdown
            label={t('security.bans.dialog.duration')}
            value={minutes}
            onChange={(value) => {
              setMinutes(value)
              save.reset()
            }}
            options={durations.map((m) => ({ value: String(m), label: duration(m) }))}
          />
        </div>
        {save.error && (
          <p role="alert" className="text-[12px] text-panne">
            {errorText(save.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}

function AllowlistDialog({ allowlist, onClose }: { allowlist: string[]; onClose: () => void }) {
  const { t } = useTranslation()
  const errorText = useApiError()
  const id = useId()
  const [text, setText] = useState(allowlist.join('\n'))
  const save = useSetBanAllowlist()
  const entries = addressList(text)
  const same = JSON.stringify(entries) === JSON.stringify(allowlist)

  return (
    <Dialog
      title={t('security.bans.allowlist.dialogTitle')}
      onClose={onClose}
      className="max-w-[520px]"
      footer={
        <>
          <button type="button" className={SECONDARY} onClick={onClose}>
            {t('common.cancel')}
          </button>
          <button type="submit" form={`${id}-form`} className={CONFIRM} disabled={save.isPending || same}>
            {t('common.save')}
          </button>
        </>
      }
    >
      <form
        id={`${id}-form`}
        className="flex flex-col gap-4"
        onSubmit={(e) => {
          e.preventDefault()
          if (!same) save.mutate({ entries }, { onSuccess: onClose })
        }}
      >
        <p>{t('security.bans.allowlist.dialogBody')}</p>
        <div className="flex flex-col gap-1">
          <label htmlFor={`${id}-entries`} className="text-[11px] text-muted">
            {t('security.bans.allowlist.label')}
          </label>
          <textarea
            id={`${id}-entries`}
            className={`${FIELD} min-h-[88px] resize-y font-mono text-[12px]`}
            rows={4}
            value={text}
            placeholder={'203.0.113.7\n198.51.100.0/24\n2001:db8::/32'}
            autoComplete="off"
            autoCapitalize="none"
            spellCheck={false}
            aria-invalid={!!save.error}
            aria-describedby={`${id}-hint`}
            onChange={(e) => {
              setText(e.target.value)
              save.reset()
            }}
          />
          <p id={`${id}-hint`} className="text-[11px] text-muted">
            {t('security.bans.allowlist.hint')}
          </p>
        </div>
        {save.error && (
          <p role="alert" className="text-[12px] text-panne">
            {errorText(save.error)}
          </p>
        )}
      </form>
    </Dialog>
  )
}
