import { useQueryClient } from '@tanstack/react-query'
import { useNavigate } from '@tanstack/react-router'
import { Eraser, Pause, Play, RotateCw, Search } from 'lucide-react'
import { useEffect, useMemo, useRef, useState } from 'react'
import { useTranslation } from 'react-i18next'
import { MAX_LOG_LINES, serverContainersKey, useContainerLogs, useServerContainers } from '../api/containers'
import { useServers } from '../api/hub'
import type { ContainerInfo, ServerSummary } from '../api/types'
import { Empty } from '../containers/ContainerSections'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { PixelFlame } from '../components/PixelFlame'
import { Rise } from '../components/Rise'
import { StatusPill } from '../components/StatusPill'
import { useApiError } from '../lib/apiError'
import { containerStatus } from '../lib/containers'
import { useFormat } from '../lib/format'
import { FIELD, SECONDARY } from '../lib/styles'
import { TONE_HEX } from '../lib/tones'

/** A container's log, live: pick a server and one of its containers (`?server=…&container=…` links here). */
export function LogsPage({ server: serverParam, container }: { server?: string; container?: string }) {
  const { t } = useTranslation()
  const navigate = useNavigate()
  const { data: servers, isError, isFetching, refetch } = useServers()
  // Without a server in the link, the first one online.
  const server = servers?.find((s) => s.id === serverParam) ?? (serverParam ? undefined : (servers?.find((s) => s.online) ?? servers?.[0]))
  const { data: list, error } = useServerContainers(server?.id, !!server?.online)
  const containers = list?.containers ?? []
  const pick = (search: { server: string; container?: string }) => void navigate({ to: '/logs', search, replace: true })

  if (isError && !servers) return <HubError onRetry={() => void refetch()} retrying={isFetching} />

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-[26px] leading-[1.3] font-semibold">{t('nav.logs')}</h1>
        {servers && servers.length > 0 && (
          <Dropdown
            value={server?.id ?? ''}
            onChange={(id) => pick({ server: id })}
            label={t('logs.server')}
            placeholder={t('logs.pickServer')}
            options={servers.map((s) => ({ value: s.id, label: s.name, icon: <PixelFlame color={TONE_HEX[s.online ? 'ok' : 'panne']} /> }))}
          />
        )}
        {server?.online && list?.docker && containers.length > 0 && (
          <Dropdown
            value={container ?? ''}
            onChange={(name) => pick({ server: server.id, container: name })}
            label={t('logs.container')}
            placeholder={t('logs.pickContainer')}
            panelClassName="max-h-[360px] overflow-y-auto"
            options={containers.map((c) => ({ value: c.name, label: c.name, icon: <PixelFlame color={TONE_HEX[containerStatus(c).tone]} /> }))}
          />
        )}
      </Rise>
      <Rise index={1}>
        {!servers ? (
          <p className="text-muted">{t('common.loading')}</p>
        ) : !server ? (
          <Empty title={servers.length ? t('logs.unknownServer') : t('logs.noServers')} hint={servers.length ? t('logs.pickServer') : t('logs.noServersHint')} />
        ) : !server.online ? (
          <p className="text-muted">{t('containers.serverOffline')}</p>
        ) : !list ? (
          error ? (
            <ErrorText error={error} />
          ) : (
            <p className="text-muted">{t('common.loading')}</p>
          )
        ) : !list.docker ? (
          <Empty title={t('containers.noDocker')} hint={t('containers.noDockerHint')} />
        ) : !container ? (
          containers.length ? (
            <Empty title={t('logs.pickContainer')} hint={t('logs.pickContainerHint', { count: containers.length })} />
          ) : (
            <Empty title={t('containers.empty')} hint={t('containers.emptyServer')} />
          )
        ) : (
          <LogView key={`${server.id}/${container}`} server={server} name={container} container={containers.find((c) => c.name === container)} />
        )}
      </Rise>
    </div>
  )
}

function ErrorText({ error }: { error: Error }) {
  const errorText = useApiError()
  return (
    <p role="alert" className="text-panne">
      {errorText(error)}
    </p>
  )
}

/** The log itself: filter, pause, clear; stderr lines stand out. */
function LogView({ server, name, container }: { server: ServerSummary; name: string; container: ContainerInfo | undefined }) {
  const { t } = useTranslation()
  const format = useFormat()
  const queryClient = useQueryClient()
  const log = useContainerLogs(server.id, name)
  const [filter, setFilter] = useState('')
  // Paused: the lines up to this one stay on screen, the next ones wait.
  const [pausedAt, setPausedAt] = useState<number | null>(null)
  const scroller = useRef<HTMLDivElement>(null)
  // Stays at the bottom while lines arrive, unless scrolled up to read.
  const pinned = useRef(true)

  const shown = useMemo(() => {
    const needle = filter.trim().toLowerCase()
    return log.lines.filter((l) => (pausedAt === null || l.id <= pausedAt) && (!needle || l.text.toLowerCase().includes(needle)))
  }, [log.lines, filter, pausedAt])
  const waiting = pausedAt === null ? 0 : log.lines.filter((l) => l.id > pausedAt).length

  useEffect(() => {
    const box = scroller.current
    if (box && pinned.current) box.scrollTop = box.scrollHeight
  }, [shown])

  // A stopped container's log ends; follow it again once Docker started it again (restart, crash loop…).
  const followedRun = useRef<string | null>(null)
  useEffect(() => {
    if (log.following) followedRun.current = container?.started_at ?? null
  }, [log.following, container?.started_at])
  useEffect(() => {
    if (log.end === 'stopped' || log.end === 'not_found') void queryClient.invalidateQueries({ queryKey: serverContainersKey(server.id) })
  }, [log.end, queryClient, server.id])
  const { end, resume } = log
  useEffect(() => {
    if (end === 'stopped' && container?.state === 'running' && container.started_at !== followedRun.current) resume()
  }, [end, container?.state, container?.started_at, resume])

  const follow = () => {
    setPausedAt(null)
    pinned.current = true
  }
  const state = log.end
    ? { tone: log.end === 'stopped' ? ('veille' as const) : ('panne' as const), label: t(`logs.ended.${log.end}`) }
    : log.connecting
      ? { tone: 'encours' as const, label: t('logs.connecting') }
      : pausedAt !== null
        ? { tone: 'veille' as const, label: t('logs.paused') }
        : { tone: 'ok' as const, label: t('logs.live') }

  return (
    <Panel className="flex flex-col">
      <div className="flex flex-wrap items-center gap-2 border-b border-line px-4 py-3">
        <label className="relative min-w-[180px] flex-1 sm:max-w-[320px]">
          <span className="sr-only">{t('logs.filter')}</span>
          <Search aria-hidden="true" className="pointer-events-none absolute top-1/2 left-[10px] size-[13px] -translate-y-1/2 text-muted" />
          <input type="search" value={filter} onChange={(e) => setFilter(e.target.value)} placeholder={t('logs.filterPlaceholder')} className={`${FIELD} w-full py-[6px] pl-8 text-[12px]`} />
        </label>
        <span className="flex-1" />
        <StatusPill tone={state.tone} flame>
          {state.label}
        </StatusPill>
        {log.end ? (
          <button type="button" className={`${SECONDARY} flex items-center gap-[6px]`} onClick={log.resume}>
            <RotateCw className="size-[12px]" />
            {t('logs.resume')}
          </button>
        ) : pausedAt === null ? (
          <button type="button" className={`${SECONDARY} flex items-center gap-[6px]`} disabled={!log.following} onClick={() => setPausedAt(log.lines.at(-1)?.id ?? -1)}>
            <Pause className="size-[12px]" />
            {t('logs.pause')}
          </button>
        ) : (
          <button type="button" className={`${SECONDARY} flex items-center gap-[6px]`} onClick={follow}>
            <Play className="size-[12px]" />
            {waiting ? t('logs.followWaiting', { count: waiting }) : t('logs.follow')}
          </button>
        )}
        <button type="button" className={`${SECONDARY} flex items-center gap-[6px]`} disabled={log.lines.length === 0} onClick={log.clear}>
          <Eraser className="size-[12px]" />
          {t('logs.clear')}
        </button>
      </div>
      <div
        ref={scroller}
        role="log"
        aria-label={t('logs.of', { name })}
        tabIndex={0}
        onScroll={(e) => {
          const box = e.currentTarget
          pinned.current = box.scrollHeight - box.scrollTop - box.clientHeight < 24
        }}
        className="h-[min(65dvh,640px)] min-h-[280px] overflow-auto py-2 font-mono text-[11.5px] leading-[1.55]"
      >
        {shown.length === 0 ? (
          <p className="px-4 py-2 font-sans text-muted">{log.lines.length ? t('logs.noMatch') : log.connecting ? t('common.loading') : t('logs.empty')}</p>
        ) : (
          shown.map((line) => (
            <div key={line.id} className={`flex gap-3 border-l-2 px-[14px] ${line.source === 'stderr' ? 'border-panne/70 bg-panne/6 text-panne' : 'border-transparent'}`}>
              {line.ts && (
                <time dateTime={line.ts} title={format.dateTime(line.ts)} className="shrink-0 text-muted select-none">
                  {format.logTime(line.ts)}
                </time>
              )}
              {line.source === 'stderr' && <span className="sr-only">{t('logs.stderr')}</span>}
              <span className="min-w-0 break-all whitespace-pre-wrap">{line.text || ' '}</span>
            </div>
          ))
        )}
      </div>
      {(log.dropped > 0 || log.lines.length >= MAX_LOG_LINES) && (
        <p className="border-t border-line px-4 py-2 text-[11px] text-muted">
          {[log.dropped > 0 && t('logs.dropped', { count: log.dropped }), log.lines.length >= MAX_LOG_LINES && t('logs.capped', { max: MAX_LOG_LINES })].filter(Boolean).join(' · ')}
        </p>
      )}
    </Panel>
  )
}
