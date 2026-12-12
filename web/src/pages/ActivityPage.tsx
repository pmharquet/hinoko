import { useState } from 'react'
import { useTranslation } from 'react-i18next'
import { ActivityRow } from '../activity/ActivityRow'
import { ACTIVITY_KIND_LIST } from '../activity/kinds'
import { useActivity } from '../api/activity'
import { useServers } from '../api/hub'
import { useProjects } from '../api/projects'
import type { ActivityEntry, ActivityKind } from '../api/types'
import { Dropdown } from '../components/Dropdown'
import { HubError } from '../components/HubError'
import { Panel } from '../components/Panel'
import { Rise } from '../components/Rise'
import { useFormat } from '../lib/format'
import { SECONDARY } from '../lib/styles'
import { useNow } from '../lib/useNow'

const ALL = 'all'

/** The activity journal, newest first and grouped by day, with filters; live. */
export function ActivityPage() {
  const { t } = useTranslation()
  const format = useFormat()
  const now = useNow(30_000)
  const [server, setServer] = useState(ALL)
  const [project, setProject] = useState(ALL)
  const [kind, setKind] = useState<ActivityKind | typeof ALL>(ALL)
  const { data: servers = [] } = useServers()
  const { data: projects = [] } = useProjects()
  const { data, isError, isFetching, refetch, hasNextPage, fetchNextPage, isFetchingNextPage } = useActivity({
    server: server === ALL ? undefined : server,
    project: project === ALL ? undefined : project,
    kind: kind === ALL ? undefined : kind,
  })

  if (isError && !data) return <HubError onRetry={() => void refetch()} retrying={isFetching} />

  const entries = data?.pages.flatMap((p) => p.entries) ?? []
  const days = groupByDay(entries, (at) => format.date(at))
  const filtered = server !== ALL || project !== ALL || kind !== ALL
  // Only projects of the chosen server.
  const projectChoices = projects.filter((p) => server === ALL || p.server_id === server)

  return (
    <div className="flex flex-col gap-6 px-4 pt-7 pb-10 sm:px-6 lg:px-9 lg:pt-9">
      <Rise index={0} className="flex flex-wrap items-center gap-3">
        <h1 className="mr-auto text-[26px] leading-[1.3] font-semibold">{t('nav.activity')}</h1>
        <Dropdown
          value={server}
          onChange={(v) => {
            setServer(v)
            setProject(ALL)
          }}
          label={t('activity.filters.server')}
          options={[{ value: ALL, label: t('activity.filters.allServers') }, ...servers.map((s) => ({ value: s.id, label: s.name }))]}
        />
        <Dropdown
          value={project}
          onChange={setProject}
          label={t('activity.filters.project')}
          options={[{ value: ALL, label: t('activity.filters.allProjects') }, ...projectChoices.map((p) => ({ value: p.id, label: p.name }))]}
        />
        <Dropdown
          value={kind}
          onChange={setKind}
          label={t('activity.filters.kind')}
          options={[{ value: ALL, label: t('activity.filters.allKinds') }, ...ACTIVITY_KIND_LIST.map((k) => ({ value: k, label: t(`activity.kinds.${k}`) }))]}
        />
      </Rise>
      <Rise index={1} className="flex flex-col gap-6">
        {!data ? (
          <p className="text-muted">{t('common.loading')}</p>
        ) : entries.length === 0 ? (
          <Panel className="px-5 py-4">
            <p className="text-muted">{filtered ? t('activity.emptyFiltered') : t('activity.empty')}</p>
          </Panel>
        ) : (
          days.map((day) => (
            <section key={day.label} className="flex flex-col gap-3">
              <h2 className="text-[12px] font-medium text-muted">{day.label}</h2>
              <Panel className="px-5 py-4">
                <ol className="flex flex-col gap-4">
                  {day.entries.map((e) => (
                    <ActivityRow key={e.id} entry={e} now={now} />
                  ))}
                </ol>
              </Panel>
            </section>
          ))
        )}
        {hasNextPage && (
          <button type="button" className={`${SECONDARY} self-center`} disabled={isFetchingNextPage} onClick={() => void fetchNextPage()}>
            {isFetchingNextPage ? t('common.loading') : t('activity.loadMore')}
          </button>
        )}
      </Rise>
    </div>
  )
}

/** Consecutive entries of the same day (in the account's time zone), under that day's label. */
function groupByDay(entries: ActivityEntry[], label: (at: string) => string) {
  const days: { label: string; entries: ActivityEntry[] }[] = []
  for (const entry of entries) {
    const text = label(entry.at)
    const last = days.at(-1)
    if (last?.label === text) last.entries.push(entry)
    else days.push({ label: text, entries: [entry] })
  }
  return days
}
