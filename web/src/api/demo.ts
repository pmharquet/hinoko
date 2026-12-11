/**
 * Demo data shown while no agent is registered, and for the sections the hub
 * does not serve yet (projects, activity, current user).
 */
import type { MetricPoint, MetricRange, ServerSummary } from './types'

const GB = 1024 ** 3
const MB = 1024 ** 2

export const demoUser = { name: 'Orilo', workspace: 'Orilo workspace' }

export function demoServers(): ServerSummary[] {
  const now = new Date().toISOString()
  return [
    {
      id: '00000000-0000-4000-8000-000000000001',
      name: 'production-01',
      hostname: 'production-01',
      os: 'Ubuntu 24.04 LTS',
      ip: '185.104.72.18',
      cpu_cores: 4,
      memory_total: 8 * GB,
      disk_total: 160 * GB,
      agent_version: '0.1.0',
      online: true,
      last_seen: now,
      latest: {
        ts: now,
        cpu: 23.4,
        mem_used: 3.2 * GB,
        disk_used: 42.8 * GB,
        net_rx: 8.4 * MB,
        net_tx: 4.2 * MB,
        uptime_secs: ((24 * 24 + 16) * 60 + 32) * 60,
      },
    },
  ]
}

/** Deterministic pseudo-random noise, so demo charts stay stable between renders. */
function noise(i: number, seed: number) {
  const x = Math.sin(i * 12.9898 + seed * 78.233) * 43758.5453
  return x - Math.floor(x)
}

const RANGE_SECONDS: Record<MetricRange, number> = { '1h': 3_600, '6h': 21_600, '24h': 86_400, '7d': 604_800 }

export function demoMetricPoints(server: ServerSummary, range: MetricRange, buckets: number): MetricPoint[] {
  const end = Date.now()
  const step = (RANGE_SECONDS[range] * 1000) / buckets
  const seed = range.length + buckets
  return Array.from({ length: buckets }, (_, i) => {
    const t = i / buckets
    // A midday peak, like the mock-up.
    const peak = range === '24h' ? Math.exp(-((t - 0.5) ** 2) / 0.004) * 45 : 0
    const cpu = 14 + noise(i, seed) * 14 + peak
    return {
      ts: new Date(end - (buckets - i) * step).toISOString(),
      cpu: Math.min(cpu, 100),
      mem_used: server.memory_total * (0.34 + noise(i, seed + 1) * 0.1),
      disk_used: server.disk_total * 0.268,
      net: (6 + noise(i, seed + 2) * 10) * MB,
    }
  })
}

export type ProjectStatus = 'online' | 'idle' | 'deploying' | 'failed'

export interface DemoProject {
  initial: string
  name: string
  domain: string
  status: ProjectStatus
  framework: string
  lastCommit: string
  branch: string
  updated: string
}

export const demoProjects: DemoProject[] = [
  { initial: 'O', name: 'orbit-web', domain: 'orbit.so', status: 'online', framework: 'Next.js', lastCommit: 'feat: nouvelle page pricing', branch: 'main', updated: 'il y a 4 min' },
  { initial: 'A', name: 'api-gateway', domain: 'api.orbit.so', status: 'online', framework: 'Node.js', lastCommit: 'fix: rate limit middleware', branch: 'main', updated: 'il y a 2 h' },
  { initial: 'S', name: 'studio', domain: 'studio.orilo.dev', status: 'idle', framework: 'Astro', lastCommit: 'chore: update dependencies', branch: 'main', updated: 'il y a 2 h' },
]

export const demoProjectCount = 6

export type ActivityKind = 'deploy' | 'backup' | 'restart'

export const demoActivity: { kind: ActivityKind; title: string; detail: string; when: string }[] = [
  { kind: 'deploy', title: 'Déploiement réussi', detail: 'orbit-web · production', when: 'Il y a 4 min' },
  { kind: 'backup', title: 'Sauvegarde terminée', detail: 'production-01 · 2.4 Go', when: 'Il y a 32 min' },
  { kind: 'restart', title: 'Container redémarré', detail: 'api-gateway · automatique', when: 'Il y a 1 h' },
]
