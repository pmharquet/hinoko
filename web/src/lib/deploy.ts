import { useState } from 'react'
import type { DeploymentSummary, ProjectSummary, ServerSummary } from '../api/types'
import type { Tone } from './tones'

const NODE = new Set(['Node.js', 'Next.js', 'Nuxt', 'SvelteKit', 'Astro', 'Remix', 'Angular', 'NestJS', 'Vue', 'Svelte', 'React', 'Express', 'Fastify', 'Vite'])

/** A starting point for a project's commands, from the stack its agent detected. */
export function suggestedCommands(stack: string | null | undefined): string[] {
  if (!stack) return []
  if (stack === 'Docker') return ['docker compose up -d --build']
  if (NODE.has(stack)) return ['npm ci', 'npm run build']
  if (stack === 'Rust') return ['cargo build --release']
  if (stack === 'Go') return ['go build ./...']
  if (stack === 'PHP' || stack === 'Laravel') return ['composer install --no-dev --optimize-autoloader']
  return []
}

export const DEPLOYMENT_TONE: Record<DeploymentSummary['status'], Tone> = {
  running: 'encours',
  succeeded: 'ok',
  failed: 'panne',
}

/**
 * Which deployment shows its output: the running one, followed until opened or closed by hand,
 * and kept open once it ends so its output stays in view.
 */
export function useOpenDeployment(deployments: DeploymentSummary[] | undefined) {
  // `undefined`: follow the running deployment; `null`: none open.
  const [open, setOpen] = useState<string | null>()
  const [followed, setFollowed] = useState<string>()
  const running = deployments?.find((d) => d.status === 'running')?.id
  if (running && running !== followed) setFollowed(running)
  const shown = open === undefined ? (running ?? followed) : open
  return [shown, (id: string) => setOpen(shown === id ? null : id)] as const
}

/** Why a project cannot be deployed right now, if it cannot. */
export type DeployBlock = 'notReady' | 'serverOffline' | 'noCommands' | 'running'

export function deployBlock(project: ProjectSummary, server: ServerSummary | undefined, running: boolean): DeployBlock | undefined {
  if (project.state !== 'ready' || !project.found) return 'notReady'
  if (!server?.online) return 'serverOffline'
  if (project.commands.length === 0) return 'noCommands'
  if (running) return 'running'
  return undefined
}
