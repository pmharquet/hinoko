import type { useNavigate } from '@tanstack/react-router'
import { Database, type LucideIcon, Power, Rocket, SquareTerminal } from 'lucide-react'
import type { BackupSummary, DeploymentSummary, ProjectSummary, ServerSummary } from '../api/types'
import { openTerminal } from '../terminal/openTerminal'
import { backupBlock, isRunning } from './backup'
import { deployBlock } from './deploy'

/**
 * Registry of the command palette's actions.
 *
 * An action works on one target (a project or a server): the palette lists the
 * actions, then, once one is picked, the targets it can run on, each one enabled
 * or disabled with a reason. An action without `run` is listed as "Soon".
 *
 * To add an action, fill in its entry below (the ones already listed hold the id and icon):
 * 1. `available(target, context)`: return `undefined` when it can run, else the key
 *    of a reason under `palette.reasons` (add it to the 7 locale files).
 * 2. `run(target, navigate)`: usually navigates to the target's page with an intent in
 *    a typed search param (see `deploy` on the project route in `router.tsx`: the page reads
 *    it, opens its confirmation, then clears it). Never start anything from here without
 *    the page's own confirmation.
 * 3. Make sure `palette.actions.<id>` (label) exists in the 7 locale files.
 * To add a new action id, extend `ActionId` and add an entry to `ACTIONS`.
 */

export type ActionId = 'deploy' | 'restart' | 'ssh' | 'backup'

export interface PaletteTargets {
  project: ProjectSummary
  server: ServerSummary
}
export type TargetKind = keyof PaletteTargets

/** Data an action may need to tell whether a target is available. */
export interface PaletteContext {
  servers: ServerSummary[]
  /** The hub offers terminals. */
  terminal: boolean
  /** The latest deployments across projects. */
  deployments: DeploymentSummary[]
  /** Every project's backups. */
  backups: BackupSummary[]
  /** How many containers each project has, by id; only loaded for actions that `need` it, undefined until known. */
  containers?: Record<string, number>
}

export type Navigate = ReturnType<typeof useNavigate>

/** Key of a reason under `palette.reasons`. */
export type Reason = 'notReady' | 'serverOffline' | 'noCommands' | 'running' | 'checking' | 'noContainers' | 'backupRunning' | 'terminalDisabled'

interface Base {
  id: ActionId
  icon: LucideIcon
  /** Data loaded only once the action is picked, being costly (asks every server). */
  needs?: 'containers'
}
export type PaletteAction = {
  [K in TargetKind]: Base & {
    target: K
    available?: (target: PaletteTargets[K], context: PaletteContext) => Reason | undefined
    run?: (target: PaletteTargets[K], navigate: Navigate) => void
  }
}[TargetKind]

export const ACTIONS: PaletteAction[] = [
  {
    id: 'deploy',
    icon: Rocket,
    target: 'project',
    available: (project, { servers, deployments }) =>
      deployBlock(
        project,
        servers.find((s) => s.id === project.server_id),
        deployments.some((d) => d.project_id === project.id && d.status === 'running'),
      ),
    run: (project, navigate) => void navigate({ to: '/projets/$projectId', params: { projectId: project.id }, search: { deploy: true } }),
  },
  {
    id: 'restart',
    icon: Power,
    target: 'project',
    needs: 'containers',
    available: (project, { servers, containers }) => {
      if (!servers.find((s) => s.id === project.server_id)?.online) return 'serverOffline'
      if (!containers) return 'checking'
      return containers[project.id] ? undefined : 'noContainers'
    },
    run: (project, navigate) => void navigate({ to: '/projets/$projectId', params: { projectId: project.id }, search: { restart: true } }),
  },
  {
    id: 'ssh',
    icon: SquareTerminal,
    target: 'server',
    available: (server) => (!server.online ? 'serverOffline' : server.terminal ? undefined : 'terminalDisabled'),
    // Opens the terminal panel over the current page: nothing runs until one types in it.
    run: (server) => openTerminal(server.id),
  },
  {
    id: 'backup',
    icon: Database,
    target: 'project',
    available: (project, { servers, backups }) =>
      backupBlock(
        project,
        servers.find((s) => s.id === project.server_id),
        backups.some((b) => b.project_id === project.id && isRunning(b)),
      ),
    run: (project, navigate) => void navigate({ to: '/projets/$projectId', params: { projectId: project.id }, search: { backup: true } }),
  },
]

/** Whether the action can run at all yet (otherwise it is listed as "Soon"). */
export const isRunnable = (action: PaletteAction) => !!action.run
