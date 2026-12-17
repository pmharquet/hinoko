import type { AiPreset, AiWorkspace, AiWorkspaceState, FileChange, WorkspaceStatus } from '../api/types'
import type { Tone } from './tones'

/** The tone of each state of an AI workspace, for its flame. */
export const STATE_TONE: Record<AiWorkspaceState, Tone> = { creating: 'encours', running: 'ok', stopped: 'veille', failed: 'panne' }

/** The label of each state: a container's, but for its creation. */
export const STATE_LABEL = {
  creating: 'aiWorkspaces.creating',
  running: 'containers.status.running',
  stopped: 'containers.status.exited',
  failed: 'proxy.state.failed',
} as const satisfies Record<AiWorkspaceState, string>

/** Longest workspace name, as the hub checks it. */
export const MAX_NAME = 64

/** A workspace name the hub takes: its branch, `ai/<name>`, is a valid branch name. */
export function isWorkspaceName(name: string): boolean {
  const n = name.trim()
  return n.length > 0 && n.length <= MAX_NAME && /^[A-Za-z0-9._-]+$/.test(n) && !/^[.-]/.test(n) && !n.endsWith('.') && !n.endsWith('.lock') && !n.includes('..')
}

/** A branch name the hub takes as a base, or nothing (the remote's default). */
export function isBaseBranch(name: string): boolean {
  const n = name.trim()
  return (
    n === '' ||
    (n.length <= 200 &&
      /^[A-Za-z0-9._/-]+$/.test(n) &&
      !/^[-./]/.test(n) &&
      !/[/.]$/.test(n) &&
      !n.endsWith('.lock') &&
      !n.includes('..') &&
      !n.includes('//') &&
      !n.includes('/.'))
  )
}

/**
 * Whether only the workspace's owner may start it and open its terminals: it
 * uses their subscription tokens, which no other account gets.
 */
export const ownerOnly = (workspace: AiWorkspace, username: string) => workspace.use_tokens && workspace.owner !== null && workspace.owner !== username

/** The variables a workspace's API keys can set: its preset's, then those it already has. */
export function keyVars(workspace: AiWorkspace, presets: AiPreset[] | undefined): string[] {
  const preset = presets?.find((p) => p.id === workspace.preset_id)
  return [...new Set([...(preset?.key_vars ?? []), ...workspace.keys])]
}

/** A list typed in one field (variables, folders): split on commas and spaces, each once. */
export function parseList(text: string): string[] {
  return [...new Set(text.split(/[\s,]+/).filter(Boolean))]
}

/** What a line of a patch is, for its colour. */
export type DiffLine = 'file' | 'hunk' | 'add' | 'del' | 'meta' | 'context'

export function diffLine(line: string): DiffLine {
  if (line.startsWith('diff --git ')) return 'file'
  if (line.startsWith('@@')) return 'hunk'
  if (line.startsWith('+++ ') || line.startsWith('--- ')) return 'meta'
  if (line.startsWith('+')) return 'add'
  if (line.startsWith('-')) return 'del'
  if (/^(index |new file|deleted file|similarity |rename |old mode|new mode|Binary files)/.test(line)) return 'meta'
  return 'context'
}

/** git's letter for each kind of change, and its colour. */
export const CHANGE_MARK: Record<FileChange, { mark: string; className: string }> = {
  added: { mark: 'A', className: 'text-ok' },
  untracked: { mark: '?', className: 'text-ok' },
  modified: { mark: 'M', className: 'text-surveiller' },
  renamed: { mark: 'R', className: 'text-veille' },
  deleted: { mark: 'D', className: 'text-panne' },
  conflicted: { mark: 'U', className: 'text-attention' },
}

/** Whether the branch has commits its remote lacks: never pushed, or ahead of it. */
export const hasUnpushed = (status: WorkspaceStatus) => status.head !== null && (status.upstream === null || (status.ahead ?? 0) > 0)
