import type { DeploymentSummary } from '../api/types'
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
