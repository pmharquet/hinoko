import assert from 'node:assert/strict'
import { readFileSync } from 'node:fs'
import { test } from 'node:test'
import { diffLine, hasUnpushed, isBaseBranch, isWorkspaceName, keyVars, ownerOnly, parseList } from '../src/lib/workspaces.ts'

const en = JSON.parse(readFileSync(new URL('../src/locales/en.json', import.meta.url), 'utf8'))

const workspace = (over = {}) => ({ preset_id: 'claude', keys: [], use_tokens: false, owner: 'alice', ...over })

test('takes the workspace names the hub takes, whose branch ai/<name> is valid', () => {
  for (const name of ['fix-login', 'v2.1', 'a_b', ' trimmed ', 'x'.repeat(64)]) assert.ok(isWorkspaceName(name), name)
  for (const name of ['', ' ', 'a/b', 'a b', '-a', '.a', 'a.', 'a..b', 'a.lock', 'é', 'x'.repeat(65)]) assert.ok(!isWorkspaceName(name), name)
})

test('takes no base branch, or a valid branch name', () => {
  for (const name of ['', 'main', 'release/1.2', 'feat/a-b']) assert.ok(isBaseBranch(name), name)
  for (const name of ['a b', '/main', 'main/', 'a//b', 'a/.b', 'a..b', 'x.lock', '-x']) assert.ok(!isBaseBranch(name), name)
})

test('keeps a workspace on its owner’s subscription to its owner', () => {
  assert.ok(ownerOnly(workspace({ use_tokens: true }), 'bob'))
  assert.ok(!ownerOnly(workspace({ use_tokens: true }), 'alice'))
  // API keys only: any administrator.
  assert.ok(!ownerOnly(workspace(), 'bob'))
  // Its owner's account is gone: the hub lets any administrator in.
  assert.ok(!ownerOnly(workspace({ use_tokens: true, owner: null }), 'bob'))
})

test('offers its preset’s key variables, then those it already has, each once', () => {
  const presets = [{ id: 'claude', key_vars: ['ANTHROPIC_API_KEY'] }]
  assert.deepEqual(keyVars(workspace({ keys: ['ANTHROPIC_API_KEY', 'EXTRA'] }), presets), ['ANTHROPIC_API_KEY', 'EXTRA'])
  // Its preset deleted: the keys it has.
  assert.deepEqual(keyVars(workspace({ preset_id: null, keys: ['EXTRA'] }), presets), ['EXTRA'])
  assert.deepEqual(keyVars(workspace(), undefined), [])
})

test('splits a typed list on commas and spaces, each entry once', () => {
  assert.deepEqual(parseList(' A_KEY, B_KEY  A_KEY\n.claude,,'), ['A_KEY', 'B_KEY', '.claude'])
  assert.deepEqual(parseList('  '), [])
})

test('tells the lines of a patch apart', () => {
  const patch = [
    'diff --git a/x b/x',
    'index 1..2 100644',
    '--- a/x',
    '+++ b/x',
    '@@ -1 +1 @@',
    '-old',
    '+new',
    ' same',
    'new file mode 100644',
  ]
  assert.deepEqual(patch.map(diffLine), ['file', 'meta', 'meta', 'meta', 'hunk', 'del', 'add', 'context', 'meta'])
})

test('pushes a branch never pushed or ahead of its remote, never one without a commit', () => {
  const status = (over) => ({ head: { sha: 'a' }, upstream: 'origin/ai/x', ahead: 0, ...over })
  assert.ok(hasUnpushed(status({ upstream: null, ahead: null })))
  assert.ok(hasUnpushed(status({ ahead: 2 })))
  assert.ok(!hasUnpushed(status()))
  assert.ok(!hasUnpushed(status({ head: null, upstream: null })))
})

/**
 * Codes of the hub's workspace routes the UI tells with a message of its own
 * (`useAiError`), or never gets: it sends no limits and no empty message,
 * offers no workspace on a folder without git, no change of a built-in preset,
 * no action on a workspace being created and only removal on a failed one.
 */
const NOT_IN_ERRORS = [
  'invalid_name',
  'invalid_url',
  'too_many_tokens',
  'invalid_limits',
  'invalid_message',
  'invalid_author',
  'not_a_repository',
  'builtin_preset',
  'workspace_creating',
  'workspace_failed',
]

test('has a message for each error code of the hub’s AI workspace routes', () => {
  const codes = new Set()
  for (const file of ['mod.rs', 'presets.rs', 'credentials.rs', '../agents/reply.rs']) {
    const source = readFileSync(new URL(`../../crates/hub/src/workspaces/${file}`, import.meta.url), 'utf8')
    const scope = file === '../agents/reply.rs' ? source.slice(source.indexOf('fn agent_error'), source.indexOf('pub fn unexpected')) : source
    for (const [, code] of scope.matchAll(/(?:invalid\(|StatusCode::[A-Z_]+,\s*)"([a-z_]+)"/g)) codes.add(code)
  }
  assert.ok(codes.has('workspaces_unavailable') && codes.has('push_rejected'), 'the hub’s codes are read')
  for (const code of codes) assert.ok(Object.hasOwn(en.errors, code) || NOT_IN_ERRORS.includes(code), `errors.${code}`)
})
