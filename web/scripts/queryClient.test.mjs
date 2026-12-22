import assert from 'node:assert/strict'
import { test } from 'node:test'
import { onlineManager } from '@tanstack/react-query'
import { queryClient } from '../src/lib/queryClient.ts'

const settled = () => new Promise((resolve) => setImmediate(resolve))

test('an action confirmed offline fails at once, and does not run once back online', async (t) => {
  // As its provider does: it runs what waits for the network when it comes back.
  queryClient.mount()
  t.after(() => {
    onlineManager.setOnline(true)
    queryClient.unmount()
  })
  onlineManager.setOnline(false)
  let sent = 0
  const deploy = queryClient.getMutationCache().build(queryClient, {
    mutationFn: async () => {
      sent++
      if (!onlineManager.isOnline()) throw new TypeError('Failed to fetch')
    },
  })
  deploy.execute().catch(() => {})
  await settled()
  assert.equal(deploy.state.status, 'error')
  assert.equal(deploy.state.error.message, 'Failed to fetch')

  onlineManager.setOnline(true)
  await settled()
  assert.equal(sent, 1)
  assert.equal(deploy.state.status, 'error')
})
