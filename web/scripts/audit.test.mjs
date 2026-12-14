import assert from 'node:assert/strict'
import { test } from 'node:test'
import { checkAudit } from './audit.mjs'

/** The shape of `npm audit --json` (report version 2), trimmed. */
const advisory = (name, ghsa, severity = 'high') => ({
  source: 1097678,
  name,
  dependency: name,
  title: `Prototype Pollution in ${name}`,
  url: `https://github.com/advisories/${ghsa}`,
  severity,
  range: '<1.2.6',
})
const report = (vulnerabilities) => ({ auditReportVersion: 2, vulnerabilities, metadata: { vulnerabilities: {} } })
const QS = 'GHSA-hrpp-h998-j3pp'
const BODY_PARSER = 'GHSA-qwcr-r2fm-qrc7'
const vulnerable = report({
  qs: { name: 'qs', severity: 'high', via: [advisory('qs', QS)], effects: ['body-parser'] },
  // Its own advisory, and the one of qs it brings in.
  'body-parser': { name: 'body-parser', severity: 'high', via: [advisory('body-parser', BODY_PARSER), 'qs'], effects: [] },
})

test('accepts a report without advisories', () => {
  assert.deepEqual(checkAudit(report({}), []), { errors: [], warnings: [], advisories: 0 })
})

test('fails on every advisory, once, named by its GHSA id', () => {
  const { errors } = checkAudit(vulnerable, [])
  assert.deepEqual(errors, [
    `${QS} qs (high): Prototype Pollution in qs https://github.com/advisories/${QS}`,
    `${BODY_PARSER} body-parser (high): Prototype Pollution in body-parser https://github.com/advisories/${BODY_PARSER}`,
  ])
})

test('lets the advisories of the allow list pass', () => {
  const ignore = [
    { id: QS, reason: 'only reachable through a parser the UI never calls' },
    { id: BODY_PARSER, reason: 'no fixed release yet' },
  ]
  assert.deepEqual(checkAudit(vulnerable, ignore), { errors: [], warnings: [], advisories: 2 })
})

test('fails on an allowed advisory without a reason', () => {
  const { errors } = checkAudit(vulnerable, [{ id: QS, reason: ' ' }, { id: BODY_PARSER, reason: 'no fixed release yet' }])
  assert.deepEqual(errors, [`audit-ignore.json ${QS}: give the reason the advisory is ignored`])
})

test('warns about an allowed advisory npm audit no longer reports', () => {
  const { errors, warnings } = checkAudit(report({}), [{ id: QS, reason: 'no fixed release yet' }])
  assert.deepEqual(errors, [])
  assert.deepEqual(warnings, [`audit-ignore.json ${QS}: npm audit no longer reports it. Remove it.`])
})

test('names an advisory without a GHSA URL by its npm number', () => {
  const { url: _, ...noUrl } = advisory('minimist', '')
  const { errors } = checkAudit(report({ minimist: { name: 'minimist', via: [noUrl] } }), [])
  assert.deepEqual(errors, ['1097678 minimist (high): Prototype Pollution in minimist'])
})

test('fails when npm audit gives an error or no report', () => {
  const failed = { error: { code: 'ENOLOCK', summary: 'This command requires an existing lockfile.' } }
  assert.deepEqual(checkAudit(failed, []).errors, ['npm audit failed: This command requires an existing lockfile.'])
  assert.deepEqual(checkAudit({}, []).errors, ['npm audit gave no report'])
})
