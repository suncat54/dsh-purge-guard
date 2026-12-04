/**
 * Plugin wiring: service injection, startup verification, and the three
 * surfaces the operator reaches (prompt section, command, tool).
 *
 * The fake host mirrors Cordis semantics this plugin relies on: `ctx.inject`
 * defers its callback until the service exists, `ctx.effect` collects a
 * disposer, and a child context carries the injected service.
 */

import assert from 'node:assert/strict'
import { after, before, test } from 'node:test'
import { apply, runAction } from '../src/index.js'
import { makeFixture } from './helpers/fixture.js'

/** Build a minimal Cordis-like host. */
function makeHost() {
  const state = {
    sections: [],
    commands: [],
    tools: [],
    hooks: [],
    deps: [],
    disposers: [],
    logs: [],
  }
  const logger = {
    info: (...args) => state.logs.push(['info', ...args]),
    warn: (...args) => state.logs.push(['warn', ...args]),
    error: (...args) => state.logs.push(['error', ...args]),
  }
  const ctx = {
    logger,
    inject(names, callback) {
      state.deps.push({ names, callback })
    },
    effect(fn) {
      const disposer = fn()
      if (typeof disposer === 'function') state.disposers.push(disposer)
    },
    on(event, handler) {
      state.hooks.push({ event, handler })
      return () => {}
    },
    emit() {},
  }
  const child = {
    logger,
    effect: ctx.effect,
    on: ctx.on,
    systemPrompt: {
      section(section) {
        state.sections.push(section)
        return () => {}
      },
    },
    commands: {
      register(definition) {
        state.commands.push(definition)
        return () => {}
      },
    },
    tools: {
      register(definition) {
        state.tools.push(definition)
        return () => {}
      },
    },
  }
  return { ctx, child, state, logger }
}

let fixture
let host
let guard

before(async () => {
  fixture = await makeFixture({ compromised: true })
  host = makeHost()
  guard = await apply(host.ctx, {
    dshHome: fixture.dshHome,
    installRoots: [fixture.appRoot],
    verifyOnStart: 'fast',
    auditLog: false,
  })
  for (const dependency of host.state.deps) dependency.callback(host.child)
})

after(async () => {
  for (const disposer of host.state.disposers) disposer()
  await fixture?.cleanup()
})

test('startup verification runs before the plugin reports itself ready', () => {
  assert.ok(guard.state.report, 'a startup scan must have produced a report')
  assert.equal(guard.state.report.compromised, true)
  const messages = host.state.logs.map(([level, message]) => [level, String(message)])
  assert.ok(messages.some(([level, message]) => level === 'warn' && message.includes('integrity-compromised')))
  assert.ok(messages.some(([level, message]) => level === 'info' && message.includes('ready')))
})

test('the plugin injects exactly the three services it needs, all optional', () => {
  const names = host.state.deps.map((dependency) => dependency.names.join(','))
  assert.deepEqual(names.sort(), ['commands', 'systemPrompt', 'tools'])
})

test('both prompt sections, the command and the tool are registered', () => {
  assert.deepEqual(host.state.sections.map((section) => section.name).sort(), [
    'purge-guard:integrity-status',
    'purge-guard:trust-boundary',
  ])

  const [command] = host.state.commands
  assert.equal(command.name, 'purge-guard')
  assert.equal(typeof command.handler, 'function')

  const [tool] = host.state.tools
  assert.equal(tool.name, 'purge_guard')
  assert.equal(tool.parameters.type, 'object')
  assert.equal(typeof tool.output.render, 'function')
  assert.equal(typeof tool.execute, 'function')

  // The status section is empty until a compromised scan exists, then it is not.
  const status = host.state.sections.find((section) => section.name === 'purge-guard:integrity-status')
  assert.match(status.text(), /INTEGRITY WARNING/)
})

test('the command reports the verdict as a human command result', async () => {
  const result = await host.state.commands[0].handler({ rawInput: 'scan' })
  assert.equal(result.kind, 'error', 'a compromised install must not report success')
  assert.match(result.text, /TAMPERING DETECTED/)
  assert.match(result.text, /core-code-patch/)
})

test('the tool returns a projection that matches its declared output schema', async () => {
  const result = await host.state.tools[0].execute({ action: 'status' })
  assert.equal(typeof result.action, 'string')
  assert.equal(typeof result.ok, 'boolean')
  assert.equal(typeof result.text, 'string')
  assert.ok(Array.isArray(result.findings))
  for (const finding of result.findings) {
    assert.equal(typeof finding.ruleId, 'string')
    assert.equal(typeof finding.severity, 'string')
    assert.equal(typeof finding.title, 'string')
  }
  const rendered = host.state.tools[0].output.render({}, result)
  assert.equal(rendered[0].type, 'text')
  assert.equal(rendered[0].text, result.text)
})

test('an unknown action is refused without throwing', async () => {
  const result = await runAction(guard, 'destroy-everything')
  assert.equal(result.ok, false)
  assert.match(result.text, /Unknown action/)
})

test('a disabled plugin does nothing at all', async () => {
  const quietHost = makeHost()
  const result = await apply(quietHost.ctx, { enabled: false })
  assert.equal(result, undefined)
  assert.equal(quietHost.state.deps.length, 0)
  assert.equal(quietHost.state.sections.length, 0)
})