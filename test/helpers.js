import assert from 'node:assert/strict'
import { describe, it, beforeEach } from 'node:test'

import { makePlugin } from '@haraka/test-fixtures'

const phases = ['mail', 'rcpt']
const types = ['white', 'black']
const cases = types.flatMap((type) => phases.map((phase) => ({ type, phase })))

describe('in_list', () => {
  let plugin
  beforeEach(() => {
    plugin = makePlugin('access', { register: false })
  })

  for (const { type, phase } of cases) {
    it(`${type}, ${phase}`, () => {
      plugin.list = {
        [type]: {
          [phase]: { 'matt@exam.ple': true, 'matt@example.com': true },
        },
      }
      assert.equal(plugin.in_list(type, phase, 'matt@exam.ple'), true)
      assert.equal(plugin.in_list(type, phase, 'matt@example.com'), true)
      assert.equal(plugin.in_list(type, phase, 'matt@non-exist'), false)
    })
  }

  it('lowercases the address before lookup', () => {
    plugin.list = { white: { mail: { 'matt@exam.ple': true } } }
    assert.equal(plugin.in_list('white', 'mail', 'MATT@exam.ple'), true)
  })

  it('returns false when phase is undefined', () => {
    plugin.list = { white: { mail: {} } }
    assert.equal(
      plugin.in_list('white', 'bogus_phase', 'user@example.com'),
      false,
    )
  })

  it('returns false when address is empty', () => {
    plugin.list = { white: { mail: {} } }
    assert.equal(plugin.in_list('white', 'mail', ''), false)
    assert.equal(plugin.in_list('white', 'mail', undefined), false)
  })
})

describe('in_re_list', () => {
  let plugin
  beforeEach(() => {
    plugin = makePlugin('access', { register: false })
  })

  for (const { type, phase } of cases) {
    it(`${type}, ${phase}`, () => {
      plugin.list_re = {
        [type]: { [phase]: [/^(.*exam.ple)$/i, /^(.*example.com)$/i] },
      }
      assert.equal(plugin.in_re_list(type, phase, 'matt@exam.ple'), true)
      assert.equal(plugin.in_re_list(type, phase, 'matt@example.com'), true)
      assert.equal(plugin.in_re_list(type, phase, 'matt@non-exist'), false)
    })
  }

  it('logs the matching regex pattern when list has entries', () => {
    // Regression: in_re_list was reading .source off the filename string
    // (cfg.re[type][phase]) instead of the compiled RegExp (list_re[type][phase]),
    // so the "empty file" debug fired on every check and a per-match debug
    // line was never produced.
    const logs = []
    plugin.list_re = {
      white: { mail: [new RegExp('^(.*@example\\.com)$', 'i')] },
    }
    plugin.logdebug = (msg) => logs.push(msg)

    plugin.in_re_list('white', 'mail', 'user@example.com')

    const joined = logs.join(' | ')
    assert.ok(
      logs.some((m) => m.startsWith('matched ') && m.includes('@example')),
      `expected a "matched" log line, got: ${joined}`,
    )
    assert.ok(
      !logs.some((m) => m.startsWith('empty file:')),
      `did not expect an "empty file" log line, got: ${joined}`,
    )
  })
})

describe('load_file', () => {
  let plugin
  beforeEach(() => {
    plugin = makePlugin('access', { configDir: import.meta.dirname })
  })

  it('case normalizing', () => {
    plugin.load_file('white', 'rcpt')
    assert.equal(plugin.in_list('white', 'rcpt', 'admin2@example.com'), true)
    assert.equal(plugin.in_list('white', 'rcpt', 'admin2@example.com'), true) // was ADMIN2@EXAMPLE.com
    assert.equal(plugin.in_list('white', 'rcpt', 'admin1@example.com'), true) // was admin3@EXAMPLE.com
  })
})

describe('load_re_file', () => {
  let plugin
  beforeEach(() => {
    plugin = makePlugin('access', { configDir: import.meta.dirname })
  })

  it('whitelist', () => {
    plugin.load_re_file('white', 'mail')
    assert.ok(plugin.list_re)
    assert.equal(
      plugin.in_re_list('white', 'mail', 'list@harakamail.com'),
      true,
    )
    assert.equal(plugin.in_re_list('white', 'mail', 'list@harail.com'), false)
    assert.equal(plugin.in_re_list('white', 'mail', 'LIST@harail.com'), false)
  })
})

describe('load_access_ini', () => {
  let plugin, files
  beforeEach(() => {
    plugin = makePlugin('access', { register: false })
    plugin.init_config()
    files = {}
    plugin.config.get = (name) => files[name] ?? {}
  })

  const access_ini = (deny_msg) => ({
    check: { any: true, conn: true, mail: true, rcpt: true },
    rcpt: { accept: false },
    deny_msg,
  })

  it('a reload drops a deny_msg removed from access.ini', () => {
    files['access.ini'] = access_ini({ mail: 'Go away' })
    plugin.load_access_ini()
    assert.equal(plugin.cfg.deny_msg.mail, 'Go away')

    files['access.ini'] = access_ini()
    plugin.load_access_ini()
    assert.equal(plugin.cfg.deny_msg.mail, 'That sender cannot send mail here')
  })

  it('reads deny_msg from the files of the plugins it replaced', () => {
    files['access.ini'] = access_ini()
    files['mail_from.access.ini'] = { general: { deny_msg: 'No' } }
    plugin.load_access_ini()
    assert.equal(plugin.cfg.deny_msg.mail, 'No')
  })

  it('reloads when those files change', () => {
    const watched = []
    plugin.config.get = (name, ...args) => {
      if (args.some((a) => typeof a === 'function')) watched.push(name)
      return access_ini()
    }
    plugin.load_access_ini()
    assert.deepEqual(watched.sort(), [
      'access.ini',
      'connect.rdns_access.ini',
      'mail_from.access.ini',
      'rcpt_to.access.ini',
    ])
  })
})
