import { DENY, OK } from '@haraka/constants'
import { parseHeader } from '@haraka/email-address'
import * as net_utils from '@haraka/net-utils'
import * as tlds from '@haraka/tld'
import * as utils from '@haraka/utils'

const DEFAULT_DENY_MSG = {
  conn: 'You are not allowed to connect',
  mail: 'That sender cannot send mail here',
  rcpt: 'That recipient is not allowed',
}

export function register() {
  this.init_config() // init this.cfg
  this.init_lists()
  this.load_access_ini() // update with *.ini settings

  for (const c of ['black', 'white']) {
    for (const p in this.cfg[c]) {
      this.load_file(c, p)
    }
    for (const p in this.cfg.re[c]) {
      this.load_re_file(c, p)
    }
  }

  if (this.cfg.check.conn) {
    this.register_hook('connect', 'rdns_access')
  }
  if (this.cfg.check.mail) {
    this.register_hook('mail', 'mail_from_access')
  }
  if (this.cfg.check.rcpt) {
    this.register_hook('rcpt', 'rcpt_to_access')
  }

  if (this.cfg.check.any) {
    // the TLD lists load asynchronously, and load_domain_file needs them
    this.tlds_ready = tlds.ready.then(
      () => this.load_domain_file('domain', 'any'),
      (err) =>
        this.logerror(
          `TLD lists: ${err.message}; the access.domains list is off`,
        ),
    )
    for (const hook of ['connect', 'helo', 'ehlo', 'mail', 'rcpt']) {
      this.register_hook(hook, 'any')
    }
    this.register_hook('data_post', 'data_any')
  }
}

export function init_config() {
  this.cfg = {
    deny_msg: { ...DEFAULT_DENY_MSG },
    domain: {
      any: 'access.domains',
    },
    white: {
      conn: 'connect.rdns_access.whitelist',
      mail: 'mail_from.access.whitelist',
      rcpt: 'rcpt_to.access.whitelist',
    },
    black: {
      conn: 'connect.rdns_access.blacklist',
      mail: 'mail_from.access.blacklist',
      rcpt: 'rcpt_to.access.blacklist',
    },
    re: {
      black: {
        conn: 'connect.rdns_access.blacklist_regex',
        mail: 'mail_from.access.blacklist_regex',
        rcpt: 'rcpt_to.access.blacklist_regex',
      },
      white: {
        conn: 'connect.rdns_access.whitelist_regex',
        mail: 'mail_from.access.whitelist_regex',
        rcpt: 'rcpt_to.access.whitelist_regex',
      },
    },
  }
}

export function load_access_ini() {
  const cfg = this.config.get(
    'access.ini',
    {
      booleans: [
        '+check.any',
        '+check.conn',
        '+check.mail',
        '+check.rcpt',
        '-rcpt.accept',
      ],
    },
    () => {
      this.load_access_ini()
    },
  )

  this.cfg.check = cfg.check
  this.cfg.deny_msg = { ...DEFAULT_DENY_MSG, ...cfg.deny_msg }

  this.cfg.rcpt = cfg.rcpt

  // backwards compatibility with the rdns_access, mail_from.access, and
  // rcpt_to.access plugins this one replaced
  const compatFiles = {
    mail: 'mail_from.access.ini',
    rcpt: 'rcpt_to.access.ini',
    conn: 'connect.rdns_access.ini',
  }
  for (const [phase, file] of Object.entries(compatFiles)) {
    const compat = this.config.get(file, () => this.load_access_ini())
    if (compat?.general?.deny_msg) {
      this.cfg.deny_msg[phase] = compat.general.deny_msg
    }
  }
}

export function init_lists() {
  // null-prototype maps prevent prototype pollution from config-file entries
  // (e.g. an entry of `__proto__` cannot reach Object.prototype)
  const bag = () => Object.create(null)
  this.list = {
    black: { conn: bag(), mail: bag(), rcpt: bag() },
    white: { conn: bag(), mail: bag(), rcpt: bag() },
    domain: { any: bag() },
  }
  this.list_re = {
    black: bag(),
    white: bag(),
  }
}

const invalidHosts = new Set([
  undefined,
  null,
  '',
  'DNSERROR',
  'Unknown',
  'NXDOMAIN',
])

/**
 * @param {string} hook
 * @param {any} connection
 * @param {any} params the hook's params
 * @returns {string | undefined} the domain the hook is about
 */
export function get_domain(hook, connection, params) {
  switch (hook) {
    case 'connect':
      if (invalidHosts.has(connection.remote.host)) return
      return connection.remote.host
    case 'helo':
    case 'ehlo':
      if (net_utils.is_ip_literal(params)) return
      return params
    case 'mail':
    case 'rcpt':
      return params?.[0]?.host
  }
  return
}

/**
 * @param {string | undefined} email
 * @param {string} domain
 * @param {string} org_domain
 * @returns {boolean} whether access.domains has a ! entry for any of them
 */
export function any_whitelist(email, domain, org_domain) {
  return [email, domain, org_domain].some(
    (entry) => entry && this.in_list('domain', 'any', `!${entry}`),
  )
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @param {any} params
 */
export async function any(next, connection, params) {
  if (!this.cfg.check.any) return next()
  const { hook } = connection
  await this.tlds_ready
  // Haraka ignores the promise an async hook returns: a throw must not escape
  try {
    this.check_any(next, connection, params, hook)
  } catch (err) {
    connection.logerror(this, err.stack)
    next()
  }
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @param {any} params
 * @param {string} hook
 */
export function check_any(next, connection, params, hook) {
  if (!hook) {
    connection.logerror(this, 'hook detection failed')
    return next()
  }

  // step 1: get a domain name from whatever info is available
  const domain = this.get_domain(hook, connection, params)
  if (!domain) {
    connection.logdebug(this, `domain detect failed on hook: ${hook}`)
    return next()
  }
  if (!/\./.test(domain)) {
    connection.results.add(this, {
      fail: `invalid domain: ${domain}`,
      emit: true,
    })
    return next()
  }

  const org_domain = tlds.get_organizational_domain(domain)
  if (!org_domain) {
    connection.loginfo(this, `no org domain from ${domain}`)
    return next()
  }

  const file = this.cfg.domain.any

  // step 2: check for whitelist
  const email = ['mail', 'rcpt'].includes(hook)
    ? params?.[0]?.address
    : undefined
  if (this.any_whitelist(email, domain, org_domain)) {
    const whiteResults = {
      pass: `${hook}:${file}`,
      whitelist: true,
      emit: true,
    }
    connection.results.add(this, whiteResults)
    return next()
  }

  // step 3: check for blacklist
  if (this.in_list('domain', 'any', org_domain)) {
    connection.results.add(this, {
      fail: `${file}(${org_domain})`,
      blacklist: true,
      emit: true,
    })
    return next(DENY, 'You are not welcome here.')
  }

  connection.results.add(this, { msg: `unlisted(${hook}:any)` })
  next()
}

/**
 * @param {any} connection
 * @param {'white' | 'black'} color
 * @param {string} file
 */
export function rdns_store_results(connection, color, file) {
  switch (color) {
    case 'white':
      connection.results.add(this, { whitelist: true, pass: file, emit: true })
      break
    case 'black':
      connection.results.add(this, { fail: file, emit: true })
      break
  }
}

/**
 * @param {any} connection
 * @param {'white' | 'black'} color
 * @returns {boolean}
 */
export function rdns_is_listed(connection, color) {
  const addrs = [connection.remote.ip, connection.remote.host]

  for (let addr of addrs) {
    if (!addr) continue // empty rDNS host
    addr = addr.toLowerCase()

    let file = this.cfg[color].conn
    connection.logdebug(this, `checking ${addr} against ${file}`)

    if (this.in_list(color, 'conn', addr)) {
      this.rdns_store_results(connection, color, file)
      return true
    }

    file = this.cfg.re[color].conn
    connection.logdebug(this, `checking ${addr} against ${file}`)
    if (this.in_re_list(color, 'conn', addr, connection)) {
      this.rdns_store_results(connection, color, file)
      return true
    }
  }

  return false
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 */
export function rdns_access(next, connection) {
  if (!this.cfg.check.conn) return next()

  if (this.rdns_is_listed(connection, 'white')) return next()

  const deny_msg = `${connection.remote.host} [${connection.remote.ip}] ${this.cfg.deny_msg.conn}`
  if (this.rdns_is_listed(connection, 'black')) return next(DENY, deny_msg)

  connection.results.add(this, { msg: 'unlisted(conn)' })
  next()
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @param {[{ address?: string } | undefined, ...any[]]} params
 */
export function mail_from_access(next, connection, params) {
  if (!this.cfg.check.mail) return next()

  const mail_from = params?.[0]?.address
  if (!mail_from) {
    connection.transaction.results.add(this, {
      skip: 'null sender',
      emit: true,
    })
    return next()
  }

  // address whitelist checks
  let file = this.cfg.white.mail
  connection.logdebug(this, `checking ${mail_from} against ${file}`)
  if (this.in_list('white', 'mail', mail_from)) {
    connection.transaction.results.add(this, { pass: file, emit: true })
    return next()
  }

  file = this.cfg.re.white.mail
  connection.logdebug(this, `checking ${mail_from} against ${file}`)
  if (this.in_re_list('white', 'mail', mail_from, connection)) {
    connection.transaction.results.add(this, { pass: file, emit: true })
    return next()
  }

  // address blacklist checks
  file = this.cfg.black.mail
  if (this.in_list('black', 'mail', mail_from)) {
    connection.transaction.results.add(this, { fail: file, emit: true })
    return next(DENY, `${mail_from} ${this.cfg.deny_msg.mail}`)
  }

  file = this.cfg.re.black.mail
  connection.logdebug(this, `checking ${mail_from} against ${file}`)
  if (this.in_re_list('black', 'mail', mail_from, connection)) {
    connection.transaction.results.add(this, { fail: file, emit: true })
    return next(DENY, `${mail_from} ${this.cfg.deny_msg.mail}`)
  }

  connection.transaction.results.add(this, { msg: 'unlisted(mail)' })
  next()
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 * @param {[{ address?: string } | undefined, ...any[]]} params
 */
export function rcpt_to_access(next, connection, params) {
  if (!this.cfg.check.rcpt) return next()

  const pass_status = this.cfg.rcpt.accept ? OK : undefined

  const rcpt_to = params?.[0]?.address

  // address whitelist checks
  if (!rcpt_to) {
    connection.transaction.results.add(this, {
      skip: 'null rcpt',
      emit: true,
    })
    return next()
  }

  let file = this.cfg.white.rcpt
  if (this.in_list('white', 'rcpt', rcpt_to)) {
    connection.transaction.results.add(this, { pass: file, emit: true })
    return next(pass_status)
  }

  file = this.cfg.re.white.rcpt
  if (this.in_re_list('white', 'rcpt', rcpt_to, connection)) {
    connection.transaction.results.add(this, { pass: file, emit: true })
    return next(pass_status)
  }

  // address blacklist checks
  file = this.cfg.black.rcpt
  if (this.in_list('black', 'rcpt', rcpt_to)) {
    connection.transaction.results.add(this, { fail: file, emit: true })
    return next(DENY, `${rcpt_to} ${this.cfg.deny_msg.rcpt}`)
  }

  file = this.cfg.re.black.rcpt
  if (this.in_re_list('black', 'rcpt', rcpt_to, connection)) {
    connection.transaction.results.add(this, { fail: file, emit: true })
    return next(DENY, `${rcpt_to} ${this.cfg.deny_msg.rcpt}`)
  }

  connection.transaction.results.add(this, { msg: 'unlisted(rcpt)' })
  next()
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 */
export async function data_any(next, connection) {
  await this.tlds_ready
  try {
    this.check_from_header(next, connection)
  } catch (err) {
    connection.logerror(this, err.stack)
    next()
  }
}

/**
 * @param {(code?: number, msg?: string) => void} next
 * @param {any} connection
 */
export function check_from_header(next, connection) {
  const hdr_from = connection.transaction.header.get_decoded('From')
  if (!hdr_from) {
    connection.transaction.results.add(this, { fail: 'data(missing_from)' })
    return next()
  }

  let hdr_addr
  try {
    hdr_addr = parseHeader(hdr_from)[0]
  } catch {
    /* hdr_addr stays undefined */
  }
  if (!hdr_addr) {
    connection.transaction.results.add(this, {
      fail: `data(unparsable_from:${hdr_from})`,
    })
    return next()
  }

  const hdr_dom = tlds.get_organizational_domain(hdr_addr.host)
  if (!hdr_dom) {
    connection.transaction.results.add(this, {
      fail: `data(no_od_from:${hdr_addr})`,
    })
    return next()
  }

  const file = this.cfg.domain.any
  if (this.any_whitelist(hdr_addr.address, hdr_addr.host, hdr_dom)) {
    connection.results.add(this, { pass: file, whitelist: true, emit: true })
    return next()
  }

  if (this.in_list('domain', 'any', hdr_dom)) {
    connection.results.add(this, {
      fail: `${file}(${hdr_dom})`,
      blacklist: true,
      emit: true,
    })
    return next(DENY, 'Email from that domain is not accepted here.')
  }

  connection.results.add(this, { msg: 'unlisted(any)' })
  next()
}

/**
 * @param {'white' | 'black' | 'domain'} type
 * @param {string} phase conn, mail, rcpt, or any
 * @param {string | null | undefined} address
 * @returns {boolean}
 */
export function in_list(type, phase, address) {
  if (this.list[type][phase] === undefined) {
    this.logdebug(`phase not defined: ${phase}`)
    return false
  }
  if (!address) return false
  if (this.list[type][phase][address.toLowerCase()]) return true
  return false
}

/**
 * @param {'white' | 'black'} type
 * @param {string} phase conn, mail, or rcpt
 * @param {string} address
 * @param {any} [connection] for debug logging
 * @returns {boolean}
 */
export function in_re_list(type, phase, address, connection) {
  const regexes = this.list_re[type][phase]
  if (!regexes?.length) return false

  const log = connection
    ? (m) => connection.logdebug(this, m)
    : (m) => this.logdebug(m)

  for (const re of regexes) {
    if (re.test(address)) {
      log(`matched ${address} against ${re.source}`)
      return true
    }
  }
  log(`no match for ${address} in ${type}/${phase}`)
  return false
}

/**
 * @param {'white' | 'black'} type
 * @param {string} phase
 */
export function load_file(type, phase) {
  if (!this.cfg.check[phase]) {
    this.logdebug(`skipping ${this.cfg[type][phase]}`)
    return
  }

  const file_name = this.cfg[type][phase]

  // load config with a self-referential callback
  const list = this.config.get(file_name, 'list', () => {
    this.load_file(type, phase)
  })

  // toLower when loading spends a fraction of a second at load time
  // to save millions of seconds during run time.
  const listAsHash = Object.create(null) // null-proto: see init_lists
  for (const entry of list) {
    listAsHash[entry.toLowerCase()] = true
  }
  this.list[type][phase] = listAsHash
}

/**
 * @param {'white' | 'black'} type
 * @param {string} phase
 */
export function load_re_file(type, phase) {
  if (!this.cfg.check[phase]) {
    this.logdebug(`skipping ${this.cfg.re[type][phase]}`)
    return
  }

  const regex_list = utils.valid_regexes(
    this.config.get(this.cfg.re[type][phase], 'list', () => {
      this.load_re_file(type, phase)
    }),
  )

  if (regex_list.length === 0) {
    this.logdebug(`empty file: ${this.cfg.re[type][phase]}`)
    this.list_re[type][phase] = []
    return
  }

  // compile the regexes at the designated location
  this.list_re[type][phase] = regex_list.map((r) => new RegExp(`^(${r})$`, 'i'))
}

/**
 * @param {'domain'} type
 * @param {string} phase
 */
export function load_domain_file(type, phase) {
  if (!this.cfg.check[phase]) {
    this.logdebug(`skipping ${this.cfg[type][phase]}`)
    return
  }

  const file_name = this.cfg[type][phase]
  const list = this.config.get(file_name, 'list', () => {
    this.load_domain_file(type, phase)
  })

  const listAsHash = Object.create(null) // null-proto: see init_lists
  for (const entry of list) {
    // whitelist entries (!prefix) and email addresses are stored verbatim;
    // bare domains are reduced to the organizational domain
    if (entry.startsWith('!') || entry.includes('@')) {
      listAsHash[entry.toLowerCase()] = true
      continue
    }
    const d = tlds.get_organizational_domain(entry)
    if (d) listAsHash[d.toLowerCase()] = true
  }
  this.list[type][phase] = listAsHash
}
