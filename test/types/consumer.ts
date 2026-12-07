import * as access from 'haraka-plugin-access'

const hooks: Array<(...args: any[]) => unknown> = [
  access.register,
  access.rdns_access,
  access.mail_from_access,
  access.rcpt_to_access,
  access.any,
  access.data_any,
]

const listed: boolean = access.in_list.call(
  { list: { white: { mail: {} } }, logdebug() {} },
  'white',
  'mail',
  'user@example.com',
)

// @ts-expect-error the address is a string
access.in_list.call({}, 'white', 'mail', 42)

export { hooks, listed }
