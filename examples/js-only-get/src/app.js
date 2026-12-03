// Same vulnerable lockfile as js-symbols, but the project only uses safe
// lodash helpers: template/toNumber/trim are never called.
import { get } from 'lodash'

export const value = get({ a: 1 }, 'a', 'default')
