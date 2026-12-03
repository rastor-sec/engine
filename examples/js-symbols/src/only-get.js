// Same vulnerable lockfile, but the project never uses the affected symbol:
// lodash.template is not called and express/axios are not imported.
import { get } from 'lodash'

export const value = get({ a: 1 }, 'a', 'default')
