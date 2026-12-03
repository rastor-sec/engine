// Example application entrypoint used by the engine integration test.
// Only lodash and axios are imported; express and minimist are installed but
// unreachable, which the engine reports as a lower priority.
const lodash = require('lodash')
const axios = require('axios')

module.exports = { lodash, axios }
