// Example application that uses the affected lodash symbol (template) and
// ordinary API surface of axios and express.
import { get, template } from 'lodash'
import axios from 'axios'
import express from 'express'

const app = express()
const value = get({ a: 1 }, 'a', 'default')
const greeting = template('Hello <%= name %>')({ name: 'Ada' })

app.get('/health', (_req, res) => res.json({ value, greeting }))
axios.get('/health').catch(() => {})

export { app, value, greeting }
