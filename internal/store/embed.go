package store

import _ "embed"

// schemaSQL is embedded so the engine can self-migrate on startup.
//
//go:embed schema.sql
var schemaSQL string
