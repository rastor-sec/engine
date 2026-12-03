package manifests

import "testing"

// FuzzParsePackageLock ensures malformed lockfiles never panic.
func FuzzParsePackageLock(f *testing.F) {
	f.Add([]byte(`{"lockfileVersion": 3, "packages": {"node_modules/lodash": {"version": "4.17.20"}}}`))
	f.Add([]byte(`{"lockfileVersion": 1, "dependencies": {"lodash": {"version": "4.17.20"}}}`))
	f.Add([]byte(`{`))
	f.Add([]byte(`null`))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parsePackageLock(data)
	})
}

// FuzzParsePNPMLock ensures malformed pnpm lockfiles never panic.
func FuzzParsePNPMLock(f *testing.F) {
	f.Add([]byte("packages:\n  /accepts@1.3.8:\n    resolution: {integrity: sha512}\n"))
	f.Add([]byte("snapshots:\n  /express@4.16.0:\n    dependencies:\n      accepts: 1.3.8\n"))
	f.Add([]byte(""))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parsePNPMLock(data)
	})
}

// FuzzParseYarnLock ensures malformed yarn lockfiles never panic.
func FuzzParseYarnLock(f *testing.F) {
	f.Add([]byte("express@^4.16.0:\n  version \"4.16.0\"\n  dependencies:\n    accepts \"~1.3.8\"\n"))
	f.Add([]byte("garbage\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseYarnLock(data)
	})
}

// FuzzParseGoMod ensures malformed go.mod files never panic.
func FuzzParseGoMod(f *testing.F) {
	f.Add([]byte("module example/app\n\ngo 1.27\n\nrequire github.com/go-chi/chi/v5 v5.5.0\n"))
	f.Add([]byte("require (\n\tgopkg.in/yaml.v3 v3.0.1\n)\n"))
	f.Fuzz(func(t *testing.T, data []byte) {
		_, _ = parseGoMod(data)
	})
}
