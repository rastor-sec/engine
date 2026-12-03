package pathfilter

import (
	"regexp"
	"testing"
)

func TestExcluded(t *testing.T) {
	f := New([]string{"tools", "internal/integration/testdata", "web\\node_modules"})
	cases := map[string]bool{
		"tools/pg/pgsql/bin/psql":               true,
		"tools":                                  true,
		"tools-other/file.go":                    false,
		"internal/integration/testdata/x.json":   true,
		"internal/integration/testdata2/x.json":  false,
		"web/node_modules/lodash/index.js":       true,
		"src/app.js":                             false,
		"":                                       false,
	}
	for path, want := range cases {
		if got := f.Excluded(path); got != want {
			t.Errorf("Excluded(%q) = %v, want %v", path, got, want)
		}
	}
}

func TestRegex(t *testing.T) {
	f := New([]string{"tools", "a/b"})
	pattern := f.Regex()
	re := regexp.MustCompile(pattern)
	cases := map[string]bool{
		"tools/pg/x":          true,
		"src/tools/pg/x":      true,
		"a/b/c":               true,
		"tools-other/x":       false,
		"src/a/b/c":           true,
	}
	for path, want := range cases {
		if got := re.MatchString(path); got != want {
			t.Errorf("regex %q on %q = %v, want %v", pattern, path, got, want)
		}
	}
}
