package manifests

import (
	"fmt"
	"path/filepath"
	"sort"
	"testing"
)

// TestLockfileCorpus runs the analyzer over realistic manifests for every
// supported ecosystem. The fixtures live in testdata/ and are real lockfile
// shapes, not minimal strings.
func TestLockfileCorpus(t *testing.T) {
	cases := []struct {
		dir       string
		deps      int
		direct    int
		names     []string
		manifests int
	}{
		{dir: "npm-v3", deps: 4, direct: 2, names: []string{"accepts", "express", "lodash", "mime-types"}, manifests: 2},
		{dir: "pnpm-v9", deps: 2, direct: 0, names: []string{"accepts", "express"}, manifests: 1},
		{dir: "yarn-v1", deps: 2, direct: 0, names: []string{"accepts", "express"}, manifests: 1},
		{dir: "go", deps: 1, direct: 1, names: []string{"github.com/go-chi/chi/v5"}, manifests: 2},
		{dir: "python", deps: 2, direct: 2, names: []string{"flask", "requests"}, manifests: 1},
	}
	for _, tc := range cases {
		t.Run(tc.dir, func(t *testing.T) {
			inventory, warnings, err := Analyze(filepath.Join("testdata", tc.dir), nil, 20<<20)
			if err != nil {
				t.Fatalf("Analyze: %v", err)
			}
			if len(warnings) != 0 {
				t.Fatalf("warnings: %+v", warnings)
			}
			if len(inventory.Manifests) != tc.manifests {
				t.Errorf("manifests: %d, want %d", len(inventory.Manifests), tc.manifests)
			}
			if len(inventory.Dependencies) != tc.deps {
				t.Fatalf("dependencies: %d, want %d (%+v)", len(inventory.Dependencies), tc.deps, inventory.Dependencies)
			}
			gotNames := make([]string, 0, len(inventory.Dependencies))
			direct := 0
			for _, dep := range inventory.Dependencies {
				gotNames = append(gotNames, dep.Name)
				if dep.Direct {
					direct++
				}
			}
			sort.Strings(gotNames)
			if err := compareNames(gotNames, tc.names); err != nil {
				t.Fatalf("%v", err)
			}
			if direct != tc.direct {
				t.Errorf("direct dependencies: %d, want %d", direct, tc.direct)
			}
		})
	}
}

func compareNames(got, want []string) error {
	if len(got) != len(want) {
		return fmt.Errorf("names: got %v, want %v", got, want)
	}
	for i := range got {
		if got[i] != want[i] {
			return fmt.Errorf("names: got %v, want %v", got, want)
		}
	}
	return nil
}
