package vulnsymbols

import (
	"reflect"
	"testing"
)

func TestLoadDataset(t *testing.T) {
	entries, err := Load()
	if err != nil {
		t.Fatalf("Load: %v", err)
	}
	if len(entries) == 0 {
		t.Fatal("dataset is empty")
	}
	for _, entry := range entries {
		if entry.Package == "" || len(entry.Aliases) == 0 {
			t.Fatalf("invalid entry: %+v", entry)
		}
	}
}

func TestLookupByCVEAndGHSA(t *testing.T) {
	entry, ok := Lookup([]string{"CVE-2021-23337", "GHSA-35jh-r3h4-6jhm"}, "lodash")
	if !ok {
		t.Fatal("CVE lookup failed")
	}
	if !reflect.DeepEqual(entry.Symbols, []string{"template"}) {
		t.Fatalf("symbols: %+v", entry.Symbols)
	}
	entry, ok = Lookup([]string{"GHSA-p6mc-m468-83gw"}, "lodash")
	if !ok || len(entry.Symbols) != 2 {
		t.Fatalf("GHSA lookup: %+v %v", entry, ok)
	}
}

func TestLookupPackageMismatch(t *testing.T) {
	if _, ok := Lookup([]string{"CVE-2021-23337"}, "express"); ok {
		t.Fatal("advisory must not match another package")
	}
	if _, ok := Lookup([]string{"CVE-0000-0000"}, "lodash"); ok {
		t.Fatal("unknown advisory must not match")
	}
}

func TestEntryMatches(t *testing.T) {
	entry := Entry{Package: "lodash", Symbols: []string{"template"}}
	if symbol, ok := entry.Matches(map[string]bool{"get": true, "template": true}); !ok || symbol != "template" {
		t.Fatalf("expected template match: %q %v", symbol, ok)
	}
	if _, ok := entry.Matches(map[string]bool{"get": true}); ok {
		t.Fatal("unused symbol must not match")
	}
	whole := Entry{Package: "minimist"}
	if symbol, ok := whole.Matches(map[string]bool{}); !ok || symbol != "" {
		t.Fatalf("whole-module entry must match: %q %v", symbol, ok)
	}
}
