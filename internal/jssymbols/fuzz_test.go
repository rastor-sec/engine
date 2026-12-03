package jssymbols

import "testing"

// FuzzExtract ensures arbitrary source text never panics the tokenizer or the
// usage extractor.
func FuzzExtract(f *testing.F) {
	seeds := []string{
		"import { template } from 'lodash'\ntemplate('x')\n",
		"const { template: tpl } = require('lodash')\ntpl({})\n",
		"import type { Foo } from 'typed'\nconst x = <div>{value}</div>\n",
		"`template ${nested}` // require('x')\n",
		"import * as ns from 'pkg'\nns.member()\n",
		"",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, source string) {
		usages := analyzeFile(tokenize([]byte(source)))
		for pkg, usage := range usages {
			if pkg == "" {
				t.Fatalf("empty package name for %q", source)
			}
			_ = usage.SortedSymbols()
		}
	})
}
