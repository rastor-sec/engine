package cvss

import "testing"

// FuzzParse ensures the vector parser never panics and always produces a score
// in the valid range.
func FuzzParse(f *testing.F) {
	seeds := []string{
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
		"CVSS:3.0/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:N",
		"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:N/I:N/A:N",
		"CVSS:3.1/AV:P/AC:H/PR:H/UI:R/S:C/C:L/I:N/A:N",
		"",
		"garbage",
		"CVSS:4.0/AV:N",
	}
	for _, seed := range seeds {
		f.Add(seed)
	}
	f.Fuzz(func(t *testing.T, vector string) {
		parsed, err := Parse(vector)
		if err != nil {
			return
		}
		score := parsed.BaseScore()
		if score < 0 || score > 10 {
			t.Fatalf("score out of range for %q: %v", vector, score)
		}
	})
}
