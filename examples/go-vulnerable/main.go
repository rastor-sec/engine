// Example Go module used to verify symbol-level reachability.
//
// golang.org/x/text v0.3.7 is affected by GO-2022-1059 (CVE-2022-32149) in
// language.ParseAcceptLanguage, and this program calls that function, so
// govulncheck can prove the vulnerable symbol is reachable.
package main

import (
	"fmt"

	"golang.org/x/text/language"
)

func main() {
	tags, _, err := language.ParseAcceptLanguage("en-US,fr-CA")
	if err != nil {
		fmt.Println("parse error:", err)
		return
	}
	fmt.Println("languages:", tags)
}
