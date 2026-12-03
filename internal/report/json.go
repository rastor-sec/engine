// Package report renders engine results as standard artifacts.
package report

import "encoding/json"

// JSON renders any report value as an indented JSON document.
func JSON(value any) ([]byte, error) {
	return json.MarshalIndent(value, "", "  ")
}
