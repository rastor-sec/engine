// Package report renders engine results as standard artifacts.
package report

import (
	"encoding/json"

	"github.com/appsecuy/engine/internal/model"
)

// JSON renders the inventory as an indented JSON document.
func JSON(inv model.Inventory) ([]byte, error) {
	return json.MarshalIndent(inv, "", "  ")
}
