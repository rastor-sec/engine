package api

import "strconv"

// parsePositiveInt parses a positive integer, rejecting values below 1.
func parsePositiveInt(raw string) (int, error) {
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, errInvalidLimit
	}
	return n, nil
}

type limitError struct{}

func (limitError) Error() string { return "invalid limit" }

var errInvalidLimit = limitError{}
