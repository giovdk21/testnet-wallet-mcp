package chains

import (
	"fmt"
	"math/big"
	"strings"
)

// ParseAmount converts a display-unit decimal string (e.g. "0.001") to base
// units (e.g. "100000" sat for decimals=8). It rejects negative values,
// non-digit characters, empty input, and fractions with more digits than
// decimals. The result is a non-negative integer decimal string; "0" is
// allowed here and rejected by callers that require a positive amount.
func ParseAmount(display string, decimals int) (string, error) {
	if display == "" {
		return "", fmt.Errorf("empty amount")
	}
	if decimals < 0 {
		return "", fmt.Errorf("negative decimals %d", decimals)
	}
	intPart, fracPart, _ := strings.Cut(display, ".")
	if strings.Contains(fracPart, ".") {
		return "", fmt.Errorf("invalid amount %q: multiple decimal points", display)
	}
	if intPart == "" && fracPart == "" {
		return "", fmt.Errorf("invalid amount %q", display)
	}
	if intPart == "" {
		intPart = "0" // accept ".5" as "0.5"
	}
	for _, part := range []string{intPart, fracPart} {
		for _, r := range part {
			if r < '0' || r > '9' {
				return "", fmt.Errorf("invalid amount %q: non-digit character %q", display, string(r))
			}
		}
	}
	if len(fracPart) > decimals {
		return "", fmt.Errorf("amount %q has more than %d decimal places", display, decimals)
	}
	digits := intPart + fracPart + strings.Repeat("0", decimals-len(fracPart))
	n, ok := new(big.Int).SetString(digits, 10)
	if !ok {
		return "", fmt.Errorf("invalid amount %q", display)
	}
	return n.String(), nil
}

// FormatAmount converts a base-unit integer decimal string (e.g. "100000"
// sat) to a display-unit decimal string (e.g. "0.001" for decimals=8).
// Trailing zeros in the fraction are trimmed; "0" formats as "0".
func FormatAmount(base string, decimals int) string {
	if decimals <= 0 {
		return base
	}
	neg := strings.HasPrefix(base, "-")
	digits := strings.TrimPrefix(base, "-")
	for len(digits) <= decimals {
		digits = "0" + digits
	}
	intPart := digits[:len(digits)-decimals]
	fracPart := digits[len(digits)-decimals:]
	intPart = strings.TrimLeft(intPart, "0")
	if intPart == "" {
		intPart = "0"
	}
	fracPart = strings.TrimRight(fracPart, "0")
	out := intPart
	if fracPart != "" {
		out += "." + fracPart
	}
	if neg {
		out = "-" + out
	}
	return out
}
