package chains

import "testing"

func TestParseAmount(t *testing.T) {
	tests := []struct {
		display  string
		decimals int
		want     string
	}{
		{"1", 8, "100000000"},
		{"0.001", 8, "100000"},
		{"0.00000001", 8, "1"},
		{"1.23456789", 8, "123456789"},
		{"0", 8, "0"},
		{"0.1", 18, "100000000000000000"},
		{"2.5", 9, "2500000000"},
		{".5", 8, "50000000"},
		{"10", 0, "10"},
		{"000123", 8, "12300000000"},
	}
	for _, tt := range tests {
		got, err := ParseAmount(tt.display, tt.decimals)
		if err != nil {
			t.Errorf("ParseAmount(%q, %d) unexpected error: %v", tt.display, tt.decimals, err)
			continue
		}
		if got != tt.want {
			t.Errorf("ParseAmount(%q, %d) = %q, want %q", tt.display, tt.decimals, got, tt.want)
		}
	}
}

func TestParseAmountErrors(t *testing.T) {
	for _, display := range []string{"", "abc", "-1", "+1", "1.2.3", " 1", "1 ", "1e3", "0x10", "."} {
		if _, err := ParseAmount(display, 8); err == nil {
			t.Errorf("ParseAmount(%q, 8) expected error, got nil", display)
		}
	}
	if _, err := ParseAmount("0.123456789", 8); err == nil {
		t.Errorf("ParseAmount with 9 fraction digits at decimals=8 expected error, got nil")
	}
}

func TestFormatAmount(t *testing.T) {
	tests := []struct {
		base     string
		decimals int
		want     string
	}{
		{"100000000", 8, "1"},
		{"1", 8, "0.00000001"},
		{"123450000", 8, "1.2345"},
		{"0", 8, "0"},
		{"2500000000", 9, "2.5"},
		{"100000000000000000", 18, "0.1"},
		{"123456789", 8, "1.23456789"},
		{"10", 0, "10"},
	}
	for _, tt := range tests {
		if got := FormatAmount(tt.base, tt.decimals); got != tt.want {
			t.Errorf("FormatAmount(%q, %d) = %q, want %q", tt.base, tt.decimals, got, tt.want)
		}
	}
}

func TestAmountRoundTrip(t *testing.T) {
	for _, display := range []string{"0", "1", "0.1", "1.23456789", "123.456", "0.00000001"} {
		for _, decimals := range []int{8, 18, 9} {
			base, err := ParseAmount(display, decimals)
			if err != nil {
				// More fraction digits than decimals allows: skip.
				continue
			}
			back := FormatAmount(base, decimals)
			// Re-parse the formatted value: must give the same base units.
			base2, err := ParseAmount(back, decimals)
			if err != nil {
				t.Errorf("round trip %q (decimals=%d): re-parse %q failed: %v", display, decimals, back, err)
				continue
			}
			if base != base2 {
				t.Errorf("round trip %q (decimals=%d): %q -> %q -> %q", display, decimals, base, back, base2)
			}
		}
	}
}
