package encoding

import (
	"strings"
	"testing"
)

// The eight checksum test addresses published in EIP-55.
// Source: https://eips.ethereum.org/EIPS/eip-55 (Test Cases section).
var eip55Vectors = []string{
	"0x52908400098527886E0F7030069857D2E4169EE7",
	"0x8617E340B3D01FA5F11F306F4090FD50E238070D",
	"0xde709f2102306220921060314715629080e2fb77",
	"0x27b1fdb04752bbc536007a920d24acb045561c26",
	"0x5aAeb6053F3E94C9b9A09f33669435E7Ef1BeAed",
	"0xfB6916095ca1df60bB79Ce92cE3Ea74c37c5d359",
	"0xdbF03B407c01E7cD3CBea99509d93f8DDDC8C6FB",
	"0xD1220A0cf47c7B9Be7A2E6BA89F429762e7b9aDb",
}

func TestEIP55ChecksumVectors(t *testing.T) {
	for _, want := range eip55Vectors {
		// The input may be in any case (and the 0x prefix is optional);
		// the output must be the checksummed form.
		inputs := []string{
			strings.ToLower(want),
			strings.ToUpper(want),
			want,
			strings.TrimPrefix(strings.ToLower(want), "0x"),
		}
		for _, in := range inputs {
			got, err := EIP55Checksum(in)
			if err != nil {
				t.Errorf("EIP55Checksum(%q): %v", in, err)
				continue
			}
			if got != want {
				t.Errorf("EIP55Checksum(%q): got %q, want %q", in, got, want)
			}
		}
	}
}

func TestEIP55ChecksumErrors(t *testing.T) {
	for _, in := range []string{
		"",
		"0x",
		"0x1234", // too short
		"0x52908400098527886E0F7030069857D2E4169EE700", // 41 hex chars
		"52908400098527886e0f7030069857d2e4169ee",      // 39 hex chars
		"52908400098527886e0f7030069857d2e4169eeg",     // non-hex character
		"0x52908400098527886E0F7030069857D2E4169EE7 ",  // trailing space
	} {
		if _, err := EIP55Checksum(in); err == nil {
			t.Errorf("EIP55Checksum(%q): expected error, got nil", in)
		}
	}
}
