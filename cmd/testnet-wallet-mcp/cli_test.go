package main

import (
	"bytes"
	"encoding/json"
	"strings"
	"testing"
)

// runCLIErr runs runCLI with captured streams and returns the exit code
// plus what was printed.
func runCLIErr(args []string, stdin string) (code int, stdout, stderr string) {
	var outBuf, errBuf bytes.Buffer
	code = runCLI(args, &outBuf, &errBuf, strings.NewReader(stdin))
	return code, outBuf.String(), errBuf.String()
}

// TestCLIEndToEndOffline drives the real binary dispatch (real chain
// registry, real store) through the offline-safe commands: create, list,
// deposit, --json mode, usage errors, and the withdraw confirmation gate
// (which aborts before anything is signed or broadcast, so no network is
// involved).
func TestCLIEndToEndOffline(t *testing.T) {
	dir := t.TempDir()

	// Usage errors.
	if code, _, _ := runCLIErr(nil, ""); code != 2 {
		t.Errorf("cli with no args: exit %d, want 2", code)
	}
	if code, _, _ := runCLIErr([]string{"bogus"}, ""); code != 2 {
		t.Errorf("cli bogus: exit %d, want 2", code)
	}
	if code, _, _ := runCLIErr([]string{"create", "--data-dir", dir}, ""); code != 2 {
		t.Errorf("cli create without chain: exit %d, want 2", code)
	}
	if code, _, _ := runCLIErr([]string{"withdraw", "tbtc-1", "--data-dir", dir}, ""); code != 2 {
		t.Errorf("cli withdraw without --to/--amount: exit %d, want 2", code)
	}
	if code, stdout, _ := runCLIErr([]string{"help"}, ""); code != 0 || !strings.Contains(stdout, "cli list") {
		t.Errorf("cli help: exit %d, want 0 with usage on stdout", code)
	}

	// create (offline: key generation + address derivation only).
	code, stdout, stderr := runCLIErr([]string{"create", "tbtc", "--label", "e2e", "--data-dir", dir}, "")
	if code != 0 {
		t.Fatalf("cli create: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "created wallet tbtc-1") || !strings.Contains(stdout, "label:   e2e") {
		t.Errorf("create output unexpected:\n%s", stdout)
	}
	if strings.Contains(stdout+stderr, "private_key") {
		t.Errorf("create output leaks key material:\n%s%s", stdout, stderr)
	}

	// list (offline without --balance).
	code, stdout, stderr = runCLIErr([]string{"list", "--data-dir", dir}, "")
	if code != 0 {
		t.Fatalf("cli list: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "tbtc-1") || !strings.Contains(stdout, "Bitcoin") || !strings.Contains(stdout, "tb1") {
		t.Errorf("list output unexpected:\n%s", stdout)
	}

	// list --json parses and carries the ADR 0007 metadata.
	code, stdout, _ = runCLIErr([]string{"list", "--json", "--data-dir", dir}, "")
	if code != 0 {
		t.Fatalf("cli list --json: exit %d", code)
	}
	var decoded struct {
		Wallets []struct {
			ID         string `json:"id"`
			Address    string `json:"address"`
			Blockchain string `json:"blockchain"`
			Network    string `json:"network"`
			Currency   string `json:"currency"`
		} `json:"wallets"`
		Count int `json:"count"`
	}
	if err := json.Unmarshal([]byte(stdout), &decoded); err != nil {
		t.Fatalf("list --json invalid: %v\n%s", err, stdout)
	}
	if decoded.Count != 1 || decoded.Wallets[0].ID != "tbtc-1" {
		t.Fatalf("list --json decoded = %+v", decoded)
	}
	w0 := decoded.Wallets[0]
	if w0.Blockchain != "Bitcoin" || w0.Network != "testnet3" || w0.Currency != "TBTC" {
		t.Errorf("ADR 0007 metadata = %+v, want Bitcoin/testnet3/TBTC", w0)
	}
	address := w0.Address

	// deposit (offline: address + URI + instructions only).
	code, stdout, stderr = runCLIErr([]string{"deposit", "tbtc-1", "--data-dir", dir}, "")
	if code != 0 {
		t.Fatalf("cli deposit: exit %d, stderr: %s", code, stderr)
	}
	if !strings.Contains(stdout, "uri:     bitcoin:"+address) {
		t.Errorf("deposit output missing bitcoin: URI:\n%s", stdout)
	}

	// withdraw with a valid address but a refused confirmation aborts
	// before signing/broadcasting — fully offline, exit 1.
	code, stdout, stderr = runCLIErr([]string{"withdraw", "tbtc-1", "--to", address, "--amount", "0.001", "--data-dir", dir}, "no\n")
	if code != 1 {
		t.Errorf("cli withdraw refused: exit %d, want 1 (stderr: %s)", code, stderr)
	}
	if !strings.Contains(stderr, "aborted") {
		t.Errorf("withdraw refusal not reported on stderr:\n%s", stderr)
	}
	if !strings.Contains(stderr, "confirm withdraw") || !strings.Contains(stderr, "0.001 TBTC") {
		t.Errorf("withdraw echo missing on stderr:\n%s", stderr)
	}
	if strings.Contains(stdout, "withdrawn") {
		t.Errorf("withdraw printed a result despite refusal:\n%s", stdout)
	}

	// withdraw with an invalid amount fails validation before any prompt.
	code, _, stderr = runCLIErr([]string{"withdraw", "tbtc-1", "--to", address, "--amount", "abc", "--data-dir", dir}, "yes\n")
	if code != 1 || !strings.Contains(stderr, "invalid amount") {
		t.Errorf("withdraw invalid amount: exit %d, stderr: %s", code, stderr)
	}
	if strings.Contains(stderr, "confirm withdraw") {
		t.Errorf("prompt shown despite invalid amount:\n%s", stderr)
	}

	// Unknown wallet ID fails cleanly.
	code, _, stderr = runCLIErr([]string{"balance", "tbtc-99", "--data-dir", dir}, "")
	if code != 1 || !strings.Contains(stderr, "no wallet") {
		t.Errorf("balance unknown wallet: exit %d, stderr: %s", code, stderr)
	}
}
