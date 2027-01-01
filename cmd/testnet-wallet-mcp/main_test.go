package main

import (
	"io"
	"os"
	"strings"
	"testing"
)

// runCaptured runs the top-level dispatch with os.Stdout/os.Stderr swapped
// for pipes, returning the exit code plus what was printed. It must not be
// used for invocations that start the MCP server (those block on stdin).
func runCaptured(args []string) (code int, stdout, stderr string) {
	oldOut, oldErr := os.Stdout, os.Stderr
	rOut, wOut, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	rErr, wErr, err := os.Pipe()
	if err != nil {
		panic(err)
	}
	os.Stdout, os.Stderr = wOut, wErr
	defer func() { os.Stdout, os.Stderr = oldOut, oldErr }()

	code = run(args)

	wOut.Close()
	wErr.Close()
	out, _ := io.ReadAll(rOut)
	errText, _ := io.ReadAll(rErr)
	rOut.Close()
	rErr.Close()
	return code, string(out), string(errText)
}

func TestDispatchHelpAndVersion(t *testing.T) {
	if code, stdout, _ := runCaptured([]string{"help"}); code != 0 || !strings.Contains(stdout, "Usage:") {
		t.Errorf("help: exit %d, want 0 with usage on stdout", code)
	}
	if code, stdout, _ := runCaptured([]string{"--version"}); code != 0 || !strings.Contains(stdout, "testnet-wallet-mcp") {
		t.Errorf("--version: exit %d, want 0 with version on stdout", code)
	}
}

func TestDispatchRejectsSubcommands(t *testing.T) {
	// The old serve subcommand is gone: the bare binary is the server.
	if code, _, stderr := runCaptured([]string{"serve"}); code != 2 || !strings.Contains(stderr, "no subcommand") {
		t.Errorf("serve: exit %d, stderr %q; want 2 with a no-subcommand pointer", code, stderr)
	}
	if code, _, stderr := runCaptured([]string{"bogus"}); code != 2 || !strings.Contains(stderr, `unknown subcommand "bogus"`) {
		t.Errorf("bogus: exit %d, stderr %q; want 2 with unknown-subcommand error", code, stderr)
	}
}

func TestDispatchCLIStillReachesRunCLI(t *testing.T) {
	if code, stdout, _ := runCaptured([]string{"cli", "help"}); code != 0 || !strings.Contains(stdout, "cli list") {
		t.Errorf("cli help: exit %d, want 0 with cli usage on stdout", code)
	}
	if code, _, _ := runCaptured([]string{"cli", "bogus"}); code != 2 {
		t.Errorf("cli bogus: exit %d, want 2", code)
	}
}

func TestDispatchRejectsPositionalArgsAfterFlags(t *testing.T) {
	// Flags followed by a stray positional (e.g. a misplaced subcommand)
	// must fail loudly instead of being silently ignored.
	dir := t.TempDir()
	code, _, stderr := runCaptured([]string{"--data-dir", dir, "cli", "list"})
	if code != 2 || !strings.Contains(stderr, "unexpected argument") {
		t.Errorf("flags + positional: exit %d, stderr %q; want 2 with unexpected-argument error", code, stderr)
	}
}
