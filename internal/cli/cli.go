// Package cli implements the human-facing `cli` subcommand of
// testnet-wallet-mcp: the same six wallet use cases as the MCP tools,
// driven directly by a human in a terminal instead of an AI agent. All
// validation and output shaping comes from internal/walletops (shared with
// internal/mcp), so the CLI and the MCP tools cannot diverge; this package
// only adds terminal concerns: flag-level input, human-readable text
// output, an optional --json mode emitting the walletops output structs,
// and an interactive confirmation before a withdrawal is signed and
// broadcast.
//
// Output discipline: results (text or JSON) go to Stdout; prompts and
// confirmations always go to Stderr, so --json keeps Stdout machine-clean.
// Amounts are entered and displayed in display units with base units shown
// alongside. Private keys are never printed (ADR 0003): every struct
// printed here comes from walletops and has no key field by construction.
package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"strings"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/walletops"
)

// Deps carries the dependencies of the CLI front end.
type Deps struct {
	Ops    *walletops.Deps
	Stdout io.Writer // results (text or --json)
	Stderr io.Writer // prompts and confirmations
	Stdin  io.Reader // confirmation input for withdraw
}

// writeJSON emits v as indented JSON followed by a newline.
func writeJSON(w io.Writer, v any) error {
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return fmt.Errorf("encode json: %w", err)
	}
	fmt.Fprintf(w, "%s\n", b)
	return nil
}

// chainTag formats "Name (Blockchain / Network / Currency)" per ADR 0007,
// falling back to the bare name when metadata is absent.
func chainTag(name, blockchain, network, currency string) string {
	if blockchain == "" {
		return name
	}
	return fmt.Sprintf("%s (%s / %s / %s)", name, blockchain, network, currency)
}

// List prints the wallets in the store, optionally filtered by chain and
// including on-chain balances.
func List(ctx context.Context, d *Deps, chainFilter string, includeBalance, jsonOut bool) error {
	out, err := walletops.ListWallets(ctx, d.Ops, chains.ID(chainFilter), includeBalance)
	if err != nil {
		return err
	}
	if jsonOut {
		return writeJSON(d.Stdout, out)
	}
	if out.Count == 0 {
		fmt.Fprintln(d.Stdout, "no wallets")
		return nil
	}
	fmt.Fprintf(d.Stdout, "%d wallet(s):\n", out.Count)
	for _, w := range out.Wallets {
		parts := []string{w.ID, chainTag(w.ChainName, w.Blockchain, w.Network, w.Currency)}
		if w.Label != "" {
			parts = append(parts, fmt.Sprintf("label=%q", w.Label))
		}
		parts = append(parts, "address="+w.Address)
		switch {
		case w.BalanceError != "":
			parts = append(parts, fmt.Sprintf("balance-error=%q", w.BalanceError))
		case w.Balance != "":
			parts = append(parts, fmt.Sprintf("balance=%s %s (%s base units)", w.Balance, w.Currency, w.BalanceBase))
		}
		fmt.Fprintf(d.Stdout, "  %s\n", strings.Join(parts, "  "))
	}
	return nil
}

// Create generates and stores a new wallet on the given chain.
func Create(ctx context.Context, d *Deps, chainID, label string, jsonOut bool) error {
	out, err := walletops.CreateWallet(ctx, d.Ops, chains.ID(chainID), label)
	if err != nil {
		return err
	}
	if jsonOut {
		return writeJSON(d.Stdout, out)
	}
	w := out.Wallet
	fmt.Fprintf(d.Stdout, "created wallet %s\n", w.ID)
	fmt.Fprintf(d.Stdout, "  chain:   %s\n", chainTag(w.ChainName, w.Blockchain, w.Network, w.Currency))
	if w.Label != "" {
		fmt.Fprintf(d.Stdout, "  label:   %s\n", w.Label)
	}
	fmt.Fprintf(d.Stdout, "  address: %s\n", w.Address)
	return nil
}

// Balance prints one wallet's confirmed on-chain balance.
func Balance(ctx context.Context, d *Deps, walletID string, jsonOut bool) error {
	out, err := walletops.GetBalance(ctx, d.Ops, walletID)
	if err != nil {
		return err
	}
	if jsonOut {
		return writeJSON(d.Stdout, out)
	}
	fmt.Fprintf(d.Stdout, "%s  %s / %s / %s\n", out.WalletID, out.Blockchain, out.Network, out.Currency)
	fmt.Fprintf(d.Stdout, "  address: %s\n", out.Address)
	fmt.Fprintf(d.Stdout, "  balance: %s %s (%s base units)\n", out.Balance, out.Currency, out.BalanceBase)
	return nil
}

// Transactions prints a wallet's recent transactions, newest first.
func Transactions(ctx context.Context, d *Deps, walletID string, limit int, jsonOut bool) error {
	out, err := walletops.ListTransactions(ctx, d.Ops, walletID, limit)
	if err != nil {
		return err
	}
	if jsonOut {
		return writeJSON(d.Stdout, out)
	}
	fmt.Fprintf(d.Stdout, "%s  %s / %s / %s  %d transaction(s), newest first:\n",
		out.WalletID, out.Blockchain, out.Network, out.Currency, len(out.Transactions))
	for _, tx := range out.Transactions {
		dir := "outgoing"
		if tx.Incoming {
			dir = "incoming"
		}
		parts := []string{
			tx.Hash,
			tx.Time,
			dir,
			fmt.Sprintf("%s %s (%s base)", tx.Amount, out.Currency, tx.AmountBase),
			fmt.Sprintf("fee %s (%s base)", tx.Fee, tx.FeeBase),
			fmt.Sprintf("conf=%d", tx.Confirmations),
		}
		if tx.Status != "" {
			parts = append(parts, tx.Status)
		}
		fmt.Fprintf(d.Stdout, "  %s\n", strings.Join(parts, "  "))
		fmt.Fprintf(d.Stdout, "    from=%s  to=%s\n", tx.From, tx.To)
	}
	return nil
}

// Deposit prints a wallet's deposit address, payment URI, and funding
// instructions.
func Deposit(ctx context.Context, d *Deps, walletID string, jsonOut bool) error {
	out, err := walletops.Deposit(ctx, d.Ops, walletID)
	if err != nil {
		return err
	}
	if jsonOut {
		return writeJSON(d.Stdout, out)
	}
	fmt.Fprintf(d.Stdout, "deposit address for %s  %s\n", out.WalletID, chainTag(out.ChainName, out.Blockchain, out.Network, out.Currency))
	fmt.Fprintf(d.Stdout, "  address: %s\n", out.Address)
	fmt.Fprintf(d.Stdout, "  uri:     %s\n", out.URI)
	fmt.Fprintf(d.Stdout, "  send:    %s\n", out.Instructions)
	return nil
}

// Withdraw sends funds from a wallet. Unless yes is set, it first echoes
// the validated operation (wallet, chain, recipient, amount in display and
// base units — ADR 0007 metadata included) to Stderr and requires typing
// "yes" on Stdin before anything is signed or broadcast. ADR 0003's
// no-confirmation stance was for the trusted MCP client; a human CLI has
// typo and copy-paste risks that warrant the echo. The validation itself
// is walletops' single shared path (PreviewWithdraw then Withdraw), so the
// echo can never disagree with what is sent.
func Withdraw(ctx context.Context, d *Deps, walletID, to, amount string, yes, jsonOut bool) error {
	p, err := walletops.PreviewWithdraw(d.Ops, walletID, to, amount)
	if err != nil {
		return err
	}
	if !yes {
		fmt.Fprintf(d.Stderr, "confirm withdraw:\n")
		fmt.Fprintf(d.Stderr, "  wallet:  %s (%s)\n", p.WalletID, p.From)
		fmt.Fprintf(d.Stderr, "  chain:   %s\n", chainTag(p.ChainName, p.Blockchain, p.Network, p.Currency))
		fmt.Fprintf(d.Stderr, "  to:      %s\n", p.To)
		fmt.Fprintf(d.Stderr, "  amount:  %s %s (%s base units)\n", p.Amount, p.Currency, p.AmountBase)
		fmt.Fprintf(d.Stderr, "type 'yes' to confirm: ")
		line, err := bufio.NewReader(d.Stdin).ReadString('\n')
		if err != nil && line == "" {
			return fmt.Errorf("read confirmation: %w", err)
		}
		if strings.TrimSpace(line) != "yes" {
			return fmt.Errorf("aborted: confirmation not given (re-run with --yes to skip the prompt)")
		}
	}
	out, err := walletops.Withdraw(ctx, d.Ops, walletID, to, amount)
	if err != nil {
		return err
	}
	if jsonOut {
		return writeJSON(d.Stdout, out)
	}
	fmt.Fprintf(d.Stdout, "withdrawn %s %s (%s base units) from %s to %s\n",
		out.Amount, out.Currency, out.AmountBase, out.From, out.To)
	fmt.Fprintf(d.Stdout, "  tx hash:  %s\n", out.TxHash)
	fmt.Fprintf(d.Stdout, "  explorer: %s\n", out.ExplorerURL)
	fmt.Fprintf(d.Stdout, "  chain:    %s / %s / %s\n", out.Blockchain, out.Network, out.Currency)
	return nil
}
