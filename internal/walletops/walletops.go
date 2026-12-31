// Package walletops implements the wallet use cases — list, create,
// balance, transactions, deposit, withdraw — shared by the two front ends:
// the MCP tool handlers (internal/mcp) and the human-facing CLI
// (internal/cli). It is the single source of truth for input validation and
// output shaping so the two front ends cannot diverge.
//
// Amounts cross this package's boundary in DISPLAY units (decimal strings,
// e.g. "0.005") and are converted with chains.ParseAmount/chains.FormatAmount
// and the chain's Decimals(). No output struct has a field for the private
// key (ADR 0003): key material never leaves the store. Wallet-bearing
// outputs carry blockchain, network, and cryptocurrency metadata (ADR 0007).
package walletops

import (
	"context"
	"fmt"
	"strings"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/wallet"
)

// Deps carries everything the operations need.
type Deps struct {
	Store  *wallet.Store
	Config chains.Config

	// ChainGetter resolves a chain by ID; when nil, chains.Get(id, Config)
	// is used. Tests inject fake chains here.
	ChainGetter func(id chains.ID) (chains.Chain, error)
}

// chain resolves id via ChainGetter when set, else the default registry.
func (d *Deps) chain(id chains.ID) (chains.Chain, error) {
	if d.ChainGetter != nil {
		return d.ChainGetter(id)
	}
	return chains.Get(id, d.Config)
}

// unknownChainErr builds the short human-readable error for an
// unresolvable chain ID.
func unknownChainErr(id chains.ID) error {
	supported := chains.IDStrings()
	if len(supported) == 0 {
		return fmt.Errorf("unknown chain %q", string(id))
	}
	return fmt.Errorf("unknown chain %q (supported: %s)", string(id), strings.Join(supported, ", "))
}

// walletInfo builds the public view of a wallet. It deliberately has no
// field for the private key: key material never crosses a front-end
// boundary (ADR 0003). Blockchain, network, and cryptocurrency metadata is
// included per ADR 0007.
func walletInfo(c chains.Chain, w *chains.Wallet) WalletInfo {
	meta := c.Info()
	return WalletInfo{
		ID:           w.ID,
		Chain:        string(w.Chain),
		ChainName:    c.DisplayName(),
		Blockchain:   meta.Blockchain,
		Network:      meta.Network,
		Currency:     meta.Currency,
		CurrencyName: meta.CurrencyName,
		Label:        w.Label,
		Address:      w.Address,
	}
}

// depositDetails returns the payment URI and one-line funding instructions
// for a chain. The instructions name the blockchain, network, and
// cryptocurrency explicitly (ADR 0007); the URI scheme is per chain family
// (docs/design.md: bitcoin:<addr> for the Bitcoin chains, ethereum:<addr>
// for the EVM chains, plain <addr> for sol-testnet).
func depositDetails(c chains.Chain, address string) (uri, instructions string) {
	info := c.Info()
	instructions = fmt.Sprintf("Send %s (%s) on %s %s to this address from a faucet or another %s wallet.",
		info.CurrencyName, info.Currency, info.Blockchain, info.Network, info.Network)
	switch c.ID() {
	case chains.IDTBTC, chains.IDTBTC4, chains.IDBTCSIGNET:
		return "bitcoin:" + address, instructions
	case chains.IDETH, chains.IDETHSEP, chains.IDBASESEP:
		return "ethereum:" + address, instructions
	case chains.IDZEC:
		return "zcash:" + address, instructions // ZIP-321 payment URI scheme
	case chains.IDLTC:
		return "litecoin:" + address, instructions
	case chains.IDDOGE:
		return "dogecoin:" + address, instructions
	default:
		return address, instructions
	}
}

// ---- list ----

// WalletInfo is the public view of one wallet. It has no field for the
// private key by construction (ADR 0003). Blockchain, network, and
// cryptocurrency identification is explicit per ADR 0007.
type WalletInfo struct {
	ID           string `json:"id" jsonschema:"Wallet ID assigned by the store, e.g. tbtc-1"`
	Chain        string `json:"chain" jsonschema:"Chain ID, e.g. tbtc"`
	ChainName    string `json:"chain_name" jsonschema:"Human-readable network name, e.g. Bitcoin testnet3"`
	Blockchain   string `json:"blockchain" jsonschema:"Blockchain name, e.g. Bitcoin, Ethereum, Solana, Zcash (ADR 0007)"`
	Network      string `json:"network" jsonschema:"Network name, e.g. testnet3, testnet4, Hoodi, Sepolia, signet"`
	Currency     string `json:"currency" jsonschema:"Cryptocurrency ticker, e.g. TBTC, ETH, SOL, TAZ"`
	CurrencyName string `json:"currency_name" jsonschema:"Cryptocurrency full name, e.g. Testnet Bitcoin, Testnet ETH"`
	Label        string `json:"label,omitempty" jsonschema:"Optional user label"`
	Address      string `json:"address" jsonschema:"The wallet's address (also its deposit address)"`
	Balance      string `json:"balance,omitempty" jsonschema:"Confirmed balance in display units; only when include_balance is set and the fetch succeeded"`
	BalanceBase  string `json:"balance_base,omitempty" jsonschema:"Confirmed balance in base units (sat/wei/lamport); only when include_balance is set and the fetch succeeded"`
	BalanceError string `json:"balance_error,omitempty" jsonschema:"Set when the balance fetch failed; balance and balance_base are then omitted and the wallet is still listed"`
}

// ListWalletsOutput is the result of listing wallets.
type ListWalletsOutput struct {
	Wallets []WalletInfo `json:"wallets" jsonschema:"Wallets, optionally filtered by chain"`
	Count   int          `json:"count" jsonschema:"Number of wallets returned"`
}

// ListWallets returns the wallets in the store, optionally filtered by
// chain (empty filter lists all chains) and optionally including the
// confirmed on-chain balance per wallet (requires network access). A
// per-wallet balance failure does not fail the whole list.
func ListWallets(ctx context.Context, d *Deps, filter chains.ID, includeBalance bool) (ListWalletsOutput, error) {
	out := ListWalletsOutput{Wallets: []WalletInfo{}}
	if filter != "" {
		if _, err := d.chain(filter); err != nil {
			return out, unknownChainErr(filter)
		}
	}
	for _, w := range d.Store.List(filter) {
		info := WalletInfo{
			ID:      w.ID,
			Chain:   string(w.Chain),
			Label:   w.Label,
			Address: w.Address,
		}
		c, err := d.chain(w.Chain)
		if err != nil {
			// Wallet of an unresolvable chain: still list it, with the
			// raw chain ID as the name and no balance or metadata.
			info.ChainName = string(w.Chain)
		} else {
			info.ChainName = c.DisplayName()
			meta := c.Info()
			info.Blockchain = meta.Blockchain
			info.Network = meta.Network
			info.Currency = meta.Currency
			info.CurrencyName = meta.CurrencyName
			if includeBalance {
				base, err := c.Balance(ctx, w.Address)
				if err != nil {
					// Per-wallet failure must not fail the whole list.
					info.BalanceError = err.Error()
				} else {
					info.BalanceBase = base
					info.Balance = chains.FormatAmount(base, c.Decimals())
				}
			}
		}
		out.Wallets = append(out.Wallets, info)
	}
	out.Count = len(out.Wallets)
	return out, nil
}

// ---- create ----

// CreateWalletOutput is the result of creating a wallet.
type CreateWalletOutput struct {
	Wallet WalletInfo `json:"wallet" jsonschema:"The newly created wallet (private key never included)"`
}

// CreateWallet generates a fresh random private key on the given chain,
// derives the address, and stores the wallet. The private key is never
// returned.
func CreateWallet(ctx context.Context, d *Deps, id chains.ID, label string) (CreateWalletOutput, error) {
	var out CreateWalletOutput
	c, err := d.chain(id)
	if err != nil {
		return out, unknownChainErr(id)
	}
	w, err := c.NewWallet(label)
	if err != nil {
		return out, fmt.Errorf("create wallet: %w", err)
	}
	if w.Chain == "" {
		w.Chain = c.ID()
	}
	if err := d.Store.Add(w); err != nil {
		return out, fmt.Errorf("store wallet: %w", err)
	}
	out.Wallet = walletInfo(c, w)
	return out, nil
}

// ---- balance ----

// GetBalanceOutput is the result of fetching one wallet's balance.
type GetBalanceOutput struct {
	WalletID     string `json:"wallet_id" jsonschema:"Wallet ID"`
	Chain        string `json:"chain" jsonschema:"Chain ID"`
	Blockchain   string `json:"blockchain" jsonschema:"Blockchain name (ADR 0007)"`
	Network      string `json:"network" jsonschema:"Network name"`
	Currency     string `json:"currency" jsonschema:"Cryptocurrency ticker"`
	CurrencyName string `json:"currency_name" jsonschema:"Cryptocurrency full name"`
	Address      string `json:"address" jsonschema:"Wallet address"`
	Balance      string `json:"balance" jsonschema:"Confirmed balance in display units"`
	BalanceBase  string `json:"balance_base" jsonschema:"Confirmed balance in base units (sat/wei/lamport)"`
}

// GetBalance returns the confirmed on-chain balance of a wallet in display
// and base units (requires network access).
func GetBalance(ctx context.Context, d *Deps, walletID string) (GetBalanceOutput, error) {
	var out GetBalanceOutput
	w, err := d.Store.Get(walletID)
	if err != nil {
		return out, err
	}
	c, err := d.chain(w.Chain)
	if err != nil {
		return out, unknownChainErr(w.Chain)
	}
	base, err := c.Balance(ctx, w.Address)
	if err != nil {
		return out, fmt.Errorf("get balance: %w", err)
	}
	out = GetBalanceOutput{
		WalletID:     w.ID,
		Chain:        string(w.Chain),
		Blockchain:   c.Info().Blockchain,
		Network:      c.Info().Network,
		Currency:     c.Info().Currency,
		CurrencyName: c.Info().CurrencyName,
		Address:      w.Address,
		Balance:      chains.FormatAmount(base, c.Decimals()),
		BalanceBase:  base,
	}
	return out, nil
}

// ---- transactions ----

// TxInfo is the public view of one transaction.
type TxInfo struct {
	Hash          string `json:"hash" jsonschema:"Transaction hash"`
	From          string `json:"from" jsonschema:"Sender address"`
	To            string `json:"to" jsonschema:"Recipient address"`
	Amount        string `json:"amount" jsonschema:"Amount in display units"`
	AmountBase    string `json:"amount_base" jsonschema:"Amount in base units (sat/wei/lamport)"`
	Fee           string `json:"fee" jsonschema:"Fee in display units"`
	FeeBase       string `json:"fee_base" jsonschema:"Fee in base units (sat/wei/lamport)"`
	Time          string `json:"time" jsonschema:"Transaction time, RFC3339"`
	Incoming      bool   `json:"incoming" jsonschema:"True when the wallet received the funds"`
	Confirmations int64  `json:"confirmations" jsonschema:"Confirmation count; 0 when unknown (e.g. Solana)"`
	Status        string `json:"status,omitempty" jsonschema:"Transaction status, e.g. confirmed, finalized, pending, failed"`
}

// ListTransactionsOutput is the result of listing a wallet's transactions.
type ListTransactionsOutput struct {
	WalletID     string   `json:"wallet_id" jsonschema:"Wallet ID"`
	Chain        string   `json:"chain" jsonschema:"Chain ID"`
	Blockchain   string   `json:"blockchain" jsonschema:"Blockchain name (ADR 0007)"`
	Network      string   `json:"network" jsonschema:"Network name"`
	Currency     string   `json:"currency" jsonschema:"Cryptocurrency ticker; amounts are denominated in it"`
	CurrencyName string   `json:"currency_name" jsonschema:"Cryptocurrency full name"`
	Transactions []TxInfo `json:"transactions" jsonschema:"Transactions, newest first"`
}

// ListTransactions returns recent transactions involving the wallet, newest
// first, with amounts and fees in display and base units. limit <= 0
// defaults to 10; the effective limit is capped at 50.
func ListTransactions(ctx context.Context, d *Deps, walletID string, limit int) (ListTransactionsOutput, error) {
	out := ListTransactionsOutput{Transactions: []TxInfo{}}
	w, err := d.Store.Get(walletID)
	if err != nil {
		return out, err
	}
	c, err := d.chain(w.Chain)
	if err != nil {
		return out, unknownChainErr(w.Chain)
	}
	if limit <= 0 {
		limit = 10
	}
	if limit > 50 {
		limit = 50
	}
	txs, err := c.ListTransactions(ctx, w.Address, limit)
	if err != nil {
		return out, fmt.Errorf("list transactions: %w", err)
	}
	out.WalletID = w.ID
	out.Chain = string(w.Chain)
	out.Blockchain = c.Info().Blockchain
	out.Network = c.Info().Network
	out.Currency = c.Info().Currency
	out.CurrencyName = c.Info().CurrencyName
	for _, tx := range txs {
		out.Transactions = append(out.Transactions, TxInfo{
			Hash:          tx.Hash,
			From:          tx.From,
			To:            tx.To,
			Amount:        chains.FormatAmount(tx.AmountBase, c.Decimals()),
			AmountBase:    tx.AmountBase,
			Fee:           chains.FormatAmount(tx.FeeBase, c.Decimals()),
			FeeBase:       tx.FeeBase,
			Time:          tx.Time.Format(time.RFC3339),
			Incoming:      tx.Incoming,
			Confirmations: tx.Confirmations,
			Status:        tx.Status,
		})
	}
	return out, nil
}

// ---- deposit ----

// DepositOutput is the result of getting a wallet's deposit details.
type DepositOutput struct {
	WalletID     string `json:"wallet_id" jsonschema:"Wallet ID"`
	Chain        string `json:"chain" jsonschema:"Chain ID"`
	ChainName    string `json:"chain_name" jsonschema:"Human-readable network name"`
	Blockchain   string `json:"blockchain" jsonschema:"Blockchain name (ADR 0007)"`
	Network      string `json:"network" jsonschema:"Network name"`
	Currency     string `json:"currency" jsonschema:"Cryptocurrency ticker to send, e.g. TBTC, ETH, TAZ"`
	CurrencyName string `json:"currency_name" jsonschema:"Cryptocurrency full name"`
	Address      string `json:"address" jsonschema:"Deposit address"`
	URI          string `json:"uri" jsonschema:"Payment URI: bitcoin:<addr> for tbtc/tbtc4, ethereum:<addr> for eth-hoodi, plain <addr> for sol-testnet"`
	Instructions string `json:"instructions" jsonschema:"One short human sentence naming the blockchain, network, and cryptocurrency to send"`
}

// Deposit returns the wallet's deposit address, payment URI, and one-line
// funding instructions naming blockchain, network, and cryptocurrency
// (ADR 0007).
func Deposit(ctx context.Context, d *Deps, walletID string) (DepositOutput, error) {
	var out DepositOutput
	w, err := d.Store.Get(walletID)
	if err != nil {
		return out, err
	}
	c, err := d.chain(w.Chain)
	if err != nil {
		return out, unknownChainErr(w.Chain)
	}
	uri, instructions := depositDetails(c, w.Address)
	out = DepositOutput{
		WalletID:     w.ID,
		Chain:        string(w.Chain),
		ChainName:    c.DisplayName(),
		Blockchain:   c.Info().Blockchain,
		Network:      c.Info().Network,
		Currency:     c.Info().Currency,
		CurrencyName: c.Info().CurrencyName,
		Address:      w.Address,
		URI:          uri,
		Instructions: instructions,
	}
	return out, nil
}

// ---- withdraw ----

// WithdrawOutput is the result of a completed withdrawal.
type WithdrawOutput struct {
	TxHash       string `json:"tx_hash" jsonschema:"Broadcast transaction hash"`
	Chain        string `json:"chain" jsonschema:"Chain ID"`
	Blockchain   string `json:"blockchain" jsonschema:"Blockchain name (ADR 0007)"`
	Network      string `json:"network" jsonschema:"Network name"`
	Currency     string `json:"currency" jsonschema:"Cryptocurrency ticker; the amount is denominated in it"`
	CurrencyName string `json:"currency_name" jsonschema:"Cryptocurrency full name"`
	From         string `json:"from" jsonschema:"Sender address (the wallet)"`
	To           string `json:"to" jsonschema:"Recipient address"`
	Amount       string `json:"amount" jsonschema:"Amount in display units of the wallet's currency"`
	AmountBase   string `json:"amount_base" jsonschema:"Amount in base units (sat/wei/lamport)"`
	ExplorerURL  string `json:"explorer_url" jsonschema:"Human-facing explorer URL for the transaction"`
}

// Withdraw builds, signs (locally), and broadcasts a transfer of amountDisplay
// (display units of the wallet's currency) from the wallet to address `to`,
// after validating the amount and the recipient address. It returns the
// broadcast transaction hash and explorer URL.
func Withdraw(ctx context.Context, d *Deps, walletID, to, amountDisplay string) (WithdrawOutput, error) {
	var out WithdrawOutput
	w, c, base, err := resolveWithdraw(d, walletID, to, amountDisplay)
	if err != nil {
		return out, err
	}
	txHash, err := c.Send(ctx, w, to, base)
	if err != nil {
		return out, fmt.Errorf("send failed: %v", err)
	}
	out = WithdrawOutput{
		TxHash:       txHash,
		Chain:        string(w.Chain),
		Blockchain:   c.Info().Blockchain,
		Network:      c.Info().Network,
		Currency:     c.Info().Currency,
		CurrencyName: c.Info().CurrencyName,
		From:         w.Address,
		To:           to,
		Amount:       chains.FormatAmount(base, c.Decimals()),
		AmountBase:   base,
		ExplorerURL:  c.ExplorerTxURL(txHash),
	}
	return out, nil
}

// resolveWithdraw is the single validation path for a withdrawal, shared
// by Withdraw (which sends) and PreviewWithdraw (which only echoes): the
// wallet must exist, its chain must resolve, the amount must parse in
// display units and be positive, and the recipient address must be valid
// for the chain. Nothing is signed or broadcast here.
func resolveWithdraw(d *Deps, walletID, to, amountDisplay string) (w *chains.Wallet, c chains.Chain, base string, err error) {
	w, err = d.Store.Get(walletID)
	if err != nil {
		return nil, nil, "", err
	}
	c, err = d.chain(w.Chain)
	if err != nil {
		return nil, nil, "", unknownChainErr(w.Chain)
	}
	base, err = chains.ParseAmount(amountDisplay, c.Decimals())
	if err != nil {
		return nil, nil, "", fmt.Errorf("invalid amount: %v", err)
	}
	if base == "0" {
		return nil, nil, "", fmt.Errorf("amount must be greater than zero")
	}
	if err := c.ValidateAddress(to); err != nil {
		return nil, nil, "", fmt.Errorf("invalid recipient address: %v", err)
	}
	return w, c, base, nil
}

// WithdrawPreview is the human-readable summary of a withdrawal, validated
// exactly like Withdraw but without signing or broadcasting anything.
type WithdrawPreview struct {
	WalletID     string
	From         string
	To           string
	Amount       string
	AmountBase   string
	ChainName    string
	Blockchain   string
	Network      string
	Currency     string
	CurrencyName string
}

// PreviewWithdraw validates a withdrawal (same path as Withdraw) and
// returns the summary a human front end echoes for confirmation before
// anything is signed or broadcast.
func PreviewWithdraw(d *Deps, walletID, to, amountDisplay string) (WithdrawPreview, error) {
	var p WithdrawPreview
	w, c, base, err := resolveWithdraw(d, walletID, to, amountDisplay)
	if err != nil {
		return p, err
	}
	meta := c.Info()
	p = WithdrawPreview{
		WalletID:     w.ID,
		From:         w.Address,
		To:           to,
		Amount:       chains.FormatAmount(base, c.Decimals()),
		AmountBase:   base,
		ChainName:    c.DisplayName(),
		Blockchain:   meta.Blockchain,
		Network:      meta.Network,
		Currency:     meta.Currency,
		CurrencyName: meta.CurrencyName,
	}
	return p, nil
}
