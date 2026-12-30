package mcp

import (
	"context"
	"fmt"
	"time"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
)

// This file holds the input/output types and handler constructors for the
// six tools. Handlers are plain funcs: tests call them directly with a fake
// chains.Chain injected via Deps.ChainGetter. Success returns
// (nil, out, nil); failures return a short human-readable error, which the
// go-sdk converts into an IsError tool result. No output type has a field
// for the private key.

// ---- list_wallets ----

// ListWalletsInput is the input of the list_wallets tool.
type ListWalletsInput struct {
	Chain          string `json:"chain,omitempty" jsonschema:"Filter by chain ID (see the tool description for the list with blockchain and currency); empty lists all chains"`
	IncludeBalance bool   `json:"include_balance,omitempty" jsonschema:"Fetch the confirmed on-chain balance for each wallet (requires network access)"`
}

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

// ListWalletsOutput is the result of list_wallets.
type ListWalletsOutput struct {
	Wallets []WalletInfo `json:"wallets" jsonschema:"Wallets, optionally filtered by chain"`
	Count   int          `json:"count" jsonschema:"Number of wallets returned"`
}

// ListWallets returns the list_wallets handler.
func ListWallets(d *Deps) gomcp.ToolHandlerFor[ListWalletsInput, ListWalletsOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in ListWalletsInput) (*gomcp.CallToolResult, ListWalletsOutput, error) {
		out := ListWalletsOutput{Wallets: []WalletInfo{}}
		var filter chains.ID
		if in.Chain != "" {
			filter = chains.ID(in.Chain)
			if _, err := d.chain(filter); err != nil {
				return nil, out, unknownChainErr(filter)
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
				if in.IncludeBalance {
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
		return nil, out, nil
	}
}

// ---- create_wallet ----

// CreateWalletInput is the input of the create_wallet tool.
type CreateWalletInput struct {
	Chain string `json:"chain" jsonschema:"Chain ID — see the tool description for the supported list with blockchain, network, and cryptocurrency"`
	Label string `json:"label,omitempty" jsonschema:"Optional human-readable label for the wallet"`
}

// CreateWalletOutput is the result of create_wallet.
type CreateWalletOutput struct {
	Wallet WalletInfo `json:"wallet" jsonschema:"The newly created wallet (private key never included)"`
}

// CreateWallet returns the create_wallet handler.
func CreateWallet(d *Deps) gomcp.ToolHandlerFor[CreateWalletInput, CreateWalletOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in CreateWalletInput) (*gomcp.CallToolResult, CreateWalletOutput, error) {
		var out CreateWalletOutput
		id := chains.ID(in.Chain)
		c, err := d.chain(id)
		if err != nil {
			return nil, out, unknownChainErr(id)
		}
		w, err := c.NewWallet(in.Label)
		if err != nil {
			return nil, out, fmt.Errorf("create wallet: %w", err)
		}
		if w.Chain == "" {
			w.Chain = c.ID()
		}
		if err := d.Store.Add(w); err != nil {
			return nil, out, fmt.Errorf("store wallet: %w", err)
		}
		out.Wallet = walletInfo(c, w)
		return nil, out, nil
	}
}

// ---- get_balance ----

// GetBalanceInput is the input of the get_balance tool.
type GetBalanceInput struct {
	WalletID string `json:"wallet_id" jsonschema:"Wallet ID, e.g. tbtc-1 (see list_wallets)"`
}

// GetBalanceOutput is the result of get_balance.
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

// GetBalance returns the get_balance handler.
func GetBalance(d *Deps) gomcp.ToolHandlerFor[GetBalanceInput, GetBalanceOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in GetBalanceInput) (*gomcp.CallToolResult, GetBalanceOutput, error) {
		var out GetBalanceOutput
		w, err := d.Store.Get(in.WalletID)
		if err != nil {
			return nil, out, err
		}
		c, err := d.chain(w.Chain)
		if err != nil {
			return nil, out, unknownChainErr(w.Chain)
		}
		base, err := c.Balance(ctx, w.Address)
		if err != nil {
			return nil, out, fmt.Errorf("get balance: %w", err)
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
		return nil, out, nil
	}
}

// ---- list_transactions ----

// ListTransactionsInput is the input of the list_transactions tool.
type ListTransactionsInput struct {
	WalletID string `json:"wallet_id" jsonschema:"Wallet ID, e.g. tbtc-1 (see list_wallets)"`
	Limit    int    `json:"limit,omitempty" jsonschema:"Maximum transactions to return (default 10, capped at 50)"`
}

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

// ListTransactionsOutput is the result of list_transactions.
type ListTransactionsOutput struct {
	WalletID     string   `json:"wallet_id" jsonschema:"Wallet ID"`
	Chain        string   `json:"chain" jsonschema:"Chain ID"`
	Blockchain   string   `json:"blockchain" jsonschema:"Blockchain name (ADR 0007)"`
	Network      string   `json:"network" jsonschema:"Network name"`
	Currency     string   `json:"currency" jsonschema:"Cryptocurrency ticker; amounts are denominated in it"`
	CurrencyName string   `json:"currency_name" jsonschema:"Cryptocurrency full name"`
	Transactions []TxInfo `json:"transactions" jsonschema:"Transactions, newest first"`
}

// ListTransactions returns the list_transactions handler.
func ListTransactions(d *Deps) gomcp.ToolHandlerFor[ListTransactionsInput, ListTransactionsOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in ListTransactionsInput) (*gomcp.CallToolResult, ListTransactionsOutput, error) {
		out := ListTransactionsOutput{Transactions: []TxInfo{}}
		w, err := d.Store.Get(in.WalletID)
		if err != nil {
			return nil, out, err
		}
		c, err := d.chain(w.Chain)
		if err != nil {
			return nil, out, unknownChainErr(w.Chain)
		}
		limit := in.Limit
		if limit <= 0 {
			limit = 10
		}
		if limit > 50 {
			limit = 50
		}
		txs, err := c.ListTransactions(ctx, w.Address, limit)
		if err != nil {
			return nil, out, fmt.Errorf("list transactions: %w", err)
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
		return nil, out, nil
	}
}

// ---- deposit ----

// DepositInput is the input of the deposit tool.
type DepositInput struct {
	WalletID string `json:"wallet_id" jsonschema:"Wallet ID, e.g. tbtc-1 (see list_wallets)"`
}

// DepositOutput is the result of deposit.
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

// Deposit returns the deposit handler.
func Deposit(d *Deps) gomcp.ToolHandlerFor[DepositInput, DepositOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in DepositInput) (*gomcp.CallToolResult, DepositOutput, error) {
		var out DepositOutput
		w, err := d.Store.Get(in.WalletID)
		if err != nil {
			return nil, out, err
		}
		c, err := d.chain(w.Chain)
		if err != nil {
			return nil, out, unknownChainErr(w.Chain)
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
		return nil, out, nil
	}
}

// ---- withdraw ----

// WithdrawInput is the input of the withdraw tool.
type WithdrawInput struct {
	WalletID string `json:"wallet_id" jsonschema:"Wallet ID to send from, e.g. tbtc-1 (see list_wallets)"`
	To       string `json:"to" jsonschema:"Recipient address on the same chain"`
	Amount   string `json:"amount" jsonschema:"Amount in display units as a decimal string, e.g. \"0.005\""`
}

// WithdrawOutput is the result of withdraw.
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

// Withdraw returns the withdraw handler.
func Withdraw(d *Deps) gomcp.ToolHandlerFor[WithdrawInput, WithdrawOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in WithdrawInput) (*gomcp.CallToolResult, WithdrawOutput, error) {
		var out WithdrawOutput
		w, err := d.Store.Get(in.WalletID)
		if err != nil {
			return nil, out, err
		}
		c, err := d.chain(w.Chain)
		if err != nil {
			return nil, out, unknownChainErr(w.Chain)
		}
		base, err := chains.ParseAmount(in.Amount, c.Decimals())
		if err != nil {
			return nil, out, fmt.Errorf("invalid amount: %v", err)
		}
		if base == "0" {
			return nil, out, fmt.Errorf("amount must be greater than zero")
		}
		if err := c.ValidateAddress(in.To); err != nil {
			return nil, out, fmt.Errorf("invalid recipient address: %v", err)
		}
		txHash, err := c.Send(ctx, w, in.To, base)
		if err != nil {
			return nil, out, fmt.Errorf("send failed: %v", err)
		}
		out = WithdrawOutput{
			TxHash:       txHash,
			Chain:        string(w.Chain),
			Blockchain:   c.Info().Blockchain,
			Network:      c.Info().Network,
			Currency:     c.Info().Currency,
			CurrencyName: c.Info().CurrencyName,
			From:         w.Address,
			To:           in.To,
			Amount:       chains.FormatAmount(base, c.Decimals()),
			AmountBase:   base,
			ExplorerURL:  c.ExplorerTxURL(txHash),
		}
		return nil, out, nil
	}
}
