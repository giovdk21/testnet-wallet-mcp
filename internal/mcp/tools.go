package mcp

import (
	"context"

	gomcp "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/walletops"
)

// This file holds the MCP tool input types and the thin handler wrappers.
// All validation and output shaping lives in internal/walletops, shared
// with the human-facing CLI (internal/cli) so the two front ends cannot
// diverge; the handlers only map MCP inputs onto walletops calls and
// errors onto tool errors. Success returns (nil, out, nil); failures
// return a short human-readable error, which the go-sdk converts into an
// IsError tool result. No output type has a field for the private key.
//
// The output structs live in internal/walletops; the aliases below keep
// this package's exported surface (and its tests) unchanged.

type WalletInfo = walletops.WalletInfo
type ListWalletsOutput = walletops.ListWalletsOutput
type CreateWalletOutput = walletops.CreateWalletOutput
type GetBalanceOutput = walletops.GetBalanceOutput
type TxInfo = walletops.TxInfo
type ListTransactionsOutput = walletops.ListTransactionsOutput
type DepositOutput = walletops.DepositOutput
type WithdrawOutput = walletops.WithdrawOutput

// ---- list_wallets ----

// ListWalletsInput is the input of the list_wallets tool.
type ListWalletsInput struct {
	Chain          string `json:"chain,omitempty" jsonschema:"Filter by chain ID (see the tool description for the list with blockchain and currency); empty lists all chains"`
	IncludeBalance bool   `json:"include_balance,omitempty" jsonschema:"Fetch the confirmed on-chain balance for each wallet (requires network access)"`
}

// ListWallets returns the list_wallets handler.
func ListWallets(d *Deps) gomcp.ToolHandlerFor[ListWalletsInput, ListWalletsOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in ListWalletsInput) (*gomcp.CallToolResult, ListWalletsOutput, error) {
		out, err := walletops.ListWallets(ctx, d.ops(), chains.ID(in.Chain), in.IncludeBalance)
		if err != nil {
			return nil, out, err
		}
		return nil, out, nil
	}
}

// ---- create_wallet ----

// CreateWalletInput is the input of the create_wallet tool.
type CreateWalletInput struct {
	Chain string `json:"chain" jsonschema:"Chain ID — see the tool description for the supported list with blockchain, network, and cryptocurrency"`
	Label string `json:"label,omitempty" jsonschema:"Optional human-readable label for the wallet"`
}

// CreateWallet returns the create_wallet handler.
func CreateWallet(d *Deps) gomcp.ToolHandlerFor[CreateWalletInput, CreateWalletOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in CreateWalletInput) (*gomcp.CallToolResult, CreateWalletOutput, error) {
		out, err := walletops.CreateWallet(ctx, d.ops(), chains.ID(in.Chain), in.Label)
		if err != nil {
			return nil, out, err
		}
		return nil, out, nil
	}
}

// ---- get_balance ----

// GetBalanceInput is the input of the get_balance tool.
type GetBalanceInput struct {
	WalletID string `json:"wallet_id" jsonschema:"Wallet ID, e.g. tbtc-1 (see list_wallets)"`
}

// GetBalance returns the get_balance handler.
func GetBalance(d *Deps) gomcp.ToolHandlerFor[GetBalanceInput, GetBalanceOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in GetBalanceInput) (*gomcp.CallToolResult, GetBalanceOutput, error) {
		out, err := walletops.GetBalance(ctx, d.ops(), in.WalletID)
		if err != nil {
			return nil, out, err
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

// ListTransactions returns the list_transactions handler.
func ListTransactions(d *Deps) gomcp.ToolHandlerFor[ListTransactionsInput, ListTransactionsOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in ListTransactionsInput) (*gomcp.CallToolResult, ListTransactionsOutput, error) {
		out, err := walletops.ListTransactions(ctx, d.ops(), in.WalletID, in.Limit)
		if err != nil {
			return nil, out, err
		}
		return nil, out, nil
	}
}

// ---- deposit ----

// DepositInput is the input of the deposit tool.
type DepositInput struct {
	WalletID string `json:"wallet_id" jsonschema:"Wallet ID, e.g. tbtc-1 (see list_wallets)"`
}

// Deposit returns the deposit handler.
func Deposit(d *Deps) gomcp.ToolHandlerFor[DepositInput, DepositOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in DepositInput) (*gomcp.CallToolResult, DepositOutput, error) {
		out, err := walletops.Deposit(ctx, d.ops(), in.WalletID)
		if err != nil {
			return nil, out, err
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

// Withdraw returns the withdraw handler.
func Withdraw(d *Deps) gomcp.ToolHandlerFor[WithdrawInput, WithdrawOutput] {
	return func(ctx context.Context, req *gomcp.CallToolRequest, in WithdrawInput) (*gomcp.CallToolResult, WithdrawOutput, error) {
		out, err := walletops.Withdraw(ctx, d.ops(), in.WalletID, in.To, in.Amount)
		if err != nil {
			return nil, out, err
		}
		return nil, out, nil
	}
}
