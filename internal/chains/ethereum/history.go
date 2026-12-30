package ethereum

import (
	"context"
	"fmt"
	"math/big"
	"strconv"
	"strings"
	"time"

	"github.com/giovdk21/testnet-wallet-mcp/internal/chains"
	"github.com/giovdk21/testnet-wallet-mcp/internal/rpc"
)

// Balance returns the confirmed balance of address in wei as a decimal
// string, via eth_getBalance [address, "latest"].
func (c *chain) Balance(ctx context.Context, address string) (string, error) {
	if err := c.checkChainID(ctx); err != nil {
		return "", err
	}
	var hexBal string
	if err := c.rpcClient.Call(ctx, "eth_getBalance", []any{address, "latest"}, &hexBal); err != nil {
		return "", fmt.Errorf("eth_getBalance %s: %w", address, err)
	}
	bal, err := hexQuantity(hexBal)
	if err != nil {
		return "", fmt.Errorf("eth_getBalance %s: %w", address, err)
	}
	return bal.String(), nil
}

// Blockscout v2 response shapes (https://eth-hoodi.blockscout.com/api/v2).
// Only the fields the wallet consumes are modeled; unknown fields are
// ignored by encoding/json. Amounts are decimal strings of wei.
type explorerAddress struct {
	Hash string `json:"hash"`
}

type explorerFee struct {
	Value string `json:"value"`
}

type explorerTx struct {
	Hash        string           `json:"hash"`
	From        explorerAddress  `json:"from"`
	To          *explorerAddress `json:"to"` // null for contract creation
	Value       string           `json:"value"`
	Fee         *explorerFee     `json:"fee"`
	GasPrice    string           `json:"gas_price"`
	GasUsed     string           `json:"gas_used"`
	Timestamp   string           `json:"timestamp"`
	BlockNumber *int64           `json:"block_number"` // null while pending
	Status      string           `json:"status"`
}

type explorerTxList struct {
	Items []explorerTx `json:"items"`
}

// ListTransactions returns recent transactions involving address, newest
// first, capped at limit entries. History comes from the network's keyless
// explorer API (ADR 0009): Blockscout v2
// (GET <base>/addresses/{addr}/transactions) or Etherscan-compatible
// (GET <base>?module=account&action=txlist&address=…, served keyless by
// Routescan). Pending items are skipped. Confirmations are computed against
// the current eth_blockNumber.
func (c *chain) ListTransactions(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	if err := c.checkChainID(ctx); err != nil {
		return nil, err
	}
	switch c.network.HistoryFlavor {
	case HistoryEtherscan:
		return c.listTransactionsEtherscan(ctx, address, limit)
	default:
		return c.listTransactionsBlockscout(ctx, address, limit)
	}
}

// listTransactionsBlockscout fetches history from a Blockscout v2 API.
func (c *chain) listTransactionsBlockscout(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	url := c.historyAPI + "/addresses/" + address + "/transactions"
	var list explorerTxList
	if err := rpc.GetJSON(ctx, url, &list); err != nil {
		return nil, fmt.Errorf("list transactions for %s: %w", address, err)
	}

	txs := make([]chains.Tx, 0, len(list.Items))
	currentBlock := int64(-1) // fetched lazily, only if a confirmed tx exists
	for _, item := range list.Items {
		if len(txs) >= limit {
			break
		}
		if item.BlockNumber == nil || item.Status == "pending" {
			continue // skip pending
		}
		if currentBlock < 0 {
			n, err := c.currentBlockNumber(ctx)
			if err != nil {
				return nil, err
			}
			currentBlock = n
		}
		tx, err := mapExplorerTx(item, address, currentBlock)
		if err != nil {
			return nil, err
		}
		txs = append(txs, tx)
	}
	return txs, nil
}

// Etherscan-compatible response shapes (Routescan keyless API). Only the
// fields the wallet consumes are modeled. Amounts are decimal strings of
// wei; timeStamp is unix seconds.
type etherscanTx struct {
	Hash            string `json:"hash"`
	From            string `json:"from"`
	To              string `json:"to"`
	Value           string `json:"value"`
	TimeStamp       string `json:"timeStamp"`
	BlockNumber     string `json:"blockNumber"`
	GasUsed         string `json:"gasUsed"`
	GasPrice        string `json:"gasPrice"`
	TxReceiptStatus string `json:"txreceipt_status"` // "1" success, "0" failed, "" pre-Byzantium
	IsError         string `json:"isError"`          // "0" ok, "1" failed
}

type etherscanTxList struct {
	Status  string        `json:"status"` // "1" ok, "0" none/error
	Message string        `json:"message"`
	Result  []etherscanTx `json:"result"`
}

// listTransactionsEtherscan fetches history from an Etherscan-compatible
// API (Routescan). "No transactions found" is an empty result, not an error.
func (c *chain) listTransactionsEtherscan(ctx context.Context, address string, limit int) ([]chains.Tx, error) {
	url := c.historyAPI + "?module=account&action=txlist&address=" + address +
		"&startblock=0&endblock=99999999&page=1&offset=" + strconv.Itoa(limit) + "&sort=desc"
	var list etherscanTxList
	if err := rpc.GetJSON(ctx, url, &list); err != nil {
		return nil, fmt.Errorf("list transactions for %s: %w", address, err)
	}
	if list.Status != "1" {
		if strings.Contains(strings.ToLower(list.Message), "no transactions found") {
			return nil, nil
		}
		return nil, fmt.Errorf("list transactions for %s: history API error: %s %s", address, list.Status, list.Message)
	}

	txs := make([]chains.Tx, 0, len(list.Result))
	currentBlock := int64(-1) // fetched lazily, only if a confirmed tx exists
	for _, item := range list.Result {
		if len(txs) >= limit {
			break
		}
		blockNumber, err := strconv.ParseInt(item.BlockNumber, 10, 64)
		if err != nil {
			return nil, fmt.Errorf("tx %s: block number %q: %w", item.Hash, item.BlockNumber, err)
		}
		if currentBlock < 0 {
			n, err := c.currentBlockNumber(ctx)
			if err != nil {
				return nil, err
			}
			currentBlock = n
		}
		tx, err := mapEtherscanTx(item, address, currentBlock, blockNumber)
		if err != nil {
			return nil, err
		}
		txs = append(txs, tx)
	}
	return txs, nil
}

// mapEtherscanTx converts one Etherscan-compatible item into a chains.Tx.
// Incoming means the recipient is our address (case-insensitive); the amount
// is the transferred value in wei for both directions. Failed transactions
// (txreceipt_status "0" or isError "1") are reported with Status "failed".
func mapEtherscanTx(item etherscanTx, address string, currentBlock, blockNumber int64) (chains.Tx, error) {
	value, err := decQuantity(item.Value)
	if err != nil {
		return chains.Tx{}, fmt.Errorf("tx %s: value: %w", item.Hash, err)
	}
	fee := "0"
	if item.GasPrice != "" && item.GasUsed != "" {
		gasPrice, err1 := decQuantity(item.GasPrice)
		gasUsed, err2 := decQuantity(item.GasUsed)
		if err1 == nil && err2 == nil {
			fee = new(big.Int).Mul(gasPrice, gasUsed).String()
		}
	}
	var when time.Time
	if item.TimeStamp != "" {
		sec, err := strconv.ParseInt(item.TimeStamp, 10, 64)
		if err != nil {
			return chains.Tx{}, fmt.Errorf("tx %s: timestamp %q: %w", item.Hash, item.TimeStamp, err)
		}
		when = time.Unix(sec, 0).UTC()
	}
	incoming := strings.EqualFold(item.To, address)
	confirmations := currentBlock - blockNumber + 1
	if confirmations < 0 {
		confirmations = 0
	}
	status := "confirmed"
	if item.TxReceiptStatus == "0" || item.IsError == "1" {
		status = "failed"
	}
	return chains.Tx{
		Hash:          item.Hash,
		From:          item.From,
		To:            item.To,
		AmountBase:    value.String(),
		FeeBase:       fee,
		Time:          when,
		Incoming:      incoming,
		Confirmations: confirmations,
		Status:        status,
	}, nil
}

// currentBlockNumber returns the latest block number via eth_blockNumber.
func (c *chain) currentBlockNumber(ctx context.Context) (int64, error) {
	var hexNum string
	if err := c.rpcClient.Call(ctx, "eth_blockNumber", []any{}, &hexNum); err != nil {
		return 0, fmt.Errorf("eth_blockNumber: %w", err)
	}
	n, err := hexQuantity(hexNum)
	if err != nil {
		return 0, fmt.Errorf("eth_blockNumber: %w", err)
	}
	if !n.IsInt64() {
		return 0, fmt.Errorf("eth_blockNumber: block number %s overflows int64", n)
	}
	return n.Int64(), nil
}

// mapExplorerTx converts one Blockscout v2 item into a chains.Tx. Incoming
// means the recipient is our address (case-insensitive); the amount is the
// transferred value in wei for both directions.
func mapExplorerTx(item explorerTx, address string, currentBlock int64) (chains.Tx, error) {
	value, err := decQuantity(item.Value)
	if err != nil {
		return chains.Tx{}, fmt.Errorf("tx %s: value: %w", item.Hash, err)
	}
	fee, err := explorerTxFee(item)
	if err != nil {
		return chains.Tx{}, fmt.Errorf("tx %s: fee: %w", item.Hash, err)
	}
	var when time.Time
	if item.Timestamp != "" {
		parsed, err := time.Parse(time.RFC3339Nano, item.Timestamp)
		if err != nil {
			return chains.Tx{}, fmt.Errorf("tx %s: unparsable timestamp %q: %w", item.Hash, item.Timestamp, err)
		}
		when = parsed
	}
	to := ""
	incoming := false
	if item.To != nil {
		to = item.To.Hash
		incoming = strings.EqualFold(to, address)
	}
	confirmations := currentBlock - *item.BlockNumber + 1
	if confirmations < 0 {
		confirmations = 0
	}
	return chains.Tx{
		Hash:          item.Hash,
		From:          item.From.Hash,
		To:            to,
		AmountBase:    value.String(),
		FeeBase:       fee,
		Time:          when,
		Incoming:      incoming,
		Confirmations: confirmations,
		Status:        "confirmed",
	}, nil
}

// explorerTxFee returns the fee in wei: fee.value when the explorer
// provides it, otherwise gas_price * gas_used, otherwise "0".
func explorerTxFee(item explorerTx) (string, error) {
	if item.Fee != nil && item.Fee.Value != "" {
		fee, err := decQuantity(item.Fee.Value)
		if err != nil {
			return "", err
		}
		return fee.String(), nil
	}
	if item.GasPrice != "" && item.GasUsed != "" {
		gasPrice, err1 := decQuantity(item.GasPrice)
		gasUsed, err2 := decQuantity(item.GasUsed)
		if err1 == nil && err2 == nil {
			return new(big.Int).Mul(gasPrice, gasUsed).String(), nil
		}
	}
	return "0", nil
}
