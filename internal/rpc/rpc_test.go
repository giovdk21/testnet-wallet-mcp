package rpc

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// fakeJSONRPC serves a JSON-RPC 2.0 endpoint with canned responses.
func fakeJSONRPC(t *testing.T, handler func(method string, params json.RawMessage) (any, *RPCError)) *httptest.Server {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			http.Error(w, "method not allowed", http.StatusMethodNotAllowed)
			return
		}
		var req struct {
			JSONRPC string          `json:"jsonrpc"`
			ID      int             `json:"id"`
			Method  string          `json:"method"`
			Params  json.RawMessage `json:"params"`
		}
		if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
			http.Error(w, "bad request", http.StatusBadRequest)
			return
		}
		if req.JSONRPC != "2.0" {
			http.Error(w, "bad jsonrpc version", http.StatusBadRequest)
			return
		}
		result, rpcErr := handler(req.Method, req.Params)
		w.Header().Set("Content-Type", "application/json")
		resp := map[string]any{"jsonrpc": "2.0", "id": req.ID}
		if rpcErr != nil {
			resp["error"] = rpcErr
		} else {
			resp["result"] = result
		}
		json.NewEncoder(w).Encode(resp)
	}))
	t.Cleanup(srv.Close)
	return srv
}

func TestCallSuccess(t *testing.T) {
	srv := fakeJSONRPC(t, func(method string, params json.RawMessage) (any, *RPCError) {
		if method != "eth_chainId" {
			t.Errorf("unexpected method %q", method)
		}
		return "0x88bb0", nil
	})
	c := New(srv.URL + "/") // trailing slash must be trimmed
	var out string
	if err := c.Call(context.Background(), "eth_chainId", nil, &out); err != nil {
		t.Fatalf("Call: %v", err)
	}
	if out != "0x88bb0" {
		t.Errorf("result = %q, want 0x88bb0", out)
	}
}

func TestCallParamsPassed(t *testing.T) {
	srv := fakeJSONRPC(t, func(method string, params json.RawMessage) (any, *RPCError) {
		var p []string
		if err := json.Unmarshal(params, &p); err != nil {
			t.Errorf("params decode: %v", err)
		}
		if len(p) != 2 || p[0] != "0xabc" || p[1] != "latest" {
			t.Errorf("params = %v", p)
		}
		return "0x1", nil
	})
	c := New(srv.URL)
	var out string
	err := c.Call(context.Background(), "eth_getBalance", []string{"0xabc", "latest"}, &out)
	if err != nil {
		t.Fatalf("Call: %v", err)
	}
	if out != "0x1" {
		t.Errorf("result = %q, want 0x1", out)
	}
}

func TestCallRPCError(t *testing.T) {
	srv := fakeJSONRPC(t, func(method string, params json.RawMessage) (any, *RPCError) {
		return nil, &RPCError{Code: -32000, Message: "insufficient funds"}
	})
	c := New(srv.URL)
	err := c.Call(context.Background(), "eth_sendRawTransaction", []string{"0x00"}, nil)
	rpcErr, ok := err.(*RPCError)
	if !ok {
		t.Fatalf("error type = %T, want *RPCError (err=%v)", err, err)
	}
	if rpcErr.Code != -32000 || !strings.Contains(rpcErr.Message, "insufficient funds") {
		t.Errorf("RPCError = %+v", rpcErr)
	}
}

func TestCallHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "rate limited", http.StatusTooManyRequests)
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL)
	err := c.Call(context.Background(), "eth_chainId", nil, nil)
	if err == nil || !strings.Contains(err.Error(), "429") {
		t.Errorf("error = %v, want HTTP 429 mention", err)
	}
}

func TestCallBadJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Write([]byte("this is not json"))
	}))
	t.Cleanup(srv.Close)
	c := New(srv.URL)
	if err := c.Call(context.Background(), "x", nil, nil); err == nil {
		t.Error("expected decode error, got nil")
	}
}

func TestGetJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			t.Errorf("method = %s, want GET", r.Method)
		}
		w.Header().Set("Content-Type", "application/json")
		w.Write([]byte(`{"chain_stats":{"funded_txo_sum":100,"spent_txo_sum":30}}`))
	}))
	t.Cleanup(srv.Close)
	var out struct {
		ChainStats struct {
			Funded int64 `json:"funded_txo_sum"`
			Spent  int64 `json:"spent_txo_sum"`
		} `json:"chain_stats"`
	}
	if err := GetJSON(context.Background(), srv.URL+"/address/abc", &out); err != nil {
		t.Fatalf("GetJSON: %v", err)
	}
	if out.ChainStats.Funded != 100 || out.ChainStats.Spent != 30 {
		t.Errorf("decoded = %+v", out.ChainStats)
	}
}

func TestGetJSONHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "not found", http.StatusNotFound)
	}))
	t.Cleanup(srv.Close)
	var out any
	if err := GetJSON(context.Background(), srv.URL, &out); err == nil {
		t.Error("expected error for 404, got nil")
	}
}

func TestPostJSON(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodPost {
			t.Errorf("method = %s, want POST", r.Method)
		}
		if ct := r.Header.Get("Content-Type"); ct != "application/json" {
			t.Errorf("Content-Type = %q", ct)
		}
		var body map[string]string
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			t.Errorf("body decode: %v", err)
		}
		if body["k"] != "v" {
			t.Errorf("body = %v", body)
		}
		w.Write([]byte(`{"ok":true}`))
	}))
	t.Cleanup(srv.Close)
	var out struct {
		OK bool `json:"ok"`
	}
	if err := PostJSON(context.Background(), srv.URL, map[string]string{"k": "v"}, &out); err != nil {
		t.Fatalf("PostJSON: %v", err)
	}
	if !out.OK {
		t.Error("out.OK = false, want true")
	}
}

func TestPostText(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		buf := make([]byte, 64)
		n, _ := r.Body.Read(buf)
		if string(buf[:n]) != "deadbeef" {
			t.Errorf("body = %q, want deadbeef", string(buf[:n]))
		}
		w.Write([]byte("  abc123txid\n"))
	}))
	t.Cleanup(srv.Close)
	txid, err := PostText(context.Background(), srv.URL, "text/plain", []byte("deadbeef"))
	if err != nil {
		t.Fatalf("PostText: %v", err)
	}
	if txid != "abc123txid" {
		t.Errorf("txid = %q, want abc123txid (trimmed)", txid)
	}
}

func TestPostTextHTTPError(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "sendrawtransaction failed", http.StatusBadRequest)
	}))
	t.Cleanup(srv.Close)
	if _, err := PostText(context.Background(), srv.URL, "text/plain", []byte("00")); err == nil {
		t.Error("expected error for 400, got nil")
	}
}
