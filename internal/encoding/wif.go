package encoding

import "fmt"

// WIF version bytes (https://en.bitcoin.it/wiki/Wallet_import_format).
const (
	wifVersionMainnet = 0x80
	wifVersionTestnet = 0xEF
)

// WIFEncode encodes a 32-byte private key in Wallet Import Format. The
// version byte is 0x80 (mainnet) or 0xEF (testnet); 0x01 is appended to the
// payload when the key corresponds to a compressed public key.
func WIFEncode(priv [32]byte, compressed, testnet bool) string {
	version := byte(wifVersionMainnet)
	if testnet {
		version = wifVersionTestnet
	}
	payload := make([]byte, 0, 33)
	payload = append(payload, priv[:]...)
	if compressed {
		payload = append(payload, 0x01)
	}
	return Base58CheckEncode(version, payload)
}

// WIFDecode decodes a WIF string, returning the private key, whether the key
// is compressed, and whether it belongs to testnet (version 0xEF).
func WIFDecode(wif string) (priv [32]byte, compressed, testnet bool, err error) {
	version, payload, derr := Base58CheckDecode(wif)
	if derr != nil {
		return priv, false, false, derr
	}
	switch version {
	case wifVersionMainnet:
		testnet = false
	case wifVersionTestnet:
		testnet = true
	default:
		return priv, false, false, fmt.Errorf("encoding: unknown WIF version byte 0x%02x", version)
	}
	switch {
	case len(payload) == 32:
		compressed = false
	case len(payload) == 33 && payload[32] == 0x01:
		compressed = true
		payload = payload[:32]
	default:
		return priv, false, false, fmt.Errorf("encoding: invalid WIF payload length %d", len(payload))
	}
	copy(priv[:], payload)
	return priv, compressed, testnet, nil
}
