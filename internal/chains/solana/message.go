package solana

import (
	"encoding/binary"
)

// systemProgramID is the Solana system program address: 32 zero bytes,
// base58 "11111111111111111111111111111111".
var systemProgramID [32]byte

// systemInstructionTransfer is the bincode discriminant of
// SystemInstruction::Transfer (CreateAccount=0, Assign=1, Transfer=2);
// see solana-labs/solana sdk/program/src/system_instruction.rs.
const systemInstructionTransfer uint32 = 2

// appendShortvec appends n in Solana's compact-u16 ("shortvec") encoding:
// 7 bits per byte, least-significant group first, the high bit set on
// every byte but the last (at most 3 bytes for a u16). See
// solana-labs/solana sdk/program/src/short_vec.rs (ShortU16 serialize).
func appendShortvec(dst []byte, n int) []byte {
	rem := uint32(n)
	for {
		elem := byte(rem & 0x7f)
		rem >>= 7
		if rem == 0 {
			return append(dst, elem)
		}
		dst = append(dst, elem|0x80)
	}
}

// transferInstructionData returns the system-program transfer instruction
// data: the u32 little-endian instruction discriminant (2) followed by the
// u64 little-endian lamports (bincode enum encoding of
// SystemInstruction::Transfer { lamports }).
func transferInstructionData(lamports uint64) []byte {
	data := make([]byte, 12)
	binary.LittleEndian.PutUint32(data[0:4], systemInstructionTransfer)
	binary.LittleEndian.PutUint64(data[4:12], lamports)
	return data
}

// buildTransferMessage serializes a legacy-format Solana message for a
// plain SOL system transfer of lamports from -> to, signed only by from:
//
//   - header: numRequiredSignatures=1, numReadonlySignedAccounts=0,
//     numReadonlyUnsignedAccounts=1 (the system program is readonly)
//   - account keys (shortvec length + 32-byte keys): from (signer,
//     writable), to (writable), system program (readonly unsigned)
//   - recent blockhash (32 bytes)
//   - instructions (shortvec count = 1): one compiled instruction with
//     programIdIndex=2, account indices [0,1], and the 12-byte transfer
//     instruction data
//
// The layout follows solana-labs/solana sdk/program/src/message/legacy.rs
// (Message field order), sdk/program/src/message/mod.rs (MessageHeader)
// and sdk/program/src/instruction.rs (CompiledInstruction). It is locked
// in by a test vector rebuilt from a real signed transaction published in
// the Solana RPC docs (getTransaction), whose ed25519 signature verifies
// against the serialized bytes.
func buildTransferMessage(from, to, recentBlockhash [32]byte, lamports uint64) []byte {
	msg := make([]byte, 0, 128)
	msg = append(msg, 1, 0, 1) // header
	msg = appendShortvec(msg, 3)
	msg = append(msg, from[:]...)
	msg = append(msg, to[:]...)
	msg = append(msg, systemProgramID[:]...)
	msg = append(msg, recentBlockhash[:]...)
	msg = appendShortvec(msg, 1) // one instruction
	msg = append(msg, 2)         // programIdIndex: system program
	msg = appendShortvec(msg, 2) // two account indices
	msg = append(msg, 0, 1)      // from, to
	data := transferInstructionData(lamports)
	msg = appendShortvec(msg, len(data))
	msg = append(msg, data...)
	return msg
}
