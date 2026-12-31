//go:build windows

package wallet

import (
	"os"
	"syscall"
	"unsafe"
)

// Windows implementation of the store write lock via LockFileEx/UnlockFileEx
// from kernel32, called through the stdlib lazy-DLL mechanism (no external
// dependency, ADR 0004). This mirrors the well-known gofrs/flock approach:
// an exclusive byte-range lock over the whole file on a synchronous handle.
//
// Like flock, the lock is kernel-held and released when the process dies,
// so a crash never leaves a stale lock. Without LOCKFILE_FAIL_IMMEDIATELY
// the call blocks until the lock is available; a blocked LockFileEx occupies
// its OS thread, which is acceptable here because Add is rare and short.

var (
	kernel32DLL      = syscall.NewLazyDLL("kernel32.dll")
	procLockFileEx   = kernel32DLL.NewProc("LockFileEx")
	procUnlockFileEx = kernel32DLL.NewProc("UnlockFileEx")
)

const lockfileExclusiveLock = 0x00000002

// overlapped mirrors the Win32 OVERLAPPED structure. For a synchronous
// handle (how os.OpenFile opens files) LockFileEx completes synchronously
// and Offset/OffsetHigh select the locked byte range.
type overlapped struct {
	Internal     uintptr
	InternalHigh uintptr
	Offset       uint32
	OffsetHigh   uint32
	HEvent       syscall.Handle
}

// lockFile takes an exclusive blocking lock on path (created 0600 if
// missing) covering the whole file, and returns the unlock function.
func lockFile(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDWR, 0600)
	if err != nil {
		return nil, err
	}
	ov := &overlapped{}
	// Lock the maximum byte range so the entire file is covered.
	r, _, callErr := procLockFileEx.Call(
		f.Fd(),
		lockfileExclusiveLock,
		0,          // reserved, must be 0
		0xFFFFFFFF, // low 32 bits of the range length
		0xFFFFFFFF, // high 32 bits of the range length
		uintptr(unsafe.Pointer(ov)),
	)
	if r == 0 {
		f.Close()
		if callErr != syscall.Errno(0) {
			return nil, callErr
		}
		return nil, syscall.EINVAL
	}
	return func() {
		procUnlockFileEx.Call(
			f.Fd(),
			0,
			0xFFFFFFFF,
			0xFFFFFFFF,
			uintptr(unsafe.Pointer(ov)),
		)
		f.Close()
	}, nil
}
