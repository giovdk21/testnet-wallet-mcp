//go:build linux || darwin || freebsd || netbsd || openbsd || dragonfly || illumos

package wallet

import (
	"os"
	"syscall"
)

// lockFile takes an exclusive blocking flock on path (created 0600 if
// missing) and returns the unlock function. flock locks are held by the
// kernel against the open file description and released on process death,
// even on crash.
func lockFile(path string) (unlock func(), err error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_RDONLY, 0600)
	if err != nil {
		return nil, err
	}
	if err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX); err != nil {
		f.Close()
		return nil, err
	}
	return func() {
		syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
		f.Close()
	}, nil
}
