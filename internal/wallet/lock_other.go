//go:build !linux && !darwin && !freebsd && !netbsd && !openbsd && !dragonfly && !illumos && !windows

package wallet

// lockFile is a no-op on platforms without stdlib file-locking support
// (aix, solaris, plan9, js, wasip1, ...). None of these are release targets
// (GoReleaser builds linux/darwin/windows only, all of which have real
// implementations); the in-process mutex still applies there. The no-op is
// deliberate and documented rather than a silent fallback on a supported
// platform.
func lockFile(path string) (unlock func(), err error) {
	return func() {}, nil
}
