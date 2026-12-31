package wallet

// Cross-process write locking for the store file (write path only).
//
// The store file is replaced by atomic rename on every save, so the lock
// cannot be taken on the store file itself (the inode changes under the
// lock). Instead every writer takes an exclusive lock on a persistent
// sidecar file, <store>.lock, then re-reads the store file before writing.
// The sidecar is never deleted: unlinking a lock file that another process
// holds or waits on breaks mutual exclusion (the classic unlinked-inode
// race), so it stays next to wallets.json permanently.
//
// Reads (List/Get) never take the lock: they serve the in-memory snapshot
// loaded at Open, and the atomic rename means a reader either sees the old
// or the new complete file, never a partial one. Only Add (the single write
// path) locks, and it holds the lock for the duration of one
// read-merge-write cycle (milliseconds).
//
// Platform implementations (stdlib only, ADR 0004 — no new dependencies):
//   - lock_flock.go:   linux, darwin, the BSDs, illumos (syscall.Flock)
//   - lock_windows.go: windows (LockFileEx via kernel32 lazy DLL)
//   - lock_other.go:   no-op fallback for platforms without stdlib file
//                     locking; not release targets (GoReleaser builds
//                     linux/darwin/windows only).

// lockStore takes the exclusive cross-process write lock for the store at
// path and returns the unlock function. The lock is released automatically
// if the process dies (flock/LockFileEx are kernel-held), so a crash never
// leaves a stale lock behind.
func lockStore(path string) (unlock func(), err error) {
	return lockFile(path + ".lock")
}
