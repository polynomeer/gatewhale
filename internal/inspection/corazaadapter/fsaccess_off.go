//go:build no_fs_access

package corazaadapter

// builtWithFSAccess is false: Coraza keeps bodies in memory and refuses
// bodies above its in-memory limit instead of spilling them to disk.
const builtWithFSAccess = false
