//go:build !no_fs_access

package corazaadapter

// builtWithFSAccess is true when Coraza may use the filesystem. Without the
// no_fs_access build tag Coraza writes request bodies above its in-memory
// limit to temporary files, which would put raw bodies on disk (INV08), and
// it needs a writable temp directory the engine image does not have.
const builtWithFSAccess = true
