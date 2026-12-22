//go:build !linux

package hostroot

import (
	"io"
	"os"
	"path/filepath"
	"syscall"
)

// readWithin on a non-Linux build exists so the package compiles on a developer
// Mac. There is no openat2 outside Linux and no container to misattribute a read
// to, since the agent only ever runs on Linux in production: reads are plain and
// confined to the process's own root.
func readWithin(root, rel string) ([]byte, bool) {
	if rel == "" || root != selfRoot {
		return nil, false
	}

	f, err := os.Open(filepath.Join(root, rel))
	if err != nil {
		return nil, false
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, maxReadBytes))
	if err != nil && len(b) == 0 {
		return nil, false
	}

	return b, true
}

// statWithin, openWithin and readDirWithin outside Linux are the plain calls
// they replace, confined to the process's own root for the same reason
// readWithin is: there is no foreign root to read on a developer Mac, and
// pretending to read one would be worse than refusing.
func statWithin(root, rel string) (os.FileInfo, bool) {
	if rel == "" || root != selfRoot {
		return nil, false
	}

	fi, err := os.Lstat(filepath.Join(root, rel))
	if err != nil {
		return nil, false
	}

	return fi, true
}

func openWithin(root, rel string) (*os.File, bool) {
	if rel == "" || root != selfRoot {
		return nil, false
	}

	f, err := os.OpenFile(filepath.Join(root, rel), os.O_RDONLY|syscall.O_NOFOLLOW, 0)
	if err != nil {
		return nil, false
	}

	return f, true
}

func readDirWithin(root, rel string) ([]os.DirEntry, bool) {
	if rel == "" || root != selfRoot {
		return nil, false
	}

	entries, err := os.ReadDir(filepath.Join(root, rel))
	if err != nil {
		return nil, false
	}

	return entries, true
}
