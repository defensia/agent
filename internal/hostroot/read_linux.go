//go:build linux

package hostroot

import (
	"io"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync/atomic"

	"golang.org/x/sys/unix"
)

// openat2Unavailable records that the kernel rejected openat2, so the fallback
// is taken once rather than re-probing on every read. openat2 landed in Linux
// 5.6; older kernels answer ENOSYS.
var openat2Unavailable atomic.Bool

// readWithin reads rel relative to root, refusing to follow any path component
// out of it.
//
// The refusal is the feature. Resolving "<root>/etc/os-release" with a plain
// open lets an absolute symlink inside root escape to the reader's own
// filesystem, and the file that comes back then gets attributed to the wrong
// machine — silently, because it is a perfectly valid file. RESOLVE_IN_ROOT
// makes the kernel resolve every component against the opened directory, so an
// absolute link points back inside instead of out.
func readWithin(root, rel string) ([]byte, bool) {
	if rel == "" {
		return nil, false
	}

	if !openat2Unavailable.Load() {
		if b, ok := readOpenat2(root, rel); ok {
			return b, true
		}
	}

	if root == selfRoot {
		b, err := readCapped(filepath.Join(root, rel))
		if err != nil {
			return nil, false
		}

		return b, true
	}

	// No openat2 and a foreign root. openat2 landed in Linux 5.6, and this is not
	// a hypothetical gap: our own production host answers ENOSYS, because it is an
	// OpenVZ VPS on an older kernel. Refusing outright would mean the fix does not
	// work on exactly the machines we run ourselves.
	//
	// So resolve by hand, and resolve it the way openat2 would. The danger is an
	// ABSOLUTE symlink: the kernel resolves it against the reader's root, so it
	// leaves the node's filesystem and hands back our own file under the node's
	// name. A RELATIVE symlink cannot do that as long as the result stays inside
	// the root, and relative links are not an edge case here — on Ubuntu 24.04
	// /etc/os-release is itself a symlink to ../usr/lib/os-release, measured. A
	// check that refused all links would refuse to read the os-release of the most
	// common distribution in the fleet.
	resolved, ok := resolveWithin(root, rel)
	if !ok {
		return nil, false
	}

	b, err := readCapped(resolved)
	if err != nil {
		return nil, false
	}

	return b, true
}

// statWithin lstats rel relative to root, refusing to leave it.
//
// Lstat semantics, not stat: the final component is never followed. A caller
// that watches /etc/ssh/sshd_config has to be able to notice that it became a
// symlink, and a caller that walks a directory has to be able to skip a fifo
// without opening it — open-then-check would block on exactly that fifo.
func statWithin(root, rel string) (os.FileInfo, bool) {
	if rel == "" {
		return nil, false
	}

	if !openat2Unavailable.Load() {
		// O_PATH gets a handle to whatever the name refers to without opening
		// it: no read permission needed, no blocking on a fifo, and with
		// O_NOFOLLOW the handle is the symlink itself rather than its target.
		// fstat on it answers exactly what lstat would.
		if f, ok := openat2Within(root, rel, unix.O_PATH|unix.O_NOFOLLOW); ok {
			defer f.Close()

			if fi, err := f.Stat(); err == nil {
				return fi, true
			}

			return nil, false
		}
	}

	path, ok := physicalFile(root, rel)
	if !ok {
		return nil, false
	}

	fi, err := os.Lstat(path)
	if err != nil {
		return nil, false
	}

	return fi, true
}

// openWithin opens rel relative to root for reading, refusing to leave it.
func openWithin(root, rel string) (*os.File, bool) {
	if rel == "" {
		return nil, false
	}

	if !openat2Unavailable.Load() {
		// O_NOFOLLOW because a caller that just stat'ed this path and found a
		// regular file should not end up reading somewhere else if the name was
		// swapped for a link in between. O_NONBLOCK is insurance against the
		// same swap producing a fifo: Linux ignores the flag on regular files,
		// so it cannot change what a normal read does.
		if f, ok := openat2Within(root, rel, unix.O_NOFOLLOW|unix.O_NONBLOCK); ok {
			return f, true
		}
	}

	path, ok := physicalFile(root, rel)
	if !ok {
		return nil, false
	}

	// unix.Open rather than os.Open, for O_NOFOLLOW: both paths through this
	// function then have the same contract, and a caller cannot be handed a
	// link's target on an old kernel and the link's refusal on a new one.
	fd, err := unix.Open(path, unix.O_RDONLY|unix.O_CLOEXEC|unix.O_NOFOLLOW|unix.O_NONBLOCK, 0)
	if err != nil {
		return nil, false
	}

	return os.NewFile(uintptr(fd), path), true
}

// readDirWithin lists rel relative to root, refusing to leave it.
func readDirWithin(root, rel string) ([]os.DirEntry, bool) {
	if rel == "" {
		return nil, false
	}

	if !openat2Unavailable.Load() {
		// No O_NOFOLLOW here: os.ReadDir follows a symlinked directory, and
		// /etc/ssh being a link to somewhere else inside the root is a layout
		// choice, not an escape. RESOLVE_IN_ROOT is what keeps it honest.
		if f, ok := openat2Within(root, rel, unix.O_DIRECTORY); ok {
			defer f.Close()

			entries, err := f.ReadDir(-1)
			if err != nil {
				return nil, false
			}

			sortByName(entries)

			return entries, true
		}
	}

	path, ok := physicalDir(root, rel)
	if !ok {
		return nil, false
	}

	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, false
	}

	return entries, true
}

// sortByName matches os.ReadDir, which sorts; a directory fd read directly does
// not, and callers that diff two listings should not see spurious churn.
func sortByName(entries []os.DirEntry) {
	sort.Slice(entries, func(i, j int) bool { return entries[i].Name() < entries[j].Name() })
}

// openat2Within is the one place that crosses into root, confined by
// RESOLVE_IN_ROOT so nothing under it can resolve back out.
func openat2Within(root, rel string, extraFlags int) (*os.File, bool) {
	dirFd, err := unix.Open(root, unix.O_PATH|unix.O_DIRECTORY|unix.O_CLOEXEC, 0)
	if err != nil {
		return nil, false
	}
	defer unix.Close(dirFd)

	fd, err := unix.Openat2(dirFd, rel, &unix.OpenHow{
		Flags:   uint64(unix.O_RDONLY | unix.O_CLOEXEC | extraFlags),
		Resolve: unix.RESOLVE_IN_ROOT,
	})
	if err != nil {
		if err == unix.ENOSYS {
			openat2Unavailable.Store(true)
		}

		return nil, false
	}

	return os.NewFile(uintptr(fd), filepath.Join(root, rel)), true
}

// physicalFile maps rel to a path to lstat or open when openat2 is unavailable.
//
// On our own root this is a plain join, which is what every caller did before
// this package existed and is the behaviour that must not change. On a foreign
// root the parent is resolved component by component and the last component is
// left alone, so the lstat still sees a link as a link.
func physicalFile(root, rel string) (string, bool) {
	if root == selfRoot {
		return filepath.Join(root, rel), true
	}

	dir, base := filepath.Split(filepath.Clean(rel))
	if base == "" || base == "." || base == ".." {
		return "", false
	}

	parent, ok := resolveWithin(root, dir)
	if !ok {
		return "", false
	}

	return filepath.Join(parent, base), true
}

// physicalDir maps rel to a directory path to list when openat2 is unavailable.
func physicalDir(root, rel string) (string, bool) {
	if root == selfRoot {
		return filepath.Join(root, rel), true
	}

	return resolveWithin(root, rel)
}

// maxSymlinkHops bounds resolution, so a link that points at itself cannot spin
// forever. The kernel's own limit is 40; the paths here need one or two.
const maxSymlinkHops = 16

// resolveWithin walks rel under root, following relative symlinks and refusing
// absolute ones, and returns the real path to open.
//
// The invariant is that the result never leaves root. An absolute link is
// refused outright rather than reinterpreted, because reinterpreting it is
// guesswork about what the node meant; a relative link is followed and the
// result re-checked against root, which is what makes "../usr/lib/os-release"
// safe and "../../../etc/passwd" not.
func resolveWithin(root, rel string) (string, bool) {
	path := root

	parts := strings.Split(filepath.Clean(rel), string(filepath.Separator))
	for len(parts) > 0 {
		part, rest := parts[0], parts[1:]
		parts = rest

		if part == "" || part == "." {
			continue
		}
		if part == ".." {
			return "", false // a traversal is exactly what must not be followed
		}

		next := filepath.Join(path, part)

		fi, err := os.Lstat(next)
		if err != nil {
			return "", false
		}

		if fi.Mode()&os.ModeSymlink == 0 {
			path = next

			continue
		}

		target, err := os.Readlink(next)
		if err != nil {
			return "", false
		}
		if filepath.IsAbs(target) {
			return "", false
		}

		hops := 0
		for {
			hops++
			if hops > maxSymlinkHops {
				return "", false
			}

			candidate := filepath.Join(filepath.Dir(next), target)
			if !withinRoot(root, candidate) {
				return "", false
			}

			fi, err = os.Lstat(candidate)
			if err != nil {
				return "", false
			}
			if fi.Mode()&os.ModeSymlink == 0 {
				path = candidate

				break
			}

			next = candidate
			if target, err = os.Readlink(candidate); err != nil || filepath.IsAbs(target) {
				return "", false
			}
		}
	}

	return path, true
}

// withinRoot reports whether a resolved path is still inside root, which is the
// property the whole fallback rests on.
func withinRoot(root, path string) bool {
	root = filepath.Clean(root)
	path = filepath.Clean(path)

	return path == root || strings.HasPrefix(path, root+string(filepath.Separator))
}

func readOpenat2(root, rel string) ([]byte, bool) {
	// ENOSYS — the kernel saying it has no openat2 at all, which is a property
	// of the machine rather than of this path — is latched inside openat2Within
	// so the fallback is taken once instead of re-probing on every read.
	f, ok := openat2Within(root, rel, 0)
	if !ok {
		return nil, false
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, maxReadBytes))
	if err != nil && len(b) == 0 {
		return nil, false
	}

	return b, true
}

func readCapped(path string) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	return io.ReadAll(io.LimitReader(f, maxReadBytes))
}
