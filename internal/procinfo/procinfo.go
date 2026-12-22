// Package procinfo resolves the identity of a process from /proc.
//
// Two callers share it. The malware process scan walks every pid on the box
// looking for miners and reverse shells, and has all the time in the world.
// The fanotify helper is handed a single pid by the kernel and has
// microseconds: the process that just closed a file it wrote may be about to
// exit, and once it does, /proc/<pid> is gone and nothing can say who the
// writer was. That asymmetry is why the lookup lives here, in a leaf package
// the helper can import without pulling in the scanner.
package procinfo

import (
	"io"
	"os"
	"os/user"
	"strconv"
	"strings"
	"sync"
)

// cmdlineLimit bounds how much of /proc/<pid>/cmdline is read. A process can
// carry megabytes of arguments and neither caller wants them: the scan matches
// on substrings and the helper truncates again before it writes a line.
const cmdlineLimit = 4096

// Info is everything /proc will say about one pid.
type Info struct {
	PID     int
	Comm    string // the kernel's short name, /proc/<pid>/comm
	Exe     string // resolved /proc/<pid>/exe; empty when it cannot be read
	Cmdline string // null separators replaced by spaces; empty for kernel threads
	UID     int    // owner of /proc/<pid>; -1 when unknown
}

// Lookup reads /proc/<pid>. It reports false when the directory is not there,
// which on the write path almost always means the writer has already exited.
//
// Every field is best-effort and independently optional: a process can be
// alive with an unreadable exe link (it was deleted, or we are not permitted
// to follow it) and that must not cost us the pid and the name.
func Lookup(pid int) (Info, bool) {
	if pid <= 0 {
		return Info{}, false
	}

	dir := "/proc/" + strconv.Itoa(pid)

	// Stat first, as both the liveness check and the uid — one syscall for
	// two answers, and it fails fast on the common case of a writer that has
	// already gone.
	//
	// The tempting alternative is to read the most perishable fields first:
	// a process that has exited but not been reaped keeps comm and its uid,
	// while exe and cmdline are already gone, so exe looks like the thing to
	// race for. Measured on a worst-case writer — a shell that exits the
	// instant it closes the file — that ordering recovered 6 exe values in 300
	// instead of 2, and cost attributions outright: 73 of 300 writers
	// identified, against 180-223 for this order over three runs. Two failing
	// reads ahead of the liveness probe are enough to miss the process
	// altogether. The cheap probe first wins by roughly 3x.
	st, err := os.Stat(dir)
	if err != nil {
		return Info{}, false
	}

	info := Info{PID: pid, UID: -1}
	if uid, ok := statUID(st); ok {
		info.UID = uid
	}
	info.Comm = readTrimmed(dir + "/comm")
	info.Exe, _ = os.Readlink(dir + "/exe")
	info.Cmdline = readCmdline(dir + "/cmdline")

	return info, true
}

// SameNamespace reports whether the pids this process sees are the pids the
// mounted /proc describes.
//
// The helper is launched through `nsenter --mount`, which moves it into the
// host mount namespace — and therefore onto the host's /proc — without moving
// it into the host pid namespace. An agent running inside a container then
// reads host /proc with pids the kernel numbered in the container's namespace,
// and /proc/<pid> resolves to a completely unrelated process. Attribution
// would not be missing, it would be wrong, which is worse. /proc/self is the
// cheap test: it is a symlink to our pid as the mounted /proc numbers it, so
// if it disagrees with getpid() the two namespaces are not the same one.
func SameNamespace() bool {
	target, err := os.Readlink("/proc/self")
	if err != nil {
		return false
	}
	return target == strconv.Itoa(os.Getpid())
}

var (
	userMu    sync.Mutex
	userNames = map[int]string{}
)

// UserName resolves a uid to a login name, or returns "" when it has none.
//
// Hits and misses are both cached: the lookup reads /etc/passwd and the same
// handful of uids — the web server's, the site owner's — recur on every single
// write.
func UserName(uid int) string {
	if uid < 0 {
		return ""
	}

	userMu.Lock()
	name, cached := userNames[uid]
	userMu.Unlock()
	if cached {
		return name
	}

	name = ""
	if u, err := user.LookupId(strconv.Itoa(uid)); err == nil {
		name = u.Username
	}

	userMu.Lock()
	userNames[uid] = name
	userMu.Unlock()
	return name
}

func readTrimmed(path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	return strings.TrimSpace(string(b))
}

func readCmdline(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()

	b, err := io.ReadAll(io.LimitReader(f, cmdlineLimit))
	if err != nil || len(b) == 0 {
		return ""
	}
	return strings.TrimSpace(strings.ReplaceAll(string(b), "\x00", " "))
}
