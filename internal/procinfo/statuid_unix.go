//go:build unix

package procinfo

import (
	"io/fs"
	"syscall"
)

// statUID pulls the owner out of a stat result. The owner of /proc/<pid> is the
// process's real uid, so one stat answers both "is it still alive" and "whose
// is it" without opening /proc/<pid>/status and parsing it.
func statUID(st fs.FileInfo) (int, bool) {
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok || sys == nil {
		return 0, false
	}
	return int(sys.Uid), true
}
