//go:build !unix

package procinfo

import "io/fs"

// statUID has no answer off unix. Nothing in the agent builds for such a
// platform today; the stub exists so this package stays compilable everywhere
// the scanner that imports it does.
func statUID(_ fs.FileInfo) (int, bool) {
	return 0, false
}
