package fim

import (
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"testing"
)

// The cost question: hashing through a root that is not our own costs an extra
// directory open plus an openat2 per stat and per read, where a host install
// does a plain lstat and open. These two benchmarks are the same file and the
// same SHA256, differing only in which root the read goes through, so the delta
// is the price of the fix and nothing else.
//
// Run with -bench=HashFile -benchtime=200x on Linux; on a FIM snapshot of a few
// hundred files every five minutes, the delta per file is what matters.
func BenchmarkHashFileOnAHostInstall(b *testing.B) {
	path := benchFile(b, 8<<10)
	m := &Monitor{root: "/"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.hashFile(path); err != nil {
			b.Fatal(err)
		}
	}
}

func BenchmarkHashFileThroughANodeRoot(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("reads outside the process root are Linux-only")
	}

	// The same file, reached through a root that is not ours — benchFile puts it
	// at "<root>/etc/passwd" so the watched path reads like a real one.
	root := filepath.Dir(filepath.Dir(benchFile(b, 8<<10)))
	m := &Monitor{root: root}
	const rel = "/etc/passwd"

	if _, err := m.hashFile(rel); err != nil {
		b.Fatal(err)
	}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		if _, err := m.hashFile(rel); err != nil {
			b.Fatal(err)
		}
	}
}

func benchFile(b *testing.B, size int) string {
	b.Helper()

	dir := filepath.Join(b.TempDir(), "etc")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		b.Fatal(err)
	}
	path := filepath.Join(dir, "passwd")
	if err := os.WriteFile(path, make([]byte, size), 0o644); err != nil {
		b.Fatal(err)
	}

	return path
}

// walkWebRoot on a large docroot. It is not recursive by design — it lists the
// top level and hashes only the handful of names that matter — so the cost is
// one directory listing plus a few files, whatever the tree below weighs. These
// two measure that listing through each root, which is where the extra openat2
// lands.
func BenchmarkWalkWebRootOnAHostInstall(b *testing.B) {
	root := benchDocroot(b, 2000)
	m := &Monitor{root: "/"}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.walkWebRoot(root, make(map[string]FileEntry))
	}
}

func BenchmarkWalkWebRootThroughANodeRoot(b *testing.B) {
	if runtime.GOOS != "linux" {
		b.Skip("reads outside the process root are Linux-only")
	}

	root := benchDocroot(b, 2000)
	m := &Monitor{root: filepath.Dir(root)}

	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		m.walkWebRoot("/"+filepath.Base(root), make(map[string]FileEntry))
	}
}

// benchDocroot builds a docroot with n top-level entries, of which only the
// handful walkWebRoot cares about are hashable.
func benchDocroot(b *testing.B, n int) string {
	b.Helper()

	root := filepath.Join(b.TempDir(), "public_html")
	if err := os.MkdirAll(root, 0o755); err != nil {
		b.Fatal(err)
	}
	for _, name := range []string{"index.php", "wp-config.php", ".htaccess", ".env", ".user.ini"} {
		if err := os.WriteFile(filepath.Join(root, name), make([]byte, 4<<10), 0o644); err != nil {
			b.Fatal(err)
		}
	}
	for i := 0; i < n; i++ {
		if err := os.WriteFile(filepath.Join(root, "asset-"+strconv.Itoa(i)+".jpg"), []byte("x"), 0o644); err != nil {
			b.Fatal(err)
		}
	}

	return root
}
