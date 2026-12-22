package fim

import (
	"os"
	"path/filepath"
	"runtime"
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
