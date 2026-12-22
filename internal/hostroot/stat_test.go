package hostroot

import (
	"io"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

// A FIM needs metadata, not only bytes, and it needs it from the same machine
// the bytes come from. Reading the node's file while stat'ing our own would
// attribute one machine's mode and owner to another's contents.
func TestStatInReadsTheRootItWasGiven(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads outside the process root are Linux-only")
	}

	node := t.TempDir()
	if err := os.MkdirAll(filepath.Join(node, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(node, "etc", "passwd"), []byte(nodeRelease), 0o640); err != nil {
		t.Fatal(err)
	}

	fi, ok := StatIn(node, "etc/passwd")
	if !ok {
		t.Fatal("want the node's file to be stattable")
	}
	if fi.Size() != int64(len(nodeRelease)) {
		t.Errorf("Size() = %d, want %d", fi.Size(), len(nodeRelease))
	}
	if got := fi.Mode().Perm(); got != 0o640 {
		t.Errorf("Mode().Perm() = %04o, want 0640", got)
	}
}

// Lstat semantics, not stat. A watched file that has become a symlink is a
// finding, and a FIM that followed it would hash the target and report nothing.
func TestStatInDoesNotFollowTheFinalSymlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads outside the process root are Linux-only")
	}

	node := t.TempDir()
	if err := os.WriteFile(filepath.Join(node, "real"), []byte("contents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(node, "link")); err != nil {
		t.Fatal(err)
	}

	fi, ok := StatIn(node, "link")
	if !ok {
		t.Fatal("want the link itself to be stattable")
	}
	if fi.Mode()&os.ModeSymlink == 0 {
		t.Errorf("Mode() = %v, want a symlink — the final component was followed", fi.Mode())
	}
}

// The same confinement the package already guarantees for ReadFile, on the new
// ways in. An absolute symlink on the way to the file must resolve inside the
// node's root, never against the agent's own filesystem — otherwise the agent
// hashes its own file and files it under the node's path, which is a valid
// answer about the wrong machine.
func TestOpenInCannotEscapeTheRootViaAnAbsoluteSymlink(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("RESOLVE_IN_ROOT is Linux-only")
	}

	node := t.TempDir()
	// Inside the node root, /etc is an absolute link to /realetc — which the
	// kernel would resolve against the *reader's* root without RESOLVE_IN_ROOT.
	if err := os.MkdirAll(filepath.Join(node, "realetc"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(node, "realetc", "passwd"), []byte(nodeRelease), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/realetc", filepath.Join(node, "etc")); err != nil {
		t.Fatal(err)
	}

	f, ok := OpenIn(node, "etc/passwd")
	if !ok {
		t.Skip("openat2 unavailable on this kernel; the fallback refuses absolute links in a foreign root by design")
	}
	defer f.Close()

	got, err := io.ReadAll(f)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != nodeRelease {
		t.Errorf("the absolute symlink did not resolve inside the root; got:\n%s", got)
	}

	fi, ok := StatIn(node, "etc/passwd")
	if !ok {
		t.Fatal("want the same path to be stattable through the same link")
	}
	if fi.Size() != int64(len(nodeRelease)) {
		t.Errorf("StatIn saw %d bytes through the link, want %d", fi.Size(), len(nodeRelease))
	}
}

// A watched path that has become a symlink is a finding in its own right. OpenIn
// refuses it rather than quietly hashing wherever it points — and a caller that
// stat'ed a regular file a moment ago is protected from the name being swapped
// underneath it.
func TestOpenInRefusesAFinalSymlink(t *testing.T) {
	dir := t.TempDir()
	withRoots(t, dir, dir)

	if err := os.WriteFile(filepath.Join(dir, "real"), []byte("contents\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	if f, ok := OpenIn(dir, "link"); ok {
		f.Close()
		t.Error("OpenIn followed a final symlink")
	}
	if f, ok := OpenIn(dir, "real"); !ok {
		t.Error("OpenIn refused the regular file the link pointed at")
	} else {
		f.Close()
	}
}

// os.ReadDir sorts; a directory file descriptor read directly does not. A
// caller that diffs two listings would otherwise see order churn that is not a
// change on disk.
func TestReadDirInListsTheRootItWasGivenInOrder(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads outside the process root are Linux-only")
	}

	node := t.TempDir()
	dir := filepath.Join(node, "etc", "cron.d")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"zeta", "alpha", "mid"} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte("x"), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	entries, ok := ReadDirIn(node, "etc/cron.d")
	if !ok {
		t.Fatal("want the node's directory to be listable")
	}

	var got []string
	for _, e := range entries {
		got = append(got, e.Name())
	}
	want := []string{"alpha", "mid", "zeta"}
	if len(got) != len(want) {
		t.Fatalf("listed %v, want %v", got, want)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("listed %v, want %v", got, want)
		}
	}
}

// A traversal out of a foreign root is refused on every entry point, not only
// on ReadFile — and refused with the target sitting there to be found, so the
// test cannot pass merely because nothing was at the other end.
func TestTheNewEntryPointsRefuseATraversalOutOfTheRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("foreign-root reads are Linux-only")
	}

	node := t.TempDir()
	if err := os.MkdirAll(filepath.Join(node, "etc"), 0o755); err != nil {
		t.Fatal(err)
	}

	// The traversal target exists, one level above the root, and is reachable
	// by a plain join: "<node>/etc/../../escaped".
	outside := filepath.Join(filepath.Dir(node), "escaped")
	if err := os.WriteFile(outside, []byte("not the node\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(outside) })
	if err := os.Mkdir(filepath.Join(filepath.Dir(node), "escaped.d"), 0o755); err != nil && !os.IsExist(err) {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.Remove(filepath.Join(filepath.Dir(node), "escaped.d")) })

	if fi, ok := StatIn(node, "etc/../../escaped"); ok {
		t.Errorf("StatIn followed a traversal and found %d bytes outside the root", fi.Size())
	}
	if f, ok := OpenIn(node, "etc/../../escaped"); ok {
		f.Close()
		t.Error("OpenIn followed a traversal out of the root")
	}
	if entries, ok := ReadDirIn(node, "etc/../../escaped.d"); ok {
		t.Errorf("ReadDirIn followed a traversal out of the root, listing %d entries", len(entries))
	}
}

// An empty root is no root. Refusing is the only safe reading: joining against
// "" silently means the agent's own filesystem.
func TestAnEmptyRootIsRefused(t *testing.T) {
	if _, ok := StatIn("", "etc/passwd"); ok {
		t.Error("StatIn accepted an empty root")
	}
	if f, ok := OpenIn("", "etc/passwd"); ok {
		f.Close()
		t.Error("OpenIn accepted an empty root")
	}
	if _, ok := ReadDirIn("", "etc"); ok {
		t.Error("ReadDirIn accepted an empty root")
	}
}

// A missing path is no answer, never an empty one — the distinction the package
// exists for, on the new entry points too.
func TestTheNewEntryPointsReportAMissingPathAsNoAnswer(t *testing.T) {
	root := writeRelease(t, t.TempDir(), nodeRelease)
	withRoots(t, root, root)

	if _, ok := StatIn(root, "etc/absent"); ok {
		t.Error("want no answer for a missing file")
	}
	if entries, ok := ReadDirIn(root, "etc/absent"); ok {
		t.Errorf("want no answer for a missing directory, got %d entries", len(entries))
	}
}
