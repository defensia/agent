package fim

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// newForRoot builds a monitor watching a fixture root, with its baseline kept in
// a scratch directory — the same shape as production, where the watched root and
// the agent's own state directory are different filesystems.
func newForRoot(t *testing.T, root string) *Monitor {
	t.Helper()

	return &Monitor{
		baselinePath: filepath.Join(t.TempDir(), baselineFilename),
		root:         root,
		interval:     defaultInterval,
	}
}

func writeFile(t *testing.T, path, content string) {
	t.Helper()

	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(content), 0o644); err != nil {
		t.Fatal(err)
	}
}

func sha256Of(s string) string {
	sum := sha256.Sum256([]byte(s))

	return hex.EncodeToString(sum[:])
}

// The defect: as a DaemonSet the agent watched the integrity of its own
// container image. /etc/passwd resolved inside Alpine, so the customer paid to
// monitor a filesystem that is thrown away and replaced on every rollout, and
// the node's /etc/passwd was never read at all.
func TestTheNodesFileIsHashedNotTheAgentsOwn(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads outside the process root are Linux-only")
	}

	const nodeAccounts = "root:x:0:0:root:/root:/bin/bash\nadmin:x:1000:1000::/home/admin:/bin/bash\n"

	node := t.TempDir()
	writeFile(t, filepath.Join(node, "etc", "passwd"), nodeAccounts)

	entry, err := newForRoot(t, node).hashFile("/etc/passwd")
	if err != nil {
		t.Fatalf("hashing the node's /etc/passwd: %v", err)
	}
	if entry.Hash != sha256Of(nodeAccounts) {
		t.Errorf("hashed the wrong machine's /etc/passwd: got %s", entry.Hash)
	}
}

// A host install must be byte-identical: the root is "/", the path is joined
// with it and comes out as itself. This runs everywhere, including the developer
// machines where the container case cannot be exercised.
func TestAHostInstallHashesThePathItWasGiven(t *testing.T) {
	const content = "watched by a host install\n"

	dir := t.TempDir()
	path := filepath.Join(dir, "etc", "passwd")
	writeFile(t, path, content)

	// Absolute, on the real filesystem, through root "/" — exactly what an
	// agent installed on a host does.
	entry, err := newForRoot(t, "/").hashFile(path)
	if err != nil {
		t.Fatalf("hashing %s on a host install: %v", path, err)
	}
	if entry.Hash != sha256Of(content) {
		t.Errorf("Hash = %s, want the file's own sha256", entry.Hash)
	}
	if entry.Size != int64(len(content)) {
		t.Errorf("Size = %d, want %d", entry.Size, len(content))
	}
	if entry.Mode != "-rw-r--r--" {
		t.Errorf("Mode = %q, want -rw-r--r-- — the stored mode string must not drift, "+
			"or every host install reports a permissions change on every file", entry.Mode)
	}
}

// Symlinks, directories and devices are skipped, and that must stay true when
// the read goes through a different root: a watched path that has turned into a
// symlink is a finding, not something to follow and hash.
func TestASymlinkIsNotHashedThroughEitherRoot(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "real"), "contents\n")
	if err := os.Symlink("real", filepath.Join(dir, "link")); err != nil {
		t.Fatal(err)
	}

	if _, err := newForRoot(t, "/").hashFile(filepath.Join(dir, "link")); err == nil {
		t.Error("a symlink was hashed on a host install")
	}
	if _, err := newForRoot(t, "/").hashFile(dir); err == nil {
		t.Error("a directory was hashed on a host install")
	}

	if runtime.GOOS == "linux" {
		if _, err := newForRoot(t, dir).hashFile("/link"); err == nil {
			t.Error("a symlink was hashed through a node root")
		}
	}
}

// Walking a watched directory has to follow the same root as hashing it;
// otherwise the FIM lists the agent's own /etc/cron.d and hashes the node's,
// or finds nothing at all.
func TestWalkingADirectoryFollowsTheWatchedRoot(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads outside the process root are Linux-only")
	}

	node := t.TempDir()
	writeFile(t, filepath.Join(node, "etc", "cron.d", "backup"), "0 3 * * * root /usr/local/bin/backup\n")
	writeFile(t, filepath.Join(node, "etc", "cron.d", "renew"), "0 4 * * * root /usr/bin/certbot renew\n")

	files := make(map[string]FileEntry)
	newForRoot(t, node).walkDir("/etc/cron.d", files, 1)

	if len(files) != 2 {
		t.Fatalf("walked the node's /etc/cron.d and found %d files, want 2: %v", len(files), files)
	}
	// Keys stay machine-absolute: an alert has to read as the node's path, not
	// as a path inside a container nobody asked about.
	for _, want := range []string{"/etc/cron.d/backup", "/etc/cron.d/renew"} {
		if _, ok := files[want]; !ok {
			t.Errorf("want %s among the keys, got %v", want, keysOf(files))
		}
	}
}

func keysOf(files map[string]FileEntry) []string {
	out := make([]string, 0, len(files))
	for k := range files {
		out = append(out, k)
	}

	return out
}

// The upgrade trap. A containerised agent has weeks of hashes taken from its own
// image, filed under the node's paths. Diffing the node against them reports
// every watched file as modified at once — a burst of critical integrity_change
// events that looks exactly like a compromise. The baseline must be discarded,
// not compared.
func TestABaselineFromAnotherRootIsDiscardedRatherThanDiffed(t *testing.T) {
	m := newForRoot(t, "/proc/1/root")
	writeBaseline(t, m.baselinePath, Baseline{
		Version:   baselineVersion,
		Root:      "/",
		CreatedAt: time.Now().UTC(),
		Files:     map[string]FileEntry{"/etc/passwd": {Hash: sha256Of("from the container\n")}},
	})

	if err := m.loadBaseline(); err == nil {
		t.Fatal("a baseline from a different root was loaded; every watched file would now report as modified")
	}
	if m.baseline != nil {
		t.Error("the discarded baseline was kept anyway")
	}
}

// A baseline written before the agent recorded a root can only have come from
// the filesystem the agent could see. On a host install that is the same one, so
// it is kept — discarding it would silently re-bless whatever the files look
// like today, which is the one thing a FIM must not do.
func TestALegacyBaselineIsKeptOnAHostInstall(t *testing.T) {
	m := newForRoot(t, "/")
	writeBaseline(t, m.baselinePath, Baseline{
		Version:   baselineVersion,
		CreatedAt: time.Now().UTC(),
		Files:     map[string]FileEntry{"/etc/passwd": {Hash: sha256Of("from the host\n")}},
	})

	if err := m.loadBaseline(); err != nil {
		t.Fatalf("a host install's existing baseline was discarded: %v", err)
	}
	if m.baseline == nil || len(m.baseline.Files) != 1 {
		t.Fatal("want the stored baseline loaded unchanged")
	}
}

// In a container the same rootless baseline can only have come from the
// container, so it goes.
func TestALegacyBaselineIsDiscardedInAContainer(t *testing.T) {
	m := newForRoot(t, "/proc/1/root")
	writeBaseline(t, m.baselinePath, Baseline{
		Version:   baselineVersion,
		CreatedAt: time.Now().UTC(),
		Files:     map[string]FileEntry{"/etc/passwd": {Hash: sha256Of("from the container\n")}},
	})

	if err := m.loadBaseline(); err == nil {
		t.Fatal("a rootless baseline was trusted in a container")
	}
}

// A baseline from the same root is what the normal case looks like, and it must
// survive a restart untouched — otherwise the monitor forgets every change made
// while it was down.
func TestABaselineFromTheSameRootSurvivesARestart(t *testing.T) {
	m := newForRoot(t, "/proc/1/root")
	writeBaseline(t, m.baselinePath, Baseline{
		Version:   baselineVersion,
		Root:      "/proc/1/root",
		CreatedAt: time.Now().UTC(),
		Files:     map[string]FileEntry{"/etc/shadow": {Hash: sha256Of("from the node\n")}},
	})

	if err := m.loadBaseline(); err != nil {
		t.Fatalf("a baseline from this very root was discarded: %v", err)
	}
	if m.baseline.Files["/etc/shadow"].Hash != sha256Of("from the node\n") {
		t.Error("the loaded baseline does not match what was written")
	}
}

// Saving records the root, so the next start can tell whether the stored hashes
// describe the filesystem it is now watching.
func TestSavingRecordsTheRootItWatched(t *testing.T) {
	m := newForRoot(t, "/proc/1/root")
	m.baseline = &Baseline{Version: baselineVersion, Root: m.root, Files: map[string]FileEntry{}}
	m.saveBaseline()

	data, err := os.ReadFile(m.baselinePath)
	if err != nil {
		t.Fatal(err)
	}
	var bl Baseline
	if err := json.Unmarshal(data, &bl); err != nil {
		t.Fatal(err)
	}
	if bl.Root != "/proc/1/root" {
		t.Errorf("stored root = %q, want /proc/1/root", bl.Root)
	}
}

// The baseline is the agent's own state and stays on the agent's own
// filesystem. Rerooting it would have a DaemonSet writing into the node's /etc,
// which is not what a read-only monitor should be doing.
func TestTheBaselineItselfIsNotRerooted(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("DEFENSIA_DATA_DIR", dir)

	m := New(nil)
	if want := filepath.Join(dir, baselineFilename); m.baselinePath != want {
		t.Errorf("baselinePath = %q, want %q", m.baselinePath, want)
	}
	if strings.Contains(m.baselinePath, "/proc/") {
		t.Errorf("baselinePath = %q, written through a foreign root", m.baselinePath)
	}
}

// Machine-absolute in, root-relative out, with no leading slash to make the
// kernel resolve it against the reader's own root instead of the watched one.
func TestRelToRootStripsTheLeadingSlash(t *testing.T) {
	cases := map[string]string{
		"/etc/crontab":         "etc/crontab",
		"/etc/cron.d/":         "etc/cron.d",
		"/var/www/./.env":      "var/www/.env",
		"/etc/ssh/sshd_config": "etc/ssh/sshd_config",
		// Already relative: left alone, and so read relative to the watched
		// root rather than to the agent's working directory.
		"etc/crontab": "etc/crontab",
	}
	for in, want := range cases {
		if got := relToRoot(in); got != want {
			t.Errorf("relToRoot(%q) = %q, want %q", in, got, want)
		}
	}
}

func writeBaseline(t *testing.T, path string, bl Baseline) {
	t.Helper()

	data, err := json.Marshal(bl)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
}

// Between the stat that proves a watched path is a regular file and the open
// that reads it there is a window, and a path swapped for a symlink inside it is
// refused by the open rather than followed. The question is what the operator
// then sees, and the answer must not be "nothing": a path that is no longer a
// regular file drops out of the snapshot, and a path in the baseline that is
// absent from the snapshot is reported as deleted.
//
// The timing itself cannot be forced in a test. What is tested here is the code
// path the race lands in — a watched path that no longer reads as a regular
// file — which is the same one either way.
func TestAWatchedFileSwappedForASymlinkIsReportedNotSwallowed(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("reads outside the process root are Linux-only")
	}

	node := t.TempDir()
	watched := filepath.Join(node, "etc", "crontab") // in systemPaths
	writeFile(t, watched, "0 3 * * * root /usr/local/bin/backup\n")

	var seen []Change
	m := newForRoot(t, node)
	m.onChange = func(c Change) { seen = append(seen, c) }

	m.createBaseline()
	if _, ok := m.baseline.Files["/etc/crontab"]; !ok {
		t.Fatalf("want /etc/crontab in the baseline, got %v", keysOf(m.baseline.Files))
	}

	// The swap: same path, no longer a regular file.
	if err := os.Remove(watched); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("/etc/shadow", watched); err != nil {
		t.Fatal(err)
	}

	m.check()

	if len(seen) != 1 {
		t.Fatalf("want exactly one change reported, got %d: %+v", len(seen), seen)
	}
	if seen[0].Path != "/etc/crontab" || seen[0].ChangeType != "deleted" {
		t.Errorf("got %s on %s, want a deleted on /etc/crontab", seen[0].ChangeType, seen[0].Path)
	}
	if seen[0].Severity == "" {
		t.Error("the change was reported without a severity")
	}
}
