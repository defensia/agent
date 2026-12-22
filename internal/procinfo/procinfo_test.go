package procinfo

import (
	"os"
	"runtime"
	"testing"
)

// These need a real /proc, so they only assert anything on Linux. Everything
// that can be tested without a kernel — the actor contract, the cache, the
// wire format in internal/fanwire — is tested unconditionally, because that is
// where the logic is. What is left here is the kernel interface itself.

func TestLookupSelf(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}

	info, ok := Lookup(os.Getpid())
	if !ok {
		t.Fatalf("Lookup(%d) failed for our own pid", os.Getpid())
	}
	if info.PID != os.Getpid() {
		t.Errorf("PID = %d, want %d", info.PID, os.Getpid())
	}
	if info.Comm == "" {
		t.Error("Comm empty for a live process")
	}
	if info.Cmdline == "" {
		t.Error("Cmdline empty for a live process")
	}
	if info.Exe == "" {
		t.Error("Exe empty for a live process")
	}
	if info.UID != os.Getuid() {
		t.Errorf("UID = %d, want %d", info.UID, os.Getuid())
	}
}

func TestLookupRejectsNonsense(t *testing.T) {
	for _, pid := range []int{0, -1, -4194304} {
		if _, ok := Lookup(pid); ok {
			t.Errorf("Lookup(%d) succeeded", pid)
		}
	}
}

func TestLookupExitedProcess(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}

	// Above the default pid_max on every Linux this agent supports, so nothing
	// can own it. This is the common case on the write path: by the time we
	// ask, the writer is gone and the honest answer is "no answer".
	if info, ok := Lookup(1 << 24); ok {
		t.Errorf("Lookup of an impossible pid succeeded: %+v", info)
	}
}

func TestSameNamespace(t *testing.T) {
	if runtime.GOOS != "linux" {
		t.Skip("needs /proc")
	}

	// The test binary is not nsenter'd anywhere, so its pids and its /proc are
	// the same namespace. The case this guard exists for — host /proc read
	// with container pids — cannot be reproduced without a container, and is
	// called out as unverified rather than faked with a test that proves
	// nothing.
	if !SameNamespace() {
		t.Error("SameNamespace() = false in our own namespace")
	}
}
