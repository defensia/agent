package mailsender

import (
	"context"
	"errors"
	"fmt"
	"net"
	"os/exec"
	"reflect"
	"strings"
	"sync"
	"testing"
	"time"
)

// Every address in this file is from a documentation range — RFC 5737 for IPv4,
// RFC 3849 for IPv6 — and every name ends in .example. This repository is
// public and a real customer address in a fixture is the leak the CI guard
// exists to stop; the shapes below are what the tests prove, and a real address
// would not prove any of them better.
const (
	estateIPv4 = "203.0.113.7"   // the hosting estate's own identity
	brandIPv4  = "198.51.100.23" // a client brand on the same host
	estateIPv6 = "2001:db8::25"
	brandIPv6  = "2001:db8:dd::23"
)

// ── test seams ────────────────────────────────────────────────────────

// fakeRunner records every command it is asked to run and answers from a table
// keyed on the first argument ("-n", "-M"). The recording is what lets a test
// assert that this package only ever runs read-only postconf, with fixed argv.
type fakeRunner struct {
	mu     sync.Mutex
	calls  [][]string
	out    map[string]string
	errs   map[string]error
	block  bool // hang until the context is done, whatever was asked
	called int
}

func (f *fakeRunner) run(ctx context.Context, _ time.Duration, name string, args ...string) ([]byte, error) {
	f.mu.Lock()
	f.calls = append(f.calls, append([]string{name}, args...))
	f.called++
	block := f.block
	f.mu.Unlock()

	if block {
		<-ctx.Done()
		return nil, ctx.Err()
	}

	key := ""
	if len(args) > 0 {
		key = args[0]
	}
	if err := f.errs[key]; err != nil {
		return nil, err
	}
	return []byte(f.out[key]), nil
}

func (f *fakeRunner) argv() [][]string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls
}

// withPostconf points the package at a fake postconf answering from out/errs,
// and returns the runner so a test can inspect what was run.
func withPostconf(t *testing.T, out map[string]string, errs map[string]error) *fakeRunner {
	t.Helper()

	runner := &fakeRunner{out: out, errs: errs}

	origLook, origRun := lookPath, runCmd
	lookPath = func(name string) (string, error) {
		if name == postconfBinary {
			return "/usr/sbin/postconf", nil
		}
		return "", exec.ErrNotFound
	}
	runCmd = runner.run
	t.Cleanup(func() { lookPath, runCmd = origLook, origRun })

	return runner
}

// withoutPostconf makes every lookup fail, which is what a host with no Postfix
// looks like — and also what a containerised agent sees, since the host's
// postconf is not ours to execute from inside our own mount namespace.
func withoutPostconf(t *testing.T) *fakeRunner {
	t.Helper()

	runner := &fakeRunner{}

	origLook, origRun := lookPath, runCmd
	lookPath = func(string) (string, error) { return "", exec.ErrNotFound }
	runCmd = runner.run
	t.Cleanup(func() { lookPath, runCmd = origLook, origRun })

	return runner
}

func withInterfaces(t *testing.T, ifaces []hostInterface, err error) {
	t.Helper()

	orig := hostInterfaces
	hostInterfaces = func() ([]hostInterface, error) { return ifaces, err }
	t.Cleanup(func() { hostInterfaces = orig })
}

func ips(t *testing.T, values ...string) []net.IP {
	t.Helper()

	out := make([]net.IP, 0, len(values))
	for _, v := range values {
		ip := net.ParseIP(v)
		if ip == nil {
			t.Fatalf("fixture %q is not an IP address", v)
		}
		out = append(out, ip)
	}
	return out
}

// typicalHost is the shape the whole feature is about: one estate address and
// one client brand address on separate interfaces, a link-local the host cannot
// send from, a loopback, and an interface that is configured but down.
func typicalHost(t *testing.T) []hostInterface {
	t.Helper()

	return []hostInterface{
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback, Addrs: ips(t, "127.0.0.1", "::1")},
		{Name: "eth0", Flags: net.FlagUp, Addrs: ips(t, estateIPv4, estateIPv6, "fe80::1")},
		{Name: "eth1", Flags: net.FlagUp, Addrs: ips(t, brandIPv4)},
		{Name: "eth2", Flags: 0, Addrs: ips(t, "198.51.100.99")},
	}
}

// summary renders a result as one comparable line per address, so a failure
// names the address and its provenance rather than printing a struct dump.
func summary(addrs []SendingAddress) []string {
	out := make([]string, 0, len(addrs))
	for _, a := range addrs {
		line := fmt.Sprintf("%s %s", a.IP, a.Provenance)
		switch {
		case a.Device != "":
			line += " dev=" + a.Device
		case a.Transport != "":
			line += " transport=" + a.Transport
		}
		out = append(out, line)
	}
	return out
}

func mustAddresses(t *testing.T) []SendingAddress {
	t.Helper()

	got, err := Addresses(context.Background())
	if err != nil {
		t.Fatalf("Addresses() returned an error on a host we can read: %v", err)
	}
	return got
}

// ── provenance ────────────────────────────────────────────────────────

// The test this package exists for. An address that is only configured on an
// interface must never come back labelled as a confirmed sender: a candidate
// presented as confirmed would put a reputation card on an address that sends
// nothing, which is a new version of the bug we are fixing — a card that
// answers confidently about the wrong address.
func TestAnInterfaceAddressIsNeverAConfirmedSender(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	withPostconf(t, map[string]string{
		"-n": mainCfBindsEstateOnly,
		"-M": masterCfPlain,
	}, nil)

	got := mustAddresses(t)

	for _, a := range got {
		if a.IP == estateIPv4 {
			continue // the one address postconf actually named
		}
		if a.Confirmed() {
			t.Errorf("%s came back as %s, but only an interface knows about it", a.IP, a.Provenance)
		}
		if a.Provenance != FromInterface {
			t.Errorf("%s has provenance %q, want %q", a.IP, a.Provenance, FromInterface)
		}
	}

	// And the inverse, so the test cannot pass by reporting nothing as
	// confirmed: the bound address must be there, and it must be confirmed.
	var found bool
	for _, a := range got {
		if a.IP == estateIPv4 {
			found = true
			if !a.Confirmed() {
				t.Errorf("%s is smtp_bind_address but came back as %q", a.IP, a.Provenance)
			}
		}
	}
	if !found {
		t.Errorf("the bound address %s is missing from %v", estateIPv4, summary(got))
	}
}

// A bound address is nearly always also configured on an interface, so it
// arrives from both sources. Reporting it twice would put two reputation cards
// on one address; keeping the interface copy would quietly demote a confirmed
// sender to a candidate.
func TestABoundAddressIsReportedOnceAndStaysConfirmed(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	withPostconf(t, map[string]string{
		"-n": mainCfBindsEstateOnly,
		"-M": masterCfPlain,
	}, nil)

	var seen int
	for _, a := range mustAddresses(t) {
		if a.IP != estateIPv4 {
			continue
		}
		seen++
		if a.Provenance != FromPostfixBind {
			t.Errorf("provenance = %q, want %q — the interface copy won", a.Provenance, FromPostfixBind)
		}
	}
	if seen != 1 {
		t.Errorf("%s appears %d times, want exactly 1", estateIPv4, seen)
	}
}

// Confirmed senders first, then candidates, each group sorted by address. A
// caller that renders the first entry, or stops at the first candidate, needs
// this to be an ordering and not an accident of map iteration.
func TestConfirmedSendersSortFirstAndTheOrderIsStable(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	withPostconf(t, map[string]string{
		"-n": mainCfSenderDependent,
		"-M": masterCfPerBrandBinds,
	}, nil)

	// main.cf's own bind leads: it is the source address for every delivery no
	// transport override redirects. Then the two per-transport overrides,
	// sorted by address. The interface copies of the three confirmed addresses
	// collapse away, so the only candidate left is the one address on this host
	// that Postfix never mentions.
	want := []string{
		estateIPv4 + " postfix_bind",
		brandIPv4 + " postfix_transport transport=brand/unix",
		brandIPv6 + " postfix_transport transport=brand6/unix",
		estateIPv6 + " interface dev=eth0",
	}

	got := summary(mustAddresses(t))
	if !reflect.DeepEqual(got, want) {
		t.Errorf("order/content mismatch\n got: %v\nwant: %v", got, want)
	}

	// Run it again: a map iteration that happened to come out sorted once
	// would pass the assertion above and fail a caller in production.
	for i := 0; i < 5; i++ {
		if again := summary(mustAddresses(t)); !reflect.DeepEqual(again, want) {
			t.Fatalf("result is not stable across calls\n run %d: %v\n first: %v", i, again, want)
		}
	}
}

// ── interface filtering ───────────────────────────────────────────────

func TestAddressesTheHostCannotSendFromAreNotCandidates(t *testing.T) {
	// Every excluded address is actually present on an interface here, so each
	// assertion below has something to fail on.
	withInterfaces(t, []hostInterface{
		{Name: "lo", Flags: net.FlagUp | net.FlagLoopback, Addrs: ips(t, "127.0.0.1", "::1")},
		{Name: "eth0", Flags: net.FlagUp, Addrs: ips(t, estateIPv4, "fe80::1", "0.0.0.0", "239.255.255.250", "ff02::1")},
		{Name: "eth2", Flags: 0, Addrs: ips(t, "198.51.100.99")},
	}, nil)
	withoutPostconf(t)

	excluded := map[string]string{
		"127.0.0.1":       "loopback",
		"::1":             "IPv6 loopback",
		"fe80::1":         "link-local",
		"198.51.100.99":   "on an interface that is down",
		"0.0.0.0":         "the unspecified address",
		"239.255.255.250": "multicast",
		"ff02::1":         "IPv6 multicast",
	}

	got := mustAddresses(t)
	for _, a := range got {
		if why, bad := excluded[a.IP]; bad {
			t.Errorf("%s is a candidate but it is %s", a.IP, why)
		}
	}

	// The one address on this host that can send must still be there: a filter
	// that drops everything would otherwise pass.
	if want := []string{estateIPv4 + " interface dev=eth0"}; !reflect.DeepEqual(summary(got), want) {
		t.Errorf("got %v, want %v", summary(got), want)
	}
}

func TestUsableRejectsWhatCannotBeASource(t *testing.T) {
	tests := []struct {
		ip   string
		want bool
	}{
		{estateIPv4, true},
		{estateIPv6, true},
		// Private and ULA addresses are KEPT on purpose: a host behind NAT
		// binds Postfix to one of these and the world sees the NAT address.
		// Dropping them would hide the only sender such a host has.
		{"10.0.0.5", true},
		{"fd00::5", true},
		{"127.0.0.1", false},
		{"::1", false},
		{"fe80::1", false},
		{"169.254.1.1", false},
		{"0.0.0.0", false},
		{"::", false},
		{"224.0.0.1", false},
		{"ff02::1", false},
	}

	for _, tt := range tests {
		ip := net.ParseIP(tt.ip)
		if ip == nil {
			t.Fatalf("fixture %q is not an IP address", tt.ip)
		}
		if got := usable(ip); got != tt.want {
			t.Errorf("usable(%s) = %v, want %v", tt.ip, got, tt.want)
		}
	}
	if usable(nil) {
		t.Error("usable(nil) = true")
	}
}

// ── degraded hosts ────────────────────────────────────────────────────

// The common host: no Postfix anywhere. Candidates only, no error, and nothing
// executed — "not on PATH" must not even be reported as a failure, because on
// most servers we protect it is simply the truth.
func TestNoPostfixLeavesTheCandidatesAndRunsNothing(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	runner := withoutPostconf(t)

	got := mustAddresses(t)
	if len(got) == 0 {
		t.Fatal("no candidates reported on a host with three usable addresses")
	}
	for _, a := range got {
		if a.Confirmed() {
			t.Errorf("%s is confirmed, but there is no Postfix to confirm it", a.IP)
		}
	}
	if n := len(runner.argv()); n != 0 {
		t.Errorf("ran %d command(s) with no postconf on the host: %v", n, runner.argv())
	}
}

// Postfix is installed and the host sends no mail: postconf answers, nothing is
// bound. An empty confirmed list is the correct answer and not an error.
func TestPostfixWithNothingBoundConfirmsNothing(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	withPostconf(t, map[string]string{
		"-n": mainCfNoBind,
		"-M": masterCfPlain,
	}, nil)

	for _, a := range mustAddresses(t) {
		if a.Confirmed() {
			t.Errorf("%s is confirmed, but nothing in this configuration binds an address", a.IP)
		}
	}
}

func TestPostconfFailuresDegradeToCandidates(t *testing.T) {
	tests := []struct {
		name string
		out  map[string]string
		errs map[string]error
	}{
		{
			name: "postconf exits non-zero",
			errs: map[string]error{"-n": errors.New("exit status 1"), "-M": errors.New("exit status 1")},
		},
		{
			name: "postconf prints something that is not key/value pairs",
			out:  map[string]string{"-n": postconfGarbage, "-M": postconfGarbage},
		},
		{
			name: "postconf is killed partway through",
			out:  map[string]string{"-n": truncatedOutput},
			errs: map[string]error{"-M": context.DeadlineExceeded},
		},
		{
			name: "main.cf reads but master.cf does not",
			out:  map[string]string{"-n": mainCfSenderDependent},
			errs: map[string]error{"-M": errors.New("exit status 1")},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withInterfaces(t, typicalHost(t), nil)
			withPostconf(t, tt.out, tt.errs)

			got, err := Addresses(context.Background())
			if err != nil {
				t.Fatalf("Addresses() = error %v, want a degraded answer", err)
			}
			if len(got) == 0 {
				t.Fatal("no addresses at all: the interface candidates were lost with the postconf failure")
			}

			// The last case is the one that still has a readable main.cf, so
			// its bind address survives; the others must confirm nothing.
			if tt.name == "main.cf reads but master.cf does not" {
				if !got[0].Confirmed() || got[0].IP != estateIPv4 {
					t.Errorf("want %s confirmed from a readable main.cf, got %v", estateIPv4, summary(got))
				}
				return
			}
			for _, a := range got {
				if a.Confirmed() {
					t.Errorf("%s is confirmed on the strength of unusable postconf output", a.IP)
				}
			}
		})
	}
}

// The one outcome a caller cannot tell from "this host has nothing": we could
// not look at all. That is the only case that is an error.
func TestNothingReadableIsAnError(t *testing.T) {
	withInterfaces(t, nil, errors.New("route/netlink: permission denied"))
	withoutPostconf(t)

	got, err := Addresses(context.Background())
	if err == nil {
		t.Fatalf("Addresses() = %v, nil; want an error when neither source could be read", summary(got))
	}
	if !strings.Contains(err.Error(), "mailsender") {
		t.Errorf("error %q does not name the package", err)
	}
}

// Interfaces failing while Postfix answers is NOT an error: what Postfix binds
// is the better answer anyway, and it is the one the reputation card wants.
func TestConfirmedSendersSurviveAnInterfaceFailure(t *testing.T) {
	withInterfaces(t, nil, errors.New("route/netlink: permission denied"))
	withPostconf(t, map[string]string{
		"-n": mainCfBindsEstateOnly,
		"-M": masterCfPlain,
	}, nil)

	got := mustAddresses(t)
	if want := []string{estateIPv4 + " postfix_bind"}; !reflect.DeepEqual(summary(got), want) {
		t.Errorf("got %v, want %v", summary(got), want)
	}
}

// ── bounded, read-only, and never a shell ─────────────────────────────

// The agent runs as root on customer servers. Both commands must be read-only,
// with fixed argv, and there must be no third one.
func TestOnlyTwoReadOnlyPostconfCommandsAreRun(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	runner := withPostconf(t, map[string]string{
		"-n": mainCfSenderDependent,
		"-M": masterCfPerBrandBinds,
	}, nil)

	mustAddresses(t)

	want := [][]string{
		{"/usr/sbin/postconf", "-n"},
		{"/usr/sbin/postconf", "-M"},
	}
	if got := runner.argv(); !reflect.DeepEqual(got, want) {
		t.Fatalf("commands run = %v, want exactly %v", got, want)
	}

	// Nothing may reach a shell, and no argument may be assembled from a
	// configuration value we read: a `-e`, a `-X` or an edit flag here would be
	// a write to a customer's mail configuration.
	for _, call := range runner.argv() {
		for _, arg := range call {
			if strings.ContainsAny(arg, ";|&$`><\n") {
				t.Errorf("argument %q carries shell metacharacters", arg)
			}
		}
		for _, forbidden := range []string{"-e", "-E", "-X", "-#", "-P", "-M="} {
			for _, arg := range call[1:] {
				if arg == forbidden {
					t.Errorf("command %v uses the writing flag %q", call, forbidden)
				}
			}
		}
	}
}

// A preflight on one customer's host was killed by the host itself after 3-7
// seconds, so a command here can hang or die. Neither may become a stalled
// goroutine inside the agent: the caller's context has to end the wait.
func TestAHangingPostconfDoesNotHangTheCaller(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	runner := withPostconf(t, nil, nil)
	runner.mu.Lock()
	runner.block = true
	runner.mu.Unlock()

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()

	done := make(chan []SendingAddress, 1)
	go func() {
		got, err := Addresses(ctx)
		if err != nil {
			t.Errorf("a hung postconf must degrade, not fail: %v", err)
		}
		done <- got
	}()

	select {
	case got := <-done:
		for _, a := range got {
			if a.Confirmed() {
				t.Errorf("%s is confirmed, but postconf never answered", a.IP)
			}
		}
	case <-time.After(5 * time.Second):
		t.Fatal("Addresses() did not return after the context expired")
	}
}

// A caller whose context is already done gets its own error back rather than a
// list we would have to pretend is complete — and we spend nothing finding out.
func TestACancelledContextRunsNothing(t *testing.T) {
	withInterfaces(t, typicalHost(t), nil)
	runner := withPostconf(t, map[string]string{"-n": mainCfBindsEstateOnly}, nil)

	ctx, cancel := context.WithCancel(context.Background())
	cancel()

	if _, err := Addresses(ctx); !errors.Is(err, context.Canceled) {
		t.Errorf("Addresses() error = %v, want context.Canceled", err)
	}
	if n := len(runner.argv()); n != 0 {
		t.Errorf("ran %d command(s) under a cancelled context", n)
	}
}
