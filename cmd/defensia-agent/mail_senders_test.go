package main

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defensia/agent/internal/api"
	"github.com/defensia/agent/internal/mailsender"
)

// internal/mailsender was released in 1.4.121 and 1.4.122 and executed no code
// on any server: nothing called it. These tests are about the half that makes
// a package real — the answer reaching the panel — so they assert the VALUES
// the heartbeat would carry, never that a field exists.
//
// requests_analyzed is why. It is a uint64 on this same heartbeat, validated
// and stored by the panel, reading 0 on all 83 production agents because
// nobody checked the number arrived.

// A fake clock, so "an hour later" is a line of test rather than a sleep.
type testClock struct {
	mu sync.Mutex
	t  time.Time
}

func (c *testClock) now() time.Time {
	c.mu.Lock()
	defer c.mu.Unlock()

	return c.t
}

func (c *testClock) advance(d time.Duration) {
	c.mu.Lock()
	defer c.mu.Unlock()
	c.t = c.t.Add(d)
}

// probeStub stands in for mailsender.Addresses, counting how often the host
// was actually asked.
type probeStub struct {
	mu     sync.Mutex
	calls  int
	result []mailsender.SendingAddress
	err    error
}

func (p *probeStub) run(context.Context) ([]mailsender.SendingAddress, error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.calls++

	return p.result, p.err
}

func (p *probeStub) callCount() int {
	p.mu.Lock()
	defer p.mu.Unlock()

	return p.calls
}

func (p *probeStub) answer(addrs []mailsender.SendingAddress, err error) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.result, p.err = addrs, err
}

// newTestCache wires a cache whose refresh runs INLINE, so one call to block()
// is one whole heartbeat's worth of behaviour with nothing left in flight.
// TestTheHeartbeatNeverRunsTheProbeItself covers the production spawn.
func newTestCache(clk *testClock, p *probeStub) *senderCache {
	return &senderCache{
		interval: mailSenderRefreshInterval,
		now:      clk.now,
		probe:    p.run,
		spawn:    func(f func()) { f() },
	}
}

// A multi-brand mail host, the case this feature exists for: Postfix binds one
// address globally, a transport pins a second for one brand's mail, and the
// machine has a third address configured that sends nothing at all.
//
// Addresses are RFC 5737 / RFC 3849 documentation ranges, and the order is the
// one internal/mailsender returns: confirmed senders first, then candidates.
func multiBrandHost() []mailsender.SendingAddress {
	return []mailsender.SendingAddress{
		{IP: "2001:db8::25", Provenance: mailsender.FromPostfixBind},
		{IP: "203.0.113.7", Provenance: mailsender.FromPostfixBind},
		{IP: "203.0.113.9", Provenance: mailsender.FromPostfixTransport, Transport: "smtp-brand/unix"},
		{IP: "198.51.100.4", Provenance: mailsender.FromInterface, Device: "eth0"},
	}
}

// The test that matters: the block the heartbeat would carry, asserted as the
// bytes that leave the agent.
//
// Provenance travels per address, and so does confirmed. Reporting the
// interface candidate as a sender would put a reputation card on an address
// that sends no mail — which is the bug this whole feature exists to fix, in a
// new costume.
func TestHeartbeatCarriesEverySendingAddressWithItsProvenance(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: multiBrandHost()}
	c := newTestCache(clk, probe)

	block := c.block(true)
	if block == nil {
		t.Fatal("no mail_senders block: the discovery ran and the heartbeat would carry nothing")
	}

	payload, err := json.Marshal(api.HeartbeatRequest{MailSenders: block})
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}

	want := `"mail_senders":{"checked_at":"2026-12-12T09:00:00Z","addresses":[` +
		`{"ip":"2001:db8::25","provenance":"postfix_bind","confirmed":true},` +
		`{"ip":"203.0.113.7","provenance":"postfix_bind","confirmed":true},` +
		`{"ip":"203.0.113.9","provenance":"postfix_transport","confirmed":true,"transport":"smtp-brand/unix"},` +
		`{"ip":"198.51.100.4","provenance":"interface","confirmed":false,"device":"eth0"}` +
		`]}`

	if got := string(payload); !strings.Contains(got, want) {
		t.Errorf("heartbeat mail_senders block wrong\n want substring: %s\n got payload:    %s", want, got)
	}
}

// Most of the fleet is web servers, and every containerised agent is in this
// case too: the host's postconf is not ours to execute from inside our own
// mount namespace. internal/mailsender degrades to candidates only and returns
// no error, so the block must still arrive — and every address in it must say
// it is unconfirmed, because nothing here is evidence about mail.
func TestWithoutPostconfTheBlockIsCandidatesOnly(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: []mailsender.SendingAddress{
		{IP: "203.0.113.20", Provenance: mailsender.FromInterface, Device: "eth0"},
		{IP: "2001:db8::14", Provenance: mailsender.FromInterface, Device: "eth0"},
	}}
	c := newTestCache(clk, probe)

	// hasMailService: Dovecot is active, so this host handles mail even though
	// postconf told us nothing.
	block := c.block(true)
	if block == nil {
		t.Fatal("block omitted on a mail host with candidates: the panel loses the only addresses we have")
	}
	if len(block.Addresses) != 2 {
		t.Fatalf("addresses = %d, want 2", len(block.Addresses))
	}
	for _, a := range block.Addresses {
		if a.Confirmed {
			t.Errorf("%s reported as a confirmed sender with no postconf to confirm it", a.IP)
		}
		if a.Provenance != "interface" {
			t.Errorf("%s provenance = %q, want \"interface\"", a.IP, a.Provenance)
		}
	}
}

// postconf is a subprocess and the heartbeat is periodic. Asking once a minute
// would spend 120 process spawns an hour on a customer's mail server to
// re-confirm a fact that changes when somebody edits main.cf.
func TestASecondHeartbeatDoesNotAskTheHostAgain(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: multiBrandHost()}
	c := newTestCache(clk, probe)

	first := c.block(true)
	clk.advance(60 * time.Second) // the next heartbeat
	second := c.block(true)

	if got := probe.callCount(); got != 1 {
		t.Fatalf("host asked %d times across two heartbeats, want 1", got)
	}
	if first == nil || second == nil {
		t.Fatal("a cached answer stopped being reported")
	}
	if len(second.Addresses) != len(first.Addresses) || second.CheckedAt != first.CheckedAt {
		t.Errorf("second heartbeat's block differs from the first: %+v vs %+v", second, first)
	}
	if second.Stale {
		t.Error("an answer inside its refresh interval reported as stale")
	}
}

// An address provisioned for a new brand has to turn up without restarting the
// agent, which is the other half of the cache being correct.
func TestAfterTheIntervalANewAddressIsPickedUp(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: multiBrandHost()}
	c := newTestCache(clk, probe)

	c.block(true)

	probe.answer(append(multiBrandHost(), mailsender.SendingAddress{
		IP:         "203.0.113.11",
		Provenance: mailsender.FromPostfixTransport,
		Transport:  "smtp-second/unix",
	}), nil)

	clk.advance(mailSenderRefreshInterval + time.Second)
	block := c.block(true)

	if got := probe.callCount(); got != 2 {
		t.Fatalf("host asked %d times, want 2: the cache never expired", got)
	}
	if block == nil || len(block.Addresses) != 5 {
		t.Fatalf("block = %+v, want 5 addresses including the new transport", block)
	}
	var found bool
	for _, a := range block.Addresses {
		if a.IP == "203.0.113.11" {
			found = true
			if !a.Confirmed || a.Transport != "smtp-second/unix" {
				t.Errorf("new transport sender reported as %+v, want confirmed with its transport", a)
			}
		}
	}
	if !found {
		t.Error("the newly provisioned sending address never reached the heartbeat")
	}
	if block.CheckedAt != "2026-12-12T10:00:01Z" {
		t.Errorf("checked_at = %q, want the time of the refresh", block.CheckedAt)
	}
}

// A failed read must not blank the block. A block that disappears and returns
// on alternate heartbeats reads, at the panel, as a host whose sending
// addresses are appearing and disappearing — and a reputation card that
// flickers is worse than one an hour out of date that says so.
func TestAFailedReadKeepsThePreviousAnswerAndMarksItStale(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: multiBrandHost()}
	c := newTestCache(clk, probe)

	good := c.block(true)
	if good == nil {
		t.Fatal("no first answer to go stale")
	}

	probe.answer(nil, errors.New("mailsender: no sending address could be determined"))
	clk.advance(mailSenderRefreshInterval + time.Second)
	after := c.block(true)

	if after == nil {
		t.Fatal("the block vanished on a failed read; the panel reads that as the addresses being gone")
	}
	if len(after.Addresses) != len(good.Addresses) {
		t.Fatalf("addresses = %d after a failed read, want the previous %d", len(after.Addresses), len(good.Addresses))
	}
	if !after.Stale {
		t.Error("a previous answer reported as current after the re-read failed")
	}
	if after.CheckedAt != good.CheckedAt {
		t.Errorf("checked_at = %q, want the unchanged %q: nothing was checked", after.CheckedAt, good.CheckedAt)
	}

	// And a failure does not turn into a retry per heartbeat.
	clk.advance(60 * time.Second)
	c.block(true)
	if got := probe.callCount(); got != 2 {
		t.Errorf("host asked %d times, want 2: a failing host is being retried every heartbeat", got)
	}

	// Recovery clears the flag rather than leaving the block stale for ever.
	probe.answer(multiBrandHost(), nil)
	clk.advance(mailSenderRefreshInterval + time.Second)
	recovered := c.block(true)
	if recovered == nil || recovered.Stale {
		t.Errorf("block = %+v after a successful re-read, want a fresh answer", recovered)
	}
}

// Before the host has answered even once there is nothing to say, and saying
// it with an empty list would be a different claim: "we asked and this host
// has no sending address".
func TestAFirstReadThatFailsOmitsTheBlockEntirely(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{err: errors.New("mailsender: no sending address could be determined")}
	c := newTestCache(clk, probe)

	if block := c.block(true); block != nil {
		t.Fatalf("block = %+v before the host ever answered, want nil", block)
	}
	if got := probe.callCount(); got != 1 {
		t.Fatalf("host asked %d times, want 1", got)
	}
}

// "This mail host has no usable sending address" is a real reading and must
// not look like "not reported". The empty list is the difference, and it has
// to survive marshalling as a list rather than null.
func TestAMailHostWithNoUsableAddressSendsAnEmptyList(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: nil} // looked, found nothing, no error
	c := newTestCache(clk, probe)

	block := c.block(true)
	if block == nil {
		t.Fatal("block omitted on a mail host that answered with nothing: indistinguishable from an agent too old to report")
	}

	payload, err := json.Marshal(api.HeartbeatRequest{MailSenders: block})
	if err != nil {
		t.Fatalf("marshal heartbeat: %v", err)
	}
	if got := string(payload); !strings.Contains(got, `"addresses":[]`) {
		t.Errorf("an empty answer did not marshal as an empty list: %s", got)
	}
}

// A machine that runs no mail service has interface addresses like every
// machine does, and reporting them would invite a reputation lookup on
// addresses that have never sent a message. The panel already knows the host's
// own address from the heartbeat.
func TestAHostWithoutMailAndWithoutAConfirmedSenderOmitsTheBlock(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: []mailsender.SendingAddress{
		{IP: "203.0.113.30", Provenance: mailsender.FromInterface, Device: "eth0"},
	}}
	c := newTestCache(clk, probe)

	if block := c.block(false); block != nil {
		t.Errorf("block = %+v on a host with no mail service and only candidates, want nil", block)
	}
}

// The AND in that rule, and the reason it is an AND: a bind address is
// evidence about mail, the startup service detection is not. Postfix stopped
// at the moment the agent started, or running without the unit name we probe,
// still sends from what it binds.
func TestAConfirmedSenderIsReportedEvenWhenServiceDetectionSaidNo(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: []mailsender.SendingAddress{
		{IP: "203.0.113.7", Provenance: mailsender.FromPostfixBind},
		{IP: "203.0.113.30", Provenance: mailsender.FromInterface, Device: "eth0"},
	}}
	c := newTestCache(clk, probe)

	block := c.block(false)
	if block == nil {
		t.Fatal("block omitted although Postfix named a bind address: a confirmed sender was thrown away")
	}
	if len(block.Addresses) != 2 {
		t.Errorf("addresses = %d, want both the confirmed sender and the candidate beside it", len(block.Addresses))
	}
}

// A shared host can have a hundred addresses configured, and this block goes
// out once a minute. The cap must never be what loses a confirmed sender:
// those sort first, so it can only ever cut into the candidates — and when it
// bites, the block has to say the list is partial instead of presenting a
// subset as the whole answer.
func TestTheAddressCapCutsCandidatesAndNeverConfirmedSenders(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}

	host := []mailsender.SendingAddress{
		{IP: "203.0.113.7", Provenance: mailsender.FromPostfixBind},
		{IP: "203.0.113.9", Provenance: mailsender.FromPostfixTransport, Transport: "smtp-brand/unix"},
	}
	// A shared box whose every account has its own address.
	for i := 0; i < mailSenderMaxAddresses+20; i++ {
		host = append(host, mailsender.SendingAddress{
			IP:         "198.51.100." + string(rune('0'+i%10)),
			Provenance: mailsender.FromInterface,
			Device:     "eth0",
		})
	}

	c := newTestCache(clk, &probeStub{result: host})
	block := c.block(true)
	if block == nil {
		t.Fatal("block omitted on a host with many addresses")
	}

	if got := len(block.Addresses); got != mailSenderMaxAddresses {
		t.Errorf("addresses = %d, want the cap of %d", got, mailSenderMaxAddresses)
	}
	if !block.AddressesCapped {
		t.Error("a truncated list was reported as the whole answer")
	}
	confirmed := 0
	for _, a := range block.Addresses {
		if a.Confirmed {
			confirmed++
		}
	}
	if confirmed != 2 {
		t.Errorf("confirmed senders reported = %d, want both: the cap dropped evidence about mail", confirmed)
	}

	// And an uncapped host does not carry the flag.
	fresh := newTestCache(clk, &probeStub{result: multiBrandHost()}).block(true)
	if fresh.AddressesCapped {
		t.Error("a complete list reported as capped")
	}
}

// The heartbeat goroutine must never be the one running postconf. A host where
// the subprocess hangs would otherwise turn a reporting gap into a server that
// looks offline, which is the asymmetry the whole block is built around.
func TestTheHeartbeatNeverRunsTheProbeItself(t *testing.T) {
	clk := &testClock{t: time.Date(2026, 12, 12, 9, 0, 0, 0, time.UTC)}
	probe := &probeStub{result: multiBrandHost()}

	var queued []func()
	c := &senderCache{
		interval: mailSenderRefreshInterval,
		now:      clk.now,
		probe:    probe.run,
		// Nothing runs: this is the background refresh never getting round to
		// it, which is what a hanging postconf looks like from here.
		spawn: func(f func()) { queued = append(queued, f) },
	}

	if block := c.block(true); block != nil {
		t.Errorf("block = %+v before any refresh completed, want nil", block)
	}
	if probe.callCount() != 0 {
		t.Fatal("the probe ran on the heartbeat's own goroutine")
	}
	if len(queued) != 1 {
		t.Fatalf("background refreshes started = %d, want exactly 1", len(queued))
	}

	// A second heartbeat while the first refresh is still in flight must not
	// pile a second subprocess on top of it.
	clk.advance(60 * time.Second)
	c.block(true)
	if len(queued) != 1 {
		t.Errorf("background refreshes started = %d while one was in flight, want 1", len(queued))
	}

	// When it finally lands, the answer is reported.
	queued[0]()
	if block := c.block(true); block == nil || len(block.Addresses) != 4 {
		t.Errorf("block = %+v after the refresh completed, want the host's 4 addresses", block)
	}
}

// The production cache must be the one the heartbeat reads, with the real
// probe and a real background spawn behind it — a cache wired only in tests is
// the dead package again.
func TestTheProcessCacheIsWiredToTheRealDiscovery(t *testing.T) {
	if mailSenders == nil {
		t.Fatal("mailSenders is nil: the heartbeat has no cache to read")
	}
	if mailSenders.probe == nil || mailSenders.spawn == nil || mailSenders.now == nil {
		t.Fatal("mailSenders is missing its probe, spawn or clock")
	}
	if mailSenders.interval != mailSenderRefreshInterval {
		t.Errorf("interval = %s, want %s", mailSenders.interval, mailSenderRefreshInterval)
	}
}
