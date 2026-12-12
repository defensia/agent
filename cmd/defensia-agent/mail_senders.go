package main

import (
	"context"
	"log"
	"sync"
	"time"

	"github.com/defensia/agent/internal/mailsender"
	"github.com/defensia/agent/internal/mailwire"
)

// This file is the ONLY place the sending-address discovery's runtime
// behaviour lives (the convention csf_runtime.go established): main.go carries
// the single call site that puts the block on the heartbeat.
//
// internal/mailsender answers "which addresses does this host send mail from",
// read-only, keeping candidates (the host's own interfaces) apart from
// confirmed senders (what Postfix resolves). This file decides how often to
// ask and what the heartbeat says between answers.

const (
	// mailSenderRefreshInterval is how long an answer is reused before the
	// host is asked again.
	//
	// One hour, because of what the reading costs and what it measures.
	// `postconf -n` and `postconf -M` are two subprocesses, the heartbeat
	// fires 60 times an hour, and the answer is a description of a
	// configuration: it changes when an operator edits main.cf or master.cf,
	// or provisions an address on an interface. Re-reading it per heartbeat
	// would spend 120 process spawns an hour on a customer's mail server to
	// re-confirm a fact that changes a few times a year.
	//
	// An hour is also well inside the latency that matters. The thing that
	// happens after a new sending address appears is somebody asking how
	// receivers see it, and nobody asks within the hour — whereas a day-long
	// interval would mean a freshly provisioned brand sends mail with no
	// reputation card at all for most of its first day.
	mailSenderRefreshInterval = time.Hour

	// mailSenderProbeTimeout bounds one whole refresh, over and above the
	// per-command timeout internal/mailsender already applies. It is a
	// backstop, not the primary limit: a preflight on one customer's host was
	// killed by the host itself after 3-7 seconds, so a subprocess here can
	// die, hang, or leave a child holding stdout open, and none of those may
	// leave a goroutine inside the agent waiting for ever.
	mailSenderProbeTimeout = 30 * time.Second

	// mailSenderMaxAddresses caps how many addresses one block reports.
	//
	// This block goes out on every heartbeat, 60 times an hour, and a shared
	// host can have a hundred addresses configured — one customer runs 63
	// accounts across 90 domains on a single box. Sixty-four entries is about
	// 4.5 KB of JSON; everything above that is candidates, because confirmed
	// senders sort first and a host has a handful of those, not sixty.
	//
	// So the cap is on payload and not on meaning: it can never drop a
	// confirmed sender, and when it bites the block says so rather than
	// quietly presenting a subset as the whole answer.
	mailSenderMaxAddresses = 64
)

// mailSenders is the process-wide cache the heartbeat reads.
var mailSenders = newSenderCache()

// mailSendersHeartbeatBlock returns the mail_senders block for this heartbeat,
// or nil to omit it.
//
// It NEVER runs a subprocess on the calling goroutine. A refresh that has come
// due is started in the background and this heartbeat carries whatever answer
// is already cached — including none, on the first heartbeat of the process.
// A heartbeat that waited on postconf would, on a host where postconf hangs,
// turn a reporting gap into a server that looks offline; the whole point of
// this block is reporting, and reporting must never cost the heartbeat.
//
// hasMailService is the agent's own startup detection (Postfix or Dovecot
// active, or a mail log present). It gates the candidates-only case: see
// block.
func mailSendersHeartbeatBlock(hasMailService bool) *mailwire.Senders {
	return mailSenders.block(hasMailService)
}

// senderCache holds the last answer from the host and decides when to ask
// again. Every external dependency is a field so the tests need neither
// Postfix, nor a particular host network, nor a real clock.
type senderCache struct {
	interval time.Duration
	now      func() time.Time
	probe    func(context.Context) ([]mailsender.SendingAddress, error)

	// spawn runs a refresh away from the caller. Production starts a
	// goroutine; a test runs it inline, so a refresh is finished (or pointedly
	// not started) by the time the assertions run.
	spawn func(func())

	mu sync.Mutex
	// answered is false until the host has answered successfully even once.
	// Until then the block is omitted entirely rather than sent empty: an
	// empty addresses list claims we asked and found nothing, and we have not
	// asked.
	answered   bool
	addrs      []mailsender.SendingAddress
	checkedAt  time.Time
	stale      bool
	due        time.Time
	refreshing bool
}

func newSenderCache() *senderCache {
	return &senderCache{
		interval: mailSenderRefreshInterval,
		now:      time.Now,
		probe:    mailsender.Addresses,
		spawn:    func(f func()) { go f() },
	}
}

// block starts a refresh if one is due, then renders whatever answer is
// cached.
//
// The block is omitted — nil, no key at all — in two cases, and sent in every
// other:
//
//   - The host has never answered. Nothing to say yet.
//   - The host runs no mail service AND Postfix confirms no sender, so the
//     only content would be the addresses configured on a machine that does
//     not send mail. Those are candidates for mail that never leaves, the
//     panel already knows the host's address from the heartbeat itself, and
//     every one of them would be an invitation to look up the reputation of
//     something that has never sent a message. Note the AND: a host whose
//     Postfix binds an address explicitly gets its block whatever the startup
//     service detection concluded, because a bind is evidence about mail and
//     the detection is not.
func (c *senderCache) block(hasMailService bool) *mailwire.Senders {
	c.kickIfDue()

	c.mu.Lock()
	defer c.mu.Unlock()

	if !c.answered {
		return nil
	}
	if !hasMailService && !anyConfirmedSender(c.addrs) {
		return nil
	}

	// Order is internal/mailsender's: confirmed senders first, then
	// candidates, each group by address. Preserved rather than re-sorted, so
	// the strongest evidence is first in the payload, two heartbeats of an
	// unchanged host produce byte-identical blocks, and the cap below can only
	// ever cut into the candidates.
	addrs := c.addrs
	capped := len(addrs) > mailSenderMaxAddresses
	if capped {
		addrs = addrs[:mailSenderMaxAddresses]
	}

	out := &mailwire.Senders{
		CheckedAt:       c.checkedAt.UTC().Format(time.RFC3339),
		Stale:           c.stale,
		AddressesCapped: capped,
		Addresses:       make([]mailwire.SenderAddress, 0, len(addrs)),
	}
	for _, a := range addrs {
		out.Addresses = append(out.Addresses, mailwire.SenderAddress{
			IP:         a.IP,
			Provenance: string(a.Provenance),
			Confirmed:  a.Confirmed(),
			Device:     a.Device,
			Transport:  a.Transport,
		})
	}

	return out
}

// kickIfDue starts at most one background refresh, and only when the cached
// answer has aged past the interval.
func (c *senderCache) kickIfDue() {
	c.mu.Lock()
	start := !c.refreshing && !c.now().Before(c.due)
	if start {
		c.refreshing = true
	}
	c.mu.Unlock()

	// Outside the lock: refresh takes it, and a test's inline spawn would
	// otherwise deadlock on the mutex this goroutine still holds.
	if start {
		c.spawn(c.refresh)
	}
}

// refresh asks the host once and stores the result.
//
// A failed read keeps the previous answer and marks it stale. It does NOT drop
// it: a block that disappears and comes back on alternate heartbeats reads, at
// the panel, as a host whose sending addresses are appearing and disappearing,
// and a reputation card that flickers is worse than one an hour out of date
// that says so.
func (c *senderCache) refresh() {
	ctx, cancel := context.WithTimeout(context.Background(), mailSenderProbeTimeout)
	defer cancel()

	addrs, err := c.probe(ctx)

	c.mu.Lock()
	defer c.mu.Unlock()

	c.refreshing = false
	// The deadline advances whether or not the read worked. A host whose
	// postconf is missing, broken or slow must not be asked again on the very
	// next heartbeat: retrying a failure every minute is how a reporting
	// feature becomes a load problem on somebody's mail server.
	c.due = c.now().Add(c.interval)

	if err != nil {
		log.Printf("[mailsender] could not read this host's sending addresses: %v", err)
		// Only "stale" if there is a previous answer to be stale. With none,
		// the block stays absent — there is nothing to label.
		c.stale = c.answered

		return
	}

	c.answered = true
	c.addrs = addrs
	c.checkedAt = c.now()
	c.stale = false
}

// anyConfirmedSender reports whether Postfix's own configuration named at
// least one of these addresses, as opposed to all of them coming off the
// host's interfaces.
func anyConfirmedSender(addrs []mailsender.SendingAddress) bool {
	for _, a := range addrs {
		if a.Confirmed() {
			return true
		}
	}

	return false
}
