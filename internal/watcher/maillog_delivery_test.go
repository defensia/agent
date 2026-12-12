package watcher

import (
	"encoding/json"
	"fmt"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/defensia/agent/internal/mailwire"
)

// deliveryStream is a morning on a server that sends mail and also receives
// it, in the shapes Postfix writes. Every address is a documentation range
// (RFC 5737) or a .example name: this repository is public.
//
// It is deliberately mixed, because the arithmetic is only worth anything if
// the right lines reach the tally and the wrong ones do not:
//
//   - two sending addresses and two receiving hosts, so the rows have to be
//     keyed on both;
//   - a message that defers three times and then goes through, which must be
//     ONE delivery and not four (one line per delivery attempt is how a
//     customer's own line count turned 94 refused messages into 4,850);
//   - a message still deferring when the heartbeat fires;
//   - a hard bounce;
//   - a connection-level refusal, the shape that was 93% of one customer's
//     refusal volume;
//   - two LOCAL deliveries, which are inbound mail landing in a mailbox here
//     and say nothing about how the internet sees us;
//   - a deferral with relay=none, which has no receiver to attribute;
//   - an inbound SASL brute force, which must still reach the ban path and
//     must not appear in the tally.
var deliveryStream = []string{
	// Queue lines: the ONLY place Postfix names the envelope sender. Without
	// these every row below would report no sender at all.
	`Dec 11 09:00:01 mail01 postfix/qmgr[1180]: AAAA000001: from=<billing@sender.example>, size=4216, nrcpt=1 (queue active)`,
	`Dec 11 09:00:01 mail01 postfix/qmgr[1180]: AAAA000002: from=<billing@sender.example>, size=1024, nrcpt=1 (queue active)`,
	`Dec 11 09:00:02 mail01 postfix/qmgr[1180]: AAAA000003: from=<newsletter@sender.example>, size=9112, nrcpt=1 (queue active)`,
	`Dec 11 09:00:02 mail01 postfix/qmgr[1180]: AAAA000004: from=<newsletter@sender.example>, size=9112, nrcpt=1 (queue active)`,
	`Dec 11 09:00:03 mail01 postfix/qmgr[1180]: AAAA000005: from=<billing@sender.example>, size=2048, nrcpt=1 (queue active)`,

	// A plain success. Parsed nowhere before this change.
	`Dec 11 09:00:04 mail01 postfix/smtp[12993]: AAAA000001: to=<someone@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=1.4, delays=0.02/0/0.6/0.8, dsn=2.0.0, status=sent (250 2.0.0 OK 1765440004 a1si2 - gsmtp)`,

	// Three deferrals and then a delivery, all of one message.
	`Dec 11 09:00:05 mail01 postfix/smtp[12994]: AAAA000002: to=<other@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=2.0, dsn=4.3.0, status=deferred (host mx1.receiver.example[203.0.113.60] said: 451 4.3.0 Temporary server error (in reply to end of DATA command))`,
	`Dec 11 09:05:05 mail01 postfix/smtp[13001]: AAAA000002: to=<other@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=302.0, dsn=4.3.0, status=deferred (host mx1.receiver.example[203.0.113.60] said: 451 4.3.0 Temporary server error (in reply to end of DATA command))`,
	`Dec 11 09:10:05 mail01 postfix/smtp[13010]: AAAA000002: to=<other@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=602.0, dsn=4.3.0, status=deferred (host mx1.receiver.example[203.0.113.60] said: 451 4.3.0 Temporary server error (in reply to end of DATA command))`,
	`Dec 11 09:15:06 mail01 postfix/smtp[13020]: AAAA000002: to=<other@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=903.0, dsn=2.0.0, status=sent (250 2.0.0 OK 1765441506 b2si9 - gsmtp)`,

	// A hard bounce at the other receiver.
	`Dec 11 09:00:07 mail01 postfix/smtp[12995]: AAAA000003: to=<nobody@other.example>, relay=mx.other.example[198.51.100.20]:25, delay=0.9, dsn=5.1.1, status=bounced (host mx.other.example[198.51.100.20] said: 550 5.1.1 User unknown (in reply to RCPT TO command))`,

	// Still deferring when the heartbeat fires, twice over.
	`Dec 11 09:00:08 mail01 postfix/smtp[12996]: AAAA000004: to=<someone@other.example>, relay=mx.other.example[198.51.100.20]:25, delay=1.1, dsn=4.2.1, status=deferred (host mx.other.example[198.51.100.20] said: 450 4.2.1 Mailbox busy (in reply to RCPT TO command))`,
	`Dec 11 09:06:08 mail01 postfix/smtp[13005]: AAAA000004: to=<someone@other.example>, relay=mx.other.example[198.51.100.20]:25, delay=361.1, dsn=4.2.1, status=deferred (host mx.other.example[198.51.100.20] said: 450 4.2.1 Mailbox busy (in reply to RCPT TO command))`,

	// The connection-level refusal: the receiver declining to talk to this
	// server at all, which is the strongest reputation signal in the file.
	`Dec 11 09:00:09 mail01 postfix/smtp[12997]: AAAA000005: to=<someone@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=0.4, dsn=4.0.0, status=deferred (host mx1.receiver.example[203.0.113.60] refused to talk to me: 451-conn-401: IP [203.0.113.7] is listed on Cloudmark CSI Suspect - is 451 cu)`,

	// Local deliveries. Both are status=sent, and both are inbound mail being
	// written to a mailbox on this machine. On a server that also receives
	// mail these are most of the status=sent lines in the file, so counting
	// them would bury the outbound rate the tally exists to report.
	`Dec 11 09:00:10 mail01 postfix/lmtp[13100]: BBBB000001: to=<staff@sender.example>, relay=sender.example[/var/run/dovecot/lmtp], delay=0.08, dsn=2.0.0, status=sent (250 2.0.0 <staff@sender.example> dovecot: Ok)`,
	`Dec 11 09:00:11 mail01 postfix/local[13101]: BBBB000002: to=<root@mail01>, relay=local, delay=0.02, dsn=2.0.0, status=sent (delivered to mailbox)`,

	// Nothing answered: our own plumbing, and no receiver to attribute it to.
	`Dec 11 09:00:12 mail01 postfix/smtp[13102]: CCCC000001: to=<x@unreachable.example>, relay=none, delay=30, dsn=4.4.1, status=deferred (connect to unreachable.example[198.51.100.99]:25: Connection timed out)`,

	// An attacker, on the inbound half of the same file.
	`Dec 11 09:00:13 mail01 postfix/smtpd[13200]: warning: unknown[203.0.113.99]: SASL LOGIN authentication failed: UGFzc3dvcmQ6, sasl_username=sales@sender.example`,
}

// eventSink collects what the watcher emitted. onEvent is dispatched on its
// own goroutine, so everything it touches is shared with the test goroutine:
// guarded, or `go test -race` fails the suite.
type eventSink struct {
	mu    sync.Mutex
	types map[string]int
	total int
}

func newEventSink() *eventSink {
	return &eventSink{types: map[string]int{}}
}

func (s *eventSink) record(eventType string) {
	s.mu.Lock()
	defer s.mu.Unlock()

	s.types[eventType]++
	s.total++
}

func (s *eventSink) snapshot() (map[string]int, int) {
	s.mu.Lock()
	defer s.mu.Unlock()

	out := make(map[string]int, len(s.types))
	for k, v := range s.types {
		out[k] = v
	}

	return out, s.total
}

// waitForEvents blocks until at least n events have arrived, or gives up.
func (s *eventSink) waitForEvents(n int) {
	for i := 0; i < 200; i++ {
		if _, total := s.snapshot(); total >= n {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// TestDeliveryTallyArithmetic is the point of the whole change: not that a
// field exists, but that the number in it is right.
//
// requests_analyzed is the cautionary tale. It is a uint64 on the same
// heartbeat, added by someone, verified by nobody, and it has read 0 on all
// 80 agents in production ever since. A counter nobody checks is a dead
// field, so this test drives a real mixed log stream through the watcher and
// asserts the exact rows the heartbeat would carry.
func TestDeliveryTallyArithmetic(t *testing.T) {
	sink := newEventSink()
	w := testWatcher(func(ip, eventType, severity string, d map[string]string) {
		sink.record(eventType)
	})

	for _, line := range deliveryStream {
		w.processLine(line)
	}

	got := w.FlushDelivery()
	if got == nil {
		t.Fatal("FlushDelivery returned nil after a log full of deliveries")
	}

	// Rows come back heaviest first, so this order is part of the contract.
	want := []mailwire.Row{
		{
			ReceivingHost: "mx1.receiver.example",
			ReceivingIP:   "203.0.113.60",
			Sender:        "billing@sender.example",
			// AAAA000001 delivered, AAAA000002 delivered after three
			// deferrals, AAAA000005 deferred by the connection refusal.
			Sent:     2,
			Deferred: 1,
			Bounced:  0,
			// Six delivery lines for three messages: the gap between
			// attempts and messages is the retry pressure.
			Attempts: 6,
		},
		{
			ReceivingHost: "mx.other.example",
			ReceivingIP:   "198.51.100.20",
			Sender:        "newsletter@sender.example",
			// AAAA000003 bounced, AAAA000004 deferred twice: one message.
			Sent:     0,
			Deferred: 1,
			Bounced:  1,
			Attempts: 3,
		},
	}

	if len(got.Rows) != len(want) {
		t.Fatalf("rows = %d, want %d: %+v", len(got.Rows), len(want), got.Rows)
	}
	for i, wantRow := range want {
		if got.Rows[i] != wantRow {
			t.Errorf("row %d =\n  %+v\nwant\n  %+v", i, got.Rows[i], wantRow)
		}
	}
	if got.RowsCapped || got.MessagesCapped {
		t.Errorf("rows_capped=%v messages_capped=%v, want both false on a 5-message window", got.RowsCapped, got.MessagesCapped)
	}

	// The number the product needs and could not say before: 2 delivered out
	// of 5 messages this receiver estate had an opinion about. "8 refused" on
	// its own is an ordinary morning at 420 and an emergency at 11.
	var sent, deferred, bounced int
	for _, r := range got.Rows {
		sent += r.Sent
		deferred += r.Deferred
		bounced += r.Bounced
	}
	if sent != 2 || deferred != 2 || bounced != 1 {
		t.Errorf("totals: sent=%d deferred=%d bounced=%d, want 2/2/1", sent, deferred, bounced)
	}

	// THE constraint: a success must never become an event. One event per
	// delivered message is catastrophic volume — bot_crawl, at one event per
	// occurrence, is already 64% of the whole events table.
	//
	// Five events are expected from this stream and not one more. Four
	// refusals, which is the refusal dedup working exactly as it already did:
	// one per (receiving host, code, reason), so the three retries of
	// AAAA000002 and the second deferral of AAAA000004 are suppressed while
	// the temporary error, the user-unknown bounce, the busy mailbox and the
	// connection block all stay visible. Plus the inbound brute force. The
	// four successes in the stream contribute nothing.
	const wantEvents = 5
	sink.waitForEvents(wantEvents)
	types, total := sink.snapshot()
	if total != wantEvents {
		t.Errorf("events = %d (%v), want exactly %d — a delivered message must not produce one", total, types, wantEvents)
	}
	if types["mail_delivery_refused"] != 4 {
		t.Errorf("mail_delivery_refused = %d, want 4 (one per distinct receiver reason)", types["mail_delivery_refused"])
	}
	if types["mail_brute_force"] != 1 {
		t.Errorf("mail_brute_force = %d, want 1", types["mail_brute_force"])
	}
	for eventType := range types {
		if eventType != "mail_delivery_refused" && eventType != "mail_brute_force" {
			t.Errorf("unexpected event type %q — a delivery must not emit one", eventType)
		}
	}

	// The attacker still reaches the ban path, and never the tally.
	w.mu.Lock()
	attackerAttempts := len(w.attempts["203.0.113.99"])
	w.mu.Unlock()
	if attackerAttempts != 1 {
		t.Errorf("attempts for the attacking IP = %d, want 1 — the tally must not swallow the inbound half", attackerAttempts)
	}
	for _, r := range got.Rows {
		if strings.Contains(r.ReceivingHost, "203.0.113.99") || r.ReceivingIP == "203.0.113.99" {
			t.Errorf("an attacking IP appeared as a receiving host: %+v", r)
		}
	}
}

// A success must never touch the refusal machinery: not recordRefusal, not
// the dedup windows, not the ban path, not the whitelist. Keeping the two
// gates independent is what guarantees it, so this asserts the guarantee
// rather than the wiring.
func TestDeliverySuccessNeverEntersTheRefusalPath(t *testing.T) {
	const sentLine = `Dec 11 09:00:04 mail01 postfix/smtp[12993]: AAAA000001: to=<someone@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=1.4, dsn=2.0.0, status=sent (250 2.0.0 OK 1765440004 a1si2 - gsmtp)`

	if _, ok := observeMailRefusal(sentLine); ok {
		t.Error("status=sent was read as a receiver refusal")
	}
	if _, ok := observeMailLine(sentLine); ok {
		t.Error("status=sent matched an inbound attack pattern")
	}

	var banned []string
	var mu sync.Mutex
	w := testWatcher(func(ip, eventType, severity string, d map[string]string) {
		t.Errorf("a delivered message emitted an event: %s %v", eventType, d)
	})
	w.onBan = func(ip, reason string, count int) {
		mu.Lock()
		defer mu.Unlock()

		banned = append(banned, ip)
	}

	for i := 0; i < 50; i++ {
		w.processLine(sentLine)
	}

	w.mu.Lock()
	refusalWindows, attempts := len(w.refusals), len(w.attempts)
	w.mu.Unlock()

	if refusalWindows != 0 {
		t.Errorf("refusal dedup windows = %d, want 0", refusalWindows)
	}
	if attempts != 0 {
		t.Errorf("ban-threshold attempts = %d, want 0", attempts)
	}

	mu.Lock()
	defer mu.Unlock()
	if len(banned) != 0 {
		t.Errorf("banned %v on delivered mail", banned)
	}

	// Fifty lines for one message: one delivery, fifty attempts.
	got := w.FlushDelivery()
	if len(got.Rows) != 1 {
		t.Fatalf("rows = %+v, want 1", got.Rows)
	}
	if got.Rows[0].Sent != 1 || got.Rows[0].Attempts != 50 {
		t.Errorf("sent=%d attempts=%d, want 1 and 50", got.Rows[0].Sent, got.Rows[0].Attempts)
	}
}

// Flushing is what a periodic heartbeat does, and it has to leave the
// watcher clean: a count shipped twice is worse than one shipped late.
func TestDeliveryFlushResetsTheWindow(t *testing.T) {
	w := testWatcher(nil)
	for _, line := range deliveryStream {
		w.processLine(line)
	}

	first := w.FlushDelivery()
	if len(first.Rows) == 0 {
		t.Fatal("first flush reported nothing")
	}

	second := w.FlushDelivery()
	if second == nil {
		t.Fatal("second flush returned nil; a running mail watcher must report an empty window, not nothing")
	}
	if len(second.Rows) != 0 {
		t.Errorf("second flush rows = %+v, want none", second.Rows)
	}

	// An empty window is a real reading. It is what tells a quiet server apart
	// from an agent too old to report, and it is the thing requests_analyzed
	// cannot do: its 0 on all 80 production agents is unreadable.
	raw, err := json.Marshal(second)
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}
	if !strings.Contains(string(raw), `"rows":[]`) {
		t.Errorf("empty window marshalled as %s, want rows as an empty list, never null", raw)
	}

	// The sender table deliberately survives the flush: a message queued just
	// before one is delivered just after, and losing the correlation would
	// leave exactly that mail unattributed.
	line := `Dec 11 09:20:00 mail01 postfix/smtp[14000]: AAAA000001: to=<someone@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=1.0, dsn=2.0.0, status=sent (250 2.0.0 OK)`
	w.processLine(line)
	third := w.FlushDelivery()
	if len(third.Rows) != 1 {
		t.Fatalf("rows after the flush = %+v, want 1", third.Rows)
	}
	if third.Rows[0].Sender != "billing@sender.example" {
		t.Errorf("sender = %q after a flush, want it remembered from the queue line", third.Rows[0].Sender)
	}
}

// A heartbeat's window is measured, not assumed. A heartbeat that slips, or
// an agent that restarted mid-interval, produces a shorter window, and a rate
// computed against a 60 that never happened reads as a problem that is not
// there.
func TestDeliveryWindowIsMeasuredNotAssumed(t *testing.T) {
	w := testWatcher(nil)
	w.deliveryStart = time.Now().Add(-90 * time.Second)

	got := w.FlushDelivery()
	if got.WindowSeconds < 89 || got.WindowSeconds > 92 {
		t.Errorf("window_seconds = %d, want ~90", got.WindowSeconds)
	}
}

// The tally is fed from the watcher's own tailing goroutine while the
// heartbeat goroutine flushes it. An earlier change to this file shipped a
// data race in its own test, so this drives both at once under -race and
// proves no count is lost in the process: 400 single-line messages in, 400
// deliveries out across however many flushes happen to land.
func TestDeliveryTallyIsRaceFreeAndLosesNoCounts(t *testing.T) {
	w := testWatcher(nil)

	const writers, perWriter = 8, 50

	var wg sync.WaitGroup
	for g := 0; g < writers; g++ {
		wg.Add(1)
		go func(g int) {
			defer wg.Done()

			for i := 0; i < perWriter; i++ {
				qid := fmt.Sprintf("Q%03d%04d", g, i)
				w.processLine(fmt.Sprintf(`Dec 11 09:00:04 mail01 postfix/qmgr[1180]: %s: from=<billing@sender.example>, size=100, nrcpt=1 (queue active)`, qid))
				w.processLine(fmt.Sprintf(`Dec 11 09:00:04 mail01 postfix/smtp[12993]: %s: to=<someone@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=1.0, dsn=2.0.0, status=sent (250 2.0.0 OK)`, qid))
			}
		}(g)
	}

	var mu sync.Mutex
	sent, attempts := 0, 0
	addFlush := func(d *mailwire.Delivery) {
		mu.Lock()
		defer mu.Unlock()

		for _, r := range d.Rows {
			sent += r.Sent
			attempts += r.Attempts
		}
	}

	// The heartbeat goroutine, flushing while the writers are still writing.
	stop := make(chan struct{})
	stopped := make(chan struct{})
	go func() {
		defer close(stopped)

		for {
			select {
			case <-stop:
				return
			default:
			}
			addFlush(w.FlushDelivery())
			time.Sleep(time.Millisecond)
		}
	}()

	wg.Wait()
	close(stop)
	<-stopped
	// One last flush for whatever landed after the final concurrent one.
	addFlush(w.FlushDelivery())

	mu.Lock()
	gotSent, gotAttempts := sent, attempts
	mu.Unlock()

	if want := writers * perWriter; gotSent != want {
		t.Errorf("deliveries summed across flushes = %d, want %d — a concurrent flush lost counts", gotSent, want)
	}
	if want := writers * perWriter; gotAttempts != want {
		t.Errorf("attempts summed across flushes = %d, want %d", gotAttempts, want)
	}
}

// Memory is bounded on a server talking to thousands of receivers, the same
// reason mailRefusalMaxKeys exists. Past the cap the reading admits it is
// partial rather than growing without limit.
func TestDeliveryTallyIsBounded(t *testing.T) {
	w := testWatcher(nil)

	for i := 0; i < mailDeliveryMaxRows+40; i++ {
		w.processLine(fmt.Sprintf(`Dec 11 09:00:04 mail01 postfix/smtp[12993]: Q%06d: to=<someone@receiver.example>, relay=mx%d.receiver.example[203.0.113.60]:25, delay=1.0, dsn=2.0.0, status=sent (250 2.0.0 OK)`, i, i))
	}

	got := w.FlushDelivery()
	if len(got.Rows) != mailDeliveryMaxRows {
		t.Errorf("rows = %d, want the cap of %d", len(got.Rows), mailDeliveryMaxRows)
	}
	if !got.RowsCapped {
		t.Error("rows_capped = false after overflowing the table — a partial reading must say it is partial")
	}
}

// The distinct-message table has its own bound, for the same reason. Past it
// the message counts are floors and the flag says so, rather than being
// inflated back into a line count or silently dropping the mail.
func TestDeliveryMessageTableIsBounded(t *testing.T) {
	w := testWatcher(nil)

	const extra = 60
	for i := 0; i < mailDeliveryMaxMessages+extra; i++ {
		w.processLine(fmt.Sprintf(`Dec 11 09:00:04 mail01 postfix/smtp[12993]: Q%08d: to=<someone@receiver.example>, relay=mx1.receiver.example[203.0.113.60]:25, delay=1.0, dsn=2.0.0, status=sent (250 2.0.0 OK)`, i))
	}

	got := w.FlushDelivery()
	if len(got.Rows) != 1 {
		t.Fatalf("rows = %d, want 1 (one receiver, one unknown sender)", len(got.Rows))
	}
	if !got.MessagesCapped {
		t.Error("messages_capped = false after overflowing the message table")
	}
	if got.Rows[0].Sent != mailDeliveryMaxMessages {
		t.Errorf("sent = %d, want the floor of %d", got.Rows[0].Sent, mailDeliveryMaxMessages)
	}
	// The lines past the cap are still real deliveries and still counted as
	// attempts: what is lost is only the ability to say how many distinct
	// messages they were.
	if want := mailDeliveryMaxMessages + extra; got.Rows[0].Attempts != want {
		t.Errorf("attempts = %d, want %d", got.Rows[0].Attempts, want)
	}
}

// The first two rows this tally ever produced in production were both
// 127.0.0.1 — one from root@, one a newsletter bounce — a local filter chain
// handling mail that ARRIVED here. relay=local, relay=virtual and a unix
// socket path were already excluded because they do not parse as an IP; a
// loopback address does, and walked through.
func TestLoopbackDeliveryIsNotOutbound(t *testing.T) {
	cases := map[string]struct {
		relay string
		want  bool
	}{
		"loopback v4":        {"localhost[127.0.0.1]:10024", false},
		"loopback v6":        {"localhost[::1]:10024", false},
		"link-local":         {"odd[169.254.1.1]:25", false},
		"unspecified":        {"nowhere[0.0.0.0]:25", false},
		"a real receiver":    {"mx.recv.example[203.0.113.9]:25", true},
		"private smarthost":  {"smart.internal[10.0.0.25]:25", true},
		"private v6 relay":   {"smart.internal[fd00::25]:25", true},
		"unix socket (lmtp)": {"host[/var/run/dovecot/lmtp]", false},
	}

	for name, c := range cases {
		line := `2026-12-12T09:00:00.000000+00:00 mail postfix/smtp[1]: ABCDEF123456: ` +
			`to=<x@remote.example>, relay=` + c.relay + `, delay=0.1, dsn=2.0.0, status=sent (ok)`
		_, ok := observeMailDelivery(line)
		if ok != c.want {
			t.Errorf("%s: counted=%v, want %v", name, ok, c.want)
		}
	}
}
