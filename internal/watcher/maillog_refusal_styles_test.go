package watcher

import (
	"fmt"
	"sync"
	"testing"
	"time"
)

// receiverStyles are real refusal answers contributed from a production mail
// log, spanning several receiver families. Addresses and domains are
// documentation ranges; the VALUE here is the shape, which is what the parser
// has to survive:
//
//   - an enhanced code joined to the reply code by a hyphen, not a space
//   - a bracketed vendor tag before the text
//   - an IP the receiver quotes back at us inside its own message
//   - Postfix's own "(in reply to ...)" trailer, which is not the receiver
//     speaking and must not end up in the stored reason
//   - one receiver family answering the SAME code for different policies,
//     where the only thing distinguishing them is the text
var receiverStyles = []struct {
	name, answer, wantCode, wantStatus string
}{
	{"temporary policy", `451 4.7.1 Policy-DT41 Not now - sorry - try later. (in reply to end of DATA)`, "451", "deferred"},
	{"content policy", `550 5.7.1 Policy-DT510: Rejected content policy violation (in reply to end of DATA)`, "550", "bounced"},
	{"generic policy", `550 5.7.1 Policy-DT54 Message permanently rejected - Policy violation`, "550", "bounced"},
	{"spf policy", `550 5.7.1 Policy-DT57 Rejected - SPF policy`, "550", "bounced"},
	{"vendor tag and volume", `421 4.7.0 [TSS04] Messages from [198.51.100.9] temporarily deferred due to unexpected volume`, "421", "deferred"},
	{"hyphenated enhanced code", `550-5.7.26 Your email has been blocked because the sender is unauthenticated`, "550", "bounced"},
	{"unauthenticated sender", `550 5.7.9 This mail has been blocked because the sender is unauthenticated`, "550", "bounced"},
}

func styleLine(host, status, answer string) string {
	return fmt.Sprintf(
		`Dec  9 19:30:01 mail01 postfix/smtp[12993]: A1B2C3: to=<x@recv.example>, relay=%s[198.51.100.10]:25, delay=1.2, dsn=5.7.1, status=%s (host %s[198.51.100.10] said: %s)`,
		host, status, host, answer)
}

func TestRefusalReadsEveryReceiverStyle(t *testing.T) {
	for _, c := range receiverStyles {
		r, ok := observeMailRefusal(styleLine("mx.recv.example", c.wantStatus, c.answer))
		if !ok {
			t.Errorf("%s: not recognised at all", c.name)

			continue
		}
		if r.Code != c.wantCode || r.Status != c.wantStatus {
			t.Errorf("%s: code/status = %s/%s, want %s/%s", c.name, r.Code, r.Status, c.wantCode, c.wantStatus)
		}
		// Postfix's trailer is not the receiver's words.
		if got := r.details(1, 1, false)["refusal"]; len(got) == 0 || contains(got, "in reply to") {
			t.Errorf("%s: stored reason = %q, want the receiver's words without Postfix's trailer", c.name, got)
		}
	}
}

func contains(s, sub string) bool {
	for i := 0; i+len(sub) <= len(s); i++ {
		if s[i:i+len(sub)] == sub {
			return true
		}
	}

	return false
}

// TestRefusalKeepsDistinctReasonsFromOneHost is the regression for a bug the
// real lines above exposed: keyed on (host, code) alone, a receiver family
// answering 550 three times for three different policies produced ONE event
// and hid the other two — including the SPF failure, the only one of the three
// the sender can actually act on.
func TestRefusalKeepsDistinctReasonsFromOneHost(t *testing.T) {
	// onEvent runs on its own goroutine, so this slice needs its own lock —
	// w.mu does not cover it.
	var mu sync.Mutex
	var reported []string
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		reported = append(reported, d["refusal"])
		mu.Unlock()
	}}

	for _, c := range receiverStyles[1:4] { // the three 550s, same host
		w.processLine(styleLine("mx.recv.example", "bounced", c.answer))
	}
	time.Sleep(120 * time.Millisecond)

	mu.Lock()
	got := append([]string(nil), reported...)
	mu.Unlock()

	if len(got) != 3 {
		t.Fatalf("reported %d of 3 distinct reasons from one host: %v", len(got), got)
	}
}

// A genuine retry storm — the same refusal over and over — must still collapse,
// which is the whole reason the window exists.
func TestRefusalStillCollapsesIdenticalRetries(t *testing.T) {
	var mu sync.Mutex
	var n int
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		n++
		mu.Unlock()
	}}

	line := styleLine("mx.recv.example", "bounced", receiverStyles[3].answer)
	for i := 0; i < 30; i++ {
		w.processLine(line)
	}
	time.Sleep(120 * time.Millisecond)

	mu.Lock()
	got := n
	mu.Unlock()
	if got != 1 {
		t.Errorf("reported %d times for 30 identical retries, want 1", got)
	}
}

// The key must not grow a new entry per message when the receiver quotes a
// varying token back at us.
func TestRefusalReasonKeyIgnoresVolatileTokens(t *testing.T) {
	a := mailRefusal{Said: `421 4.7.0 [TSS04] Messages from [198.51.100.9] deferred, queue 4F2A9C1B8E77`}
	b := mailRefusal{Said: `421 4.7.0 [TSS04] Messages from [203.0.113.44] deferred, queue 9A11BB7C3D02`}
	if a.reasonKey() != b.reasonKey() {
		t.Errorf("same refusal with a different IP and queue id produced different keys:\n  %q\n  %q", a.reasonKey(), b.reasonKey())
	}

	c := mailRefusal{Said: `550 5.7.1 Policy-DT54 Message permanently rejected - Policy violation`}
	d := mailRefusal{Said: `550 5.7.1 Policy-DT57 Rejected - SPF policy`}
	if c.reasonKey() == d.reasonKey() {
		t.Errorf("two different policies collapsed to one key: %q", c.reasonKey())
	}
}

// The real shape of the refusal that produced a wrong diagnosis: a FORWARDED
// message, whose envelope SRS had rewritten, bounced by Gmail. Read as if we
// had composed it, "SPF ... did not pass" looks like a broken SPF record; read
// with orig_to present it is plainly a forward being blamed for someone else's
// message. The customer had to go and disprove the diagnosis, which is the
// cost of an event that cannot tell those two cases apart.
const forwardedRefusalLine = `Dec 10 00:22:31 mail01 postfix/smtp[12993]: 4F2A9C1B8E77: to=<someone@gmail.com>, orig_to=<SRS0=abcd=7N=gmail.com=someone@relay.example>, relay=gmail-smtp-in.l.example[198.51.100.27]:25, delay=2.1, dsn=5.7.26, status=bounced (host gmail-smtp-in.l.example[198.51.100.27] said: 550-5.7.26 Your email has been blocked because the sender is unauthenticated. 550-5.7.26 SPF [] with ip: [203.0.113.7] = did not pass (in reply to end of DATA))`

func TestRefusalCapturesQueueIdAndForwarding(t *testing.T) {
	r, ok := observeMailRefusal(forwardedRefusalLine)
	if !ok {
		t.Fatal("forwarded refusal not recognised")
	}

	d := r.details(1, 1, false)

	if d["queue_id"] != "4F2A9C1B8E77" {
		t.Errorf("queue_id = %q, want the Postfix queue id — without it the operator cannot find this message", d["queue_id"])
	}
	if d["forwarded"] != "true" {
		t.Errorf("forwarded = %q, want true: orig_to is present", d["forwarded"])
	}
	if d["srs"] != "true" {
		t.Errorf("srs = %q, want true: the forwarded address carries an SRS rewrite", d["srs"])
	}
	if d["orig_to_domain"] != "relay.example" {
		t.Errorf("orig_to_domain = %q, want the domain only", d["orig_to_domain"])
	}
}

// We store the domain and never the mailbox: the queue id is what makes the
// message findable, and the operator already has the local part in their own
// log. Keeping recipient addresses here would add customer data for nothing.
func TestRefusalNeverStoresTheForwardedMailbox(t *testing.T) {
	d, _ := observeMailRefusal(forwardedRefusalLine)
	payload := d.details(1, 1, false)

	for k, v := range payload {
		if contains(v, "SRS0=abcd") || contains(v, "=someone@relay.example") {
			t.Errorf("details[%q] leaks the forwarded mailbox: %q", k, v)
		}
	}
	if payload["orig_to_domain"] == "" {
		t.Error("the domain should still be there — it is the part that is useful and not personal")
	}
}

// A message we sent ourselves has no orig_to, and must not be labelled a
// forward.
func TestRefusalDoesNotInventForwarding(t *testing.T) {
	r, ok := observeMailRefusal(styleLine("mx.recv.example", "bounced", receiverStyles[3].answer))
	if !ok {
		t.Fatal("not recognised")
	}

	d := r.details(1, 1, false)
	if _, ok := d["forwarded"]; ok {
		t.Error("a message with no orig_to was labelled forwarded")
	}
	if d["queue_id"] != "A1B2C3" {
		t.Errorf("queue_id = %q, want A1B2C3 from the fixture", d["queue_id"])
	}
}

// A DSN travelling back up a forward chain: the SRS address is the RECIPIENT,
// there is no orig_to, and looking only at orig_to missed it — the bounce was
// reported as ordinary mail of ours. This is the exact question the customer
// who found the original misreading asked next, and the answer was no until
// this test existed.
const dsnToSRSReturnPathLine = `Dec 10 00:22:31 mail01 postfix/smtp[999]: E9692104CDF: to=<SRS0=abcd=7N=gmail.com=someone@relay.example>, relay=gmail-smtp-in.l.example[198.51.100.27]:25, dsn=5.7.26, status=bounced (host gmail-smtp-in.l.example[198.51.100.27] said: 550-5.7.26 SPF [] with ip: [203.0.113.7] = did not pass)`

func TestRefusalFlagsASRSBounceNotJustAForward(t *testing.T) {
	r, ok := observeMailRefusal(dsnToSRSReturnPathLine)
	if !ok {
		t.Fatal("DSN to an SRS return path not recognised")
	}

	d := r.details(1, 1, false)

	if d["srs"] != "true" {
		t.Error("srs not set: an SRS address in to= means this is a bounce heading back up a forward chain")
	}
	if d["srs_side"] != "recipient" {
		t.Errorf("srs_side = %q, want recipient — the bounce and the forward need different actions", d["srs_side"])
	}
	if d["forwarded"] == "true" {
		t.Error("forwarded must stay false here: this message is a DSN about a forward, not a forward")
	}
	if d["queue_id"] != "E9692104CDF" {
		t.Errorf("queue_id = %q, want the id so the operator can find the bounce", d["queue_id"])
	}
}

// And the forward itself keeps saying forwarded, with the side named.
func TestRefusalDistinguishesTheForwardFromItsBounce(t *testing.T) {
	r, _ := observeMailRefusal(forwardedRefusalLine)
	d := r.details(1, 1, false)

	if d["forwarded"] != "true" || d["srs"] != "true" || d["srs_side"] != "orig_to" {
		t.Errorf("forward: forwarded=%q srs=%q srs_side=%q, want true/true/orig_to", d["forwarded"], d["srs"], d["srs_side"])
	}
}

// The SRS address encodes the original sender, so it is somebody's mailbox and
// must never reach the payload on either side.
func TestRefusalNeverStoresAnSRSAddress(t *testing.T) {
	for _, line := range []string{dsnToSRSReturnPathLine, forwardedRefusalLine} {
		r, _ := observeMailRefusal(line)
		for k, v := range r.details(1, 1, false) {
			if contains(v, "SRS0=") {
				t.Errorf("details[%q] leaks an SRS address: %q", k, v)
			}
		}
	}
}
