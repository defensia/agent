package watcher

import (
	"strings"
	"sync"
	"testing"
	"time"
)

// csiRefusalLine is a real refusal, with every address and hostname replaced
// by a documentation range (RFC 5737) or a .example name: this repository is
// public and the original named a customer's server. The SHAPE is what the
// parser has to survive — the field order, the doubled host, the bracketed
// address inside the receiver's own message, the trailing "(in reply to ...)".
//
// It exposed the gap: every blocklist we query answered "clean" while this
// receiver was turning the mail away, because the list doing it (Cloudmark
// CSI) publishes no zone to query.
const csiRefusalLine = `Dec  4 13:22:01 mail01 postfix/smtp[12993]: A1B2C3D4E5: to=<someone@consumer-isp.example>, relay=mx-20.eu-west.mailhost.example[198.51.100.20]:25, delay=1.4, delays=0.02/0/1.3/0, dsn=4.0.0, status=deferred (host mx-20.eu-west.mailhost.example[198.51.100.20] said: 451-conn-401: IP [203.0.113.7] is listed on Cloudmark CSI Suspect (in reply to RCPT TO command))`

func TestObserveMailRefusalReadsTheRealLine(t *testing.T) {
	r, ok := observeMailRefusal(csiRefusalLine)
	if !ok {
		t.Fatal("the refusal that started this was not recognised")
	}

	for _, c := range []struct{ got, want, field string }{
		{r.Host, "mx-20.eu-west.mailhost.example", "Host"},
		{r.HostIP, "198.51.100.20", "HostIP"},
		{r.Code, "451", "Code"},
		{r.DSN, "4.0.0", "DSN"},
		{r.Status, "deferred", "Status"},
		{r.Rcpt, "consumer-isp.example", "Rcpt"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.field, c.got, c.want)
		}
	}
	if want := "451-conn-401: IP [203.0.113.7] is listed on Cloudmark CSI Suspect"; r.Said != want {
		t.Errorf("Said = %q, want %q", r.Said, want)
	}
}

// A refusal must never be read as an attack. The receiver's message contains
// an IP in brackets — ours — and the inbound patterns are full of brackets.
func TestRefusalIsNotTreatedAsAnAttacker(t *testing.T) {
	if _, ok := observeMailLine(csiRefusalLine); ok {
		t.Error("an outbound refusal matched an inbound attack pattern")
	}

	var banned []string
	w := &MailWatcher{onBan: func(ip, reason string, count int) { banned = append(banned, ip) }}

	events := make(chan map[string]string, 4)
	w.onEvent = func(ip, typ, sev string, d map[string]string) {
		if ip != "" {
			t.Errorf("source_ip = %q on an outbound refusal, want empty", ip)
		}
		if typ != "mail_delivery_refused" || sev != "info" {
			t.Errorf("event = %s/%s, want mail_delivery_refused/info", typ, sev)
		}
		events <- d
	}

	w.processLine(csiRefusalLine)

	select {
	case d := <-events:
		if d["direction"] != "outbound" || d["receiving_host"] != "mx-20.eu-west.mailhost.example" || d["smtp_code"] != "451" {
			t.Errorf("details = %v", d)
		}
		if d["occurrences"] != "1" {
			t.Errorf("occurrences = %q, want 1", d["occurrences"])
		}
	case <-time.After(2 * time.Second):
		t.Fatal("no event emitted for the refusal")
	}

	if len(banned) != 0 {
		t.Errorf("banned %v on an outbound refusal — nothing may ever be banned here", banned)
	}
	if len(w.attempts) != 0 {
		t.Errorf("attempts = %v, want untouched by a refusal", w.attempts)
	}
}

// A deferral with no answer from the far side is our own plumbing (DNS,
// timeout), not a reputation reading, and must not be reported as one.
func TestRefusalIgnoresDeferralsWithNoRemoteAnswer(t *testing.T) {
	line := `Dec  4 13:30:02 h postfix/smtp[1]: AAA: to=<x@example.com>, relay=none, delay=30, dsn=4.4.1, status=deferred (connect to example.com[1.2.3.4]:25: Connection timed out)`
	if _, ok := observeMailRefusal(line); ok {
		t.Error("a connection timeout was reported as a receiver refusal")
	}
}

// A hard rejection is the same signal as a deferral, one step worse.
func TestRefusalReadsHardBounces(t *testing.T) {
	line := `Dec  4 13:31:02 h postfix/smtp[1]: BBB: to=<x@bigmail.example>, relay=mx.bigmail.example[198.51.100.44]:25, dsn=5.7.1, status=bounced (host mx.bigmail.example[198.51.100.44] said: 554 5.7.1 Your IP has a poor reputation (in reply to MAIL FROM command))`
	r, ok := observeMailRefusal(line)
	if !ok {
		t.Fatal("hard bounce not recognised")
	}
	if r.Status != "bounced" || r.Code != "554" || r.Rcpt != "bigmail.example" {
		t.Errorf("got %+v", r)
	}
}

// The dedup window is what keeps a retry storm from becoming thousands of
// rows, and `occurrences` is what keeps the storm's size from being lost.
func TestRefusalDedupCountsTheStorm(t *testing.T) {
	// onEvent is dispatched on its own goroutine, so the slice it appends to
	// is shared with this one: guarded, or `go test -race` fails the suite.
	var mu sync.Mutex
	var counts []string
	read := func() []string {
		mu.Lock()
		defer mu.Unlock()

		return append([]string(nil), counts...)
	}
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		counts = append(counts, d["occurrences"])
		mu.Unlock()
	}}

	w.processLine(csiRefusalLine) // first: reported immediately
	for i := 0; i < 40; i++ {
		w.processLine(csiRefusalLine) // suppressed, but counted
	}

	time.Sleep(50 * time.Millisecond) // the emit is a goroutine
	if got := read(); len(got) != 1 || got[0] != "1" {
		t.Fatalf("reports = %v, want exactly one report of 1", got)
	}

	// Age the window out: the next refusal reports everything since.
	w.mu.Lock()
	for _, win := range w.refusals {
		win.first = time.Now().Add(-2 * mailRefusalDedupWindow)
	}
	w.mu.Unlock()

	w.processLine(csiRefusalLine)
	time.Sleep(50 * time.Millisecond)

	got := read()
	if len(got) != 2 {
		t.Fatalf("reports = %v, want a second report once the window aged out", got)
	}
	if got[1] != "41" {
		t.Errorf("occurrences = %q, want 41 (40 suppressed + this one)", got[1])
	}
}

// Remote text lands in our database, so it is capped.
func TestRefusalCapsTheRemoteText(t *testing.T) {
	long := make([]byte, 0, 600)
	for i := 0; i < 600; i++ {
		long = append(long, 'x')
	}
	r := mailRefusal{Host: "h", Code: "451", Said: string(long)}
	if got := len(r.details(1, 1, false)["refusal"]); got != mailSaidMaxLen {
		t.Errorf("refusal length = %d, want %d", got, mailSaidMaxLen)
	}
}

// A customer counting refusals by log line reported 4,850 where there were 94
// distinct messages, and corrected himself before we could. Postfix writes a
// line per delivery attempt, so the line count is a retry count: the number a
// human should act on is how many messages were refused. Both are reported,
// and this proves they differ.
func TestRefusalSeparatesRetriesFromMessages(t *testing.T) {
	var mu sync.Mutex
	var reports []map[string]string
	read := func() []map[string]string {
		mu.Lock()
		defer mu.Unlock()

		return append([]map[string]string(nil), reports...)
	}
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		reports = append(reports, d)
		mu.Unlock()
	}}

	// One message, refused over and over: what a deferral queue actually does.
	w.processLine(csiRefusalLine)
	for i := 0; i < 40; i++ {
		w.processLine(csiRefusalLine)
	}
	ageRefusalWindows(w)
	w.processLine(csiRefusalLine)

	time.Sleep(50 * time.Millisecond)
	got := read()
	if len(got) != 2 {
		t.Fatalf("reports = %d, want 2", len(got))
	}
	if got[1]["occurrences"] != "41" {
		t.Errorf("occurrences = %q, want 41 attempts", got[1]["occurrences"])
	}
	if got[1]["messages"] != "1" {
		t.Errorf("messages = %q, want 1 — 41 attempts at a single queued message", got[1]["messages"])
	}
	if _, capped := got[1]["messages_capped"]; capped {
		t.Error("messages_capped set for a single message")
	}
}

// The other half: distinct messages refused the same way must not collapse
// into one, or the count that matters is the one we lose.
func TestRefusalCountsDistinctMessages(t *testing.T) {
	var mu sync.Mutex
	var reports []map[string]string
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		reports = append(reports, d)
		mu.Unlock()
	}}

	// Same host, same code, same wording — three different queue ids.
	w.processLine(csiRefusalLine)
	for _, id := range []string{"278E5104CCB", "E9692104CDF", "A1B2C3D4E5F"} {
		w.processLine(strings.Replace(csiRefusalLine, queueIDOf(t, csiRefusalLine), id, 1))
	}
	ageRefusalWindows(w)
	w.processLine(csiRefusalLine)

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	got := append([]map[string]string(nil), reports...)
	mu.Unlock()

	if len(got) != 2 {
		t.Fatalf("reports = %d, want 2", len(got))
	}
	if got[1]["occurrences"] != "4" {
		t.Errorf("occurrences = %q, want 4 attempts", got[1]["occurrences"])
	}
	// The three injected ids plus the original line's own id.
	if got[1]["messages"] != "4" {
		t.Errorf("messages = %q, want 4 distinct queued messages", got[1]["messages"])
	}
}

// ageRefusalWindows forces every open dedup window past its deadline, so the
// next refusal reports the window instead of being suppressed.
func ageRefusalWindows(w *MailWatcher) {
	w.mu.Lock()
	defer w.mu.Unlock()
	for _, win := range w.refusals {
		win.first = time.Now().Add(-2 * mailRefusalDedupWindow)
	}
}

// queueIDOf pulls the queue id out of a log line so a test can swap it for
// another without hard-coding the fixture's own id in two places.
func queueIDOf(t *testing.T, line string) string {
	t.Helper()
	m := mailQueueIDPattern.FindStringSubmatch(line)
	if m == nil {
		t.Fatalf("fixture line carries no queue id: %q", line)
	}

	return m[1]
}

// connectBlockLine is the shape that mattered most and that we could not see.
// A receiver refusing the CONNECTION writes "refused to talk to me:", never
// "said:", so requiring "said:" missed it — and 93% of one real estate's
// refusal volume (3,636 of 3,894 lines in a fortnight) was this one shape,
// producing zero events. It is also the exact refusal this feature was built
// to surface: a reputation system that publishes nothing queryable, telling us
// so in the only place it ever says anything.
//
// Addresses and hostnames are documentation ranges; the SHAPE is what the
// parser has to survive.
const connectBlockLine = `2026-12-10T12:08:27.197061+00:00 mail postfix/smtp[1234]: B62D9FEB8D: ` +
	`to=<recipient@remote.example>, orig_to=<alias@fwd.example>, ` +
	`relay=mx-20.recv.example[203.0.113.42]:25, delay=3.5, dsn=4.0.0, status=deferred ` +
	`(host mx-20.recv.example[203.0.113.42] refused to talk to me: ` +
	`451-conn-401: IP [198.51.100.7] is listed on Cloudmark CSI Suspect - is 451 cu)`

func TestRefusalSeesAConnectionBlock(t *testing.T) {
	r, ok := observeMailRefusal(connectBlockLine)
	if !ok {
		t.Fatal("a connection refusal produced no observation at all — this was the bug")
	}
	if r.Scope != "connection" {
		t.Errorf("scope = %q, want connection", r.Scope)
	}
	if r.Code != "451" {
		t.Errorf("code = %q, want 451 (it leads the text, there is no \"said:\")", r.Code)
	}
	if !strings.Contains(r.Said, "Cloudmark CSI Suspect") {
		t.Errorf("refusal text = %q, want the receiver's own words", r.Said)
	}
	if r.Host != "mx-20.recv.example" || r.HostIP != "203.0.113.42" {
		t.Errorf("host/ip = %q/%q, want the receiving host and its address", r.Host, r.HostIP)
	}
}

// The constraint the reporting customer gave us before we built it: "if your
// agent treats it as a refusal of a message, it will attribute a transport
// block to a message that never existed." The queue id on these lines names
// whatever was at the head of the queue, so none of the message-shaped fields
// may be populated from one.
func TestConnectionBlockIsNotAboutAMessage(t *testing.T) {
	r, ok := observeMailRefusal(connectBlockLine)
	if !ok {
		t.Fatal("no observation")
	}
	if r.QueueID != "" {
		t.Errorf("queue_id = %q, want empty: the receiver never saw that message", r.QueueID)
	}
	if r.Rcpt != "" {
		t.Errorf("rcpt_domain = %q, want empty: the receiver hung up before RCPT", r.Rcpt)
	}
	if r.Forwarded || r.SRS {
		t.Errorf("forwarded=%v srs=%v, want both false: the line's orig_to belongs to a queued message, not to this block", r.Forwarded, r.SRS)
	}

	var mu sync.Mutex
	var got []map[string]string
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		got = append(got, d)
		mu.Unlock()
	}}
	w.processLine(connectBlockLine)
	time.Sleep(50 * time.Millisecond)

	mu.Lock()
	defer mu.Unlock()
	if len(got) != 1 {
		t.Fatalf("events = %d, want 1", len(got))
	}
	if got[0]["scope"] != "connection" {
		t.Errorf("scope = %q, want connection", got[0]["scope"])
	}
	if v, present := got[0]["messages"]; present {
		t.Errorf("messages = %q, want absent: counting connection blocks as messages is the inflation bug again", v)
	}
	if v, present := got[0]["queue_id"]; present {
		t.Errorf("queue_id = %q, want absent", v)
	}
}

// A connection block repeats for every queued message and every retry, so the
// storm has to collapse — and still must not turn into a message count.
func TestConnectionBlockStormCountsAttemptsNotMessages(t *testing.T) {
	var mu sync.Mutex
	var got []map[string]string
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) {
		mu.Lock()
		got = append(got, d)
		mu.Unlock()
	}}

	w.processLine(connectBlockLine)
	for i := 0; i < 99; i++ {
		w.processLine(connectBlockLine)
	}
	ageRefusalWindows(w)
	w.processLine(connectBlockLine)

	time.Sleep(50 * time.Millisecond)
	mu.Lock()
	defer mu.Unlock()
	if len(got) != 2 {
		t.Fatalf("events = %d, want 2", len(got))
	}
	if got[1]["occurrences"] != "100" {
		t.Errorf("occurrences = %q, want 100 attempts", got[1]["occurrences"])
	}
	if v, present := got[1]["messages"]; present {
		t.Errorf("messages = %q, want absent even after 100 attempts", v)
	}
}

// The other half of the gate: a deferral where the far side said nothing at
// all is our own plumbing and must still be ignored. Widening the parser to
// see connection refusals must not widen it to see our own timeouts.
func TestRefusalStillIgnoresOurOwnPlumbing(t *testing.T) {
	lines := map[string]string{
		"connection timed out": `2026-12-10T12:00:00.000000+00:00 mail postfix/smtp[1234]: A1B2C3D4E5F: to=<recipient@remote.example>, relay=mx.recv.example[203.0.113.9]:25, delay=30, dsn=4.4.1, status=deferred (connect to mx.recv.example[203.0.113.9]:25: Connection timed out)`,
		"dns failure":          `2026-12-10T12:00:00.000000+00:00 mail postfix/smtp[1234]: A1B2C3D4E60: to=<recipient@remote.example>, relay=none, delay=0.1, dsn=4.4.3, status=deferred (Host or domain name not found. Name service error for name=remote.example type=AAAA: Host not found)`,
		"refused with no code": `2026-12-10T12:00:00.000000+00:00 mail postfix/smtp[1234]: A1B2C3D4E61: to=<recipient@remote.example>, relay=mx.recv.example[203.0.113.9]:25, delay=2, dsn=4.0.0, status=deferred (host mx.recv.example[203.0.113.9] refused to talk to me: go away)`,
	}

	for name, line := range lines {
		if _, ok := observeMailRefusal(line); ok {
			t.Errorf("%s: produced a refusal observation, want ignored", name)
		}
	}
}
