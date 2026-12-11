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
