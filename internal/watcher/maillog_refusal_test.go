package watcher

import (
	"testing"
	"time"
)

// gwenLine is the real refusal that exposed the gap: every blocklist we query
// answered "clean" while this receiver was turning the mail away, because the
// list doing it (Cloudmark CSI) publishes no zone to query.
const gwenLine = `Dec  4 13:22:01 kaburusvr postfix/smtp[12993]: A1B2C3D4E5: to=<someone@virginmedia.com>, relay=mx-20.eu-west.atmailcloud.com[185.56.87.3]:25, delay=1.4, delays=0.02/0/1.3/0, dsn=4.0.0, status=deferred (host mx-20.eu-west.atmailcloud.com[185.56.87.3] said: 451-conn-401: IP [49.13.202.144] is listed on Cloudmark CSI Suspect (in reply to RCPT TO command))`

func TestObserveMailRefusalReadsTheRealLine(t *testing.T) {
	r, ok := observeMailRefusal(gwenLine)
	if !ok {
		t.Fatal("the refusal that started this was not recognised")
	}

	for _, c := range []struct{ got, want, field string }{
		{r.Host, "mx-20.eu-west.atmailcloud.com", "Host"},
		{r.HostIP, "185.56.87.3", "HostIP"},
		{r.Code, "451", "Code"},
		{r.DSN, "4.0.0", "DSN"},
		{r.Status, "deferred", "Status"},
		{r.Rcpt, "virginmedia.com", "Rcpt"},
	} {
		if c.got != c.want {
			t.Errorf("%s = %q, want %q", c.field, c.got, c.want)
		}
	}
	if want := "451-conn-401: IP [49.13.202.144] is listed on Cloudmark CSI Suspect"; r.Said != want {
		t.Errorf("Said = %q, want %q", r.Said, want)
	}
}

// A refusal must never be read as an attack. The receiver's message contains
// an IP in brackets — ours — and the inbound patterns are full of brackets.
func TestRefusalIsNotTreatedAsAnAttacker(t *testing.T) {
	if _, ok := observeMailLine(gwenLine); ok {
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

	w.processLine(gwenLine)

	select {
	case d := <-events:
		if d["direction"] != "outbound" || d["receiving_host"] != "mx-20.eu-west.atmailcloud.com" || d["smtp_code"] != "451" {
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
	line := `Dec  4 13:31:02 h postfix/smtp[1]: BBB: to=<x@aol.com>, relay=mx.aol.com[2.3.4.5]:25, dsn=5.7.1, status=bounced (host mx.aol.com[2.3.4.5] said: 554 5.7.1 Your IP has a poor reputation (in reply to MAIL FROM command))`
	r, ok := observeMailRefusal(line)
	if !ok {
		t.Fatal("hard bounce not recognised")
	}
	if r.Status != "bounced" || r.Code != "554" || r.Rcpt != "aol.com" {
		t.Errorf("got %+v", r)
	}
}

// The dedup window is what keeps a retry storm from becoming thousands of
// rows, and `occurrences` is what keeps the storm's size from being lost.
func TestRefusalDedupCountsTheStorm(t *testing.T) {
	var counts []string
	w := &MailWatcher{onEvent: func(ip, typ, sev string, d map[string]string) { counts = append(counts, d["occurrences"]) }}

	w.processLine(gwenLine) // first: reported immediately
	for i := 0; i < 40; i++ {
		w.processLine(gwenLine) // suppressed, but counted
	}

	time.Sleep(50 * time.Millisecond) // the emit is a goroutine
	if len(counts) != 1 || counts[0] != "1" {
		t.Fatalf("reports = %v, want exactly one report of 1", counts)
	}

	// Age the window out: the next refusal reports everything since.
	w.mu.Lock()
	for _, win := range w.refusals {
		win.first = time.Now().Add(-2 * mailRefusalDedupWindow)
	}
	w.mu.Unlock()

	w.processLine(gwenLine)
	time.Sleep(50 * time.Millisecond)

	if len(counts) != 2 {
		t.Fatalf("reports = %v, want a second report once the window aged out", counts)
	}
	if counts[1] != "41" {
		t.Errorf("occurrences = %q, want 41 (40 suppressed + this one)", counts[1])
	}
}

// Remote text lands in our database, so it is capped.
func TestRefusalCapsTheRemoteText(t *testing.T) {
	long := make([]byte, 0, 600)
	for i := 0; i < 600; i++ {
		long = append(long, 'x')
	}
	r := mailRefusal{Host: "h", Code: "451", Said: string(long)}
	if got := len(r.details(1)["refusal"]); got != mailSaidMaxLen {
		t.Errorf("refusal length = %d, want %d", got, mailSaidMaxLen)
	}
}
