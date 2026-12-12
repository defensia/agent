package watcher

import (
	"io"
	"log"
	"net"
	"os"
	"os/exec"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/defensia/agent/internal/mailwire"
)

// MailPattern pairs a compiled regex with the event type and reason it represents.
//
// Protocol and Detail are static facts about the pattern rather than things
// read out of the line: a Postfix SASL failure is always SMTP, and a NOQUEUE
// reject is always a relay denial. Empty means "not known from this pattern".
type MailPattern struct {
	Re       *regexp.Regexp
	Reason   string
	Protocol string
	Detail   string
}

// mailPatterns contains all mail detection patterns, ordered by frequency.
// Each regex must have a capture group for the IP address.
//
// Postfix SASL:
//   - "warning: unknown[X.X.X.X]: SASL LOGIN authentication failed"
//   - "NOQUEUE: reject: RCPT from unknown[X.X.X.X]: 554 5.7.1 Relay access denied"
//   - "too many errors after AUTH from unknown[X.X.X.X]"
//   - "warning: X.X.X.X: hostname does not resolve"
//   - "improper command pipelining after ... from unknown[X.X.X.X]"
//
// Dovecot:
//   - "imap-login: Aborted login (auth failed, N attempts): ... rip=X.X.X.X"
//   - "pop3-login: Aborted login (auth failed): ... rip=X.X.X.X"
//   - "auth: passwd(user,X.X.X.X): unknown user"
//   - "imap(user,<X.X.X.X>): Too many invalid commands"
//   - "auth: passwd(user,X.X.X.X): Password mismatch"
//   - "auth-worker(1234): passwd-file(user,X.X.X.X,<session>): Password mismatch"
//
// The auth-worker form is not cosmetic. Dovecot delegates passdb lookups to a
// worker process, and that worker is what serves Postfix's SASL requests over
// the auth socket, so anchoring on a literal "auth:" discarded exactly the line
// that names the mailbox on an IMAP or POP3 failure.
//
// It is NOT, however, the only line that names the account on an SMTP AUTH
// failure, which is what an earlier version of this comment claimed. Postfix
// appends sasl_username= to its own warning whenever the mechanism reached the
// auth backend — see mailUserPatterns below. The base64 that Postfix appends
// after "SASL LOGIN authentication failed" is the server's own "Password:"
// challenge and is useless, but that is a different field from sasl_username.
//
// Roundcube:
//   - "IMAP Error: Login failed for user against server from X.X.X.X"
//   - "Failed login for user from X.X.X.X in session"
var mailPatterns = []MailPattern{
	// ── Postfix SASL ──────────────────────────────────────────────────
	{Re: regexp.MustCompile(`\S+\[([\d.]+)\]: SASL (?:LOGIN|PLAIN|CRAM-MD5|DIGEST-MD5) authentication failed`), Reason: "mail_brute_force", Protocol: "smtp"},
	{Re: regexp.MustCompile(`NOQUEUE: reject:.*from \S+\[([\d.]+)\].*(?:Relay access denied|Client host rejected)`), Reason: "mail_relay_scan", Protocol: "smtp", Detail: "relay_denied"},
	{Re: regexp.MustCompile(`too many errors after AUTH from \S+\[([\d.]+)\]`), Reason: "mail_brute_force", Protocol: "smtp"},
	{Re: regexp.MustCompile(`warning: ([\d.]+): hostname \S+ does not resolve`), Reason: "mail_suspicious", Protocol: "smtp", Detail: "unresolvable_hostname"},
	{Re: regexp.MustCompile(`improper command pipelining after \S+ from \S+\[([\d.]+)\]`), Reason: "mail_suspicious", Protocol: "smtp", Detail: "command_pipelining"},

	// ── Dovecot ───────────────────────────────────────────────────────
	{Re: regexp.MustCompile(`(?:imap|pop3|submission|managesieve)-login: (?:Disconnected|Aborted login) \((?:auth failed|tried to use (?:disabled|disallowed)).*rip=([\d.]+)`), Reason: "mail_brute_force"},
	{Re: regexp.MustCompile(`auth(?:-worker)?(?:\(\d+\))?:.*\(\S+?,([\d.]+)(?:,[^)]*)?\):\s+unknown user`), Reason: "mail_brute_force"},
	{Re: regexp.MustCompile(`(?:imap|pop3)\(\S+,<?([\d.]+)>?\).*Too many invalid`), Reason: "mail_brute_force"},
	{Re: regexp.MustCompile(`auth(?:-worker)?(?:\(\d+\))?:.*\(\S+?,([\d.]+)(?:,[^)]*)?\):\s+[Pp]assword mismatch`), Reason: "mail_brute_force"},

	// ── Roundcube ─────────────────────────────────────────────────────
	{Re: regexp.MustCompile(`IMAP Error: Login failed for \S+ against \S+ from ([\d.]+)`), Reason: "mail_brute_force", Protocol: "imap"},
	{Re: regexp.MustCompile(`Failed login for \S+ from ([\d.]+) in session`), Reason: "mail_brute_force", Protocol: "imap"},
}

// ─── Enrichment ───────────────────────────────────────────────────────
//
// These read extra fields out of a line that a detection pattern has ALREADY
// matched. They are deliberately separate from the detection patterns above:
// an MSP asked for the targeted mailbox in the event payload (29-oct-2026),
// and widening eleven detection regexes to carry more capture groups would put
// banning — the thing that actually protects a customer — at risk for the sake
// of a reporting field. Detection stays untouched; enrichment is additive and
// every field is optional.
//
// Each returns the first submatch, or "" when the line does not carry it.

// mailUserPatterns extract the targeted mailbox, in order of specificity.
//
// Postfix comes first, and the reason is worth recording. This list used to
// carry a note asserting that Postfix SASL failures "carry the client IP and
// the mechanism but no username at all", so target_user was legitimately
// absent on SMTP AUTH rather than missing by oversight. That was false, nobody
// had checked it, and the note is why nobody looked again: Postfix appends
// sasl_username= to the same warning line we already parse for the IP.
//
// An MSP disproved it with four lines of their own mail log (4-nov-2026).
// Measured on their server over seven days: 341 SMTP AUTH failures, 312 of
// them carrying a real sasl_username, and we reported the account on none.
//
// The exception is "sasl_username=(unavailable)", which Postfix writes when it
// rejects the mechanism before consulting the auth backend ("Invalid
// authentication mechanism"). There the name does not exist at source and no
// amount of correlation recovers it, so the pattern below refuses to capture a
// value that opens with "(".
var mailUserPatterns = []*regexp.Regexp{
	// Postfix: "SASL PLAIN authentication failed: ..., sasl_username=a@b.com"
	regexp.MustCompile(`sasl_username=([^(\s,][^\s,]*)`),
	// Dovecot login: "user=<sales@example.com>, method=PLAIN, rip=1.2.3.4"
	regexp.MustCompile(`user=<([^>]+)>`),
	// Dovecot auth / imap: "(sales@example.com,1.2.3.4): Password mismatch"
	regexp.MustCompile(`\((\S+?),(?:<)?[\d.]+(?:>)?(?:,[^)]*)?\)`),
	// Roundcube
	regexp.MustCompile(`Login failed for (\S+) against`),
	regexp.MustCompile(`Failed login for (\S+) from`),
}

// mailMethodPatterns extract the authentication mechanism.
var mailMethodPatterns = []*regexp.Regexp{
	// Dovecot: "method=PLAIN,"
	regexp.MustCompile(`method=([A-Za-z0-9-]+)`),
	// Postfix: "SASL LOGIN authentication failed"
	regexp.MustCompile(`SASL (LOGIN|PLAIN|CRAM-MD5|DIGEST-MD5)`),
}

// mailProtocolPattern reads the service out of a Dovecot line, where it varies
// per connection rather than being fixed by the pattern.
var mailProtocolPattern = regexp.MustCompile(`\b(imap|pop3|submission|managesieve)(?:-login)?[(:]`)

// mailRcptPattern reads the attempted recipient from a Postfix reject line:
// "to=<victim@example.com>".
var mailRcptPattern = regexp.MustCompile(`to=<([^>]*)>`)

// firstSubmatch returns the first capture group of the first pattern that
// matches, or "" if none do.
func firstSubmatch(line string, patterns []*regexp.Regexp) string {
	for _, re := range patterns {
		if m := re.FindStringSubmatch(line); len(m) >= 2 && m[1] != "" {
			return m[1]
		}
	}
	return ""
}

// mailObservation is what one matched log line tells us. Every field beyond
// IP and Reason is optional: mail logs vary by server, and a consumer parsing
// these events must treat an absent key as normal rather than as an error.
type mailObservation struct {
	IP       string
	Reason   string
	User     string
	Method   string
	Protocol string
	Rcpt     string
	Detail   string
}

// details renders the observation as the event payload, omitting what the line
// did not carry so a consumer can tell "not in this log line" from "empty".
func (o mailObservation) details(attempts int) map[string]string {
	d := map[string]string{
		"attempts": strconv.Itoa(attempts),
	}
	if o.User != "" {
		d["target_user"] = o.User
	}
	if o.Protocol != "" {
		d["protocol"] = o.Protocol
	}
	if o.Method != "" {
		d["auth_method"] = strings.ToLower(o.Method)
	}
	if o.Detail != "" {
		d["reason"] = o.Detail
	}
	if o.Rcpt != "" {
		d["rcpt_to"] = o.Rcpt
		if i := strings.LastIndex(o.Rcpt, "@"); i >= 0 && i+1 < len(o.Rcpt) {
			d["rcpt_domain"] = o.Rcpt[i+1:]
		}
	}

	return d
}

// ── Outbound delivery refusals ────────────────────────────────────────
//
// Everything above this point reads the INBOUND half of the mail log: who is
// attacking us, keyed on the attacker's IP, feeding the ban threshold. None of
// it can see the opposite direction — a receiver refusing mail WE send — and
// that is the only direct evidence of our own sending reputation.
//
// It matters because reputation systems are not all queryable. A DNSBL answers
// a lookup; Cloudmark CSI, Proofpoint and Microsoft SNDS do not publish a zone
// at all, so no amount of lookups can see a listing on one. The refusal line
// the receiver hands back is the observable. Reported live by a customer
// (4 Dec 2026) whose mail was being refused by an MX fronting several large
// consumer ISPs while every blocklist we query answered "clean". The shape,
// with addresses replaced by documentation ranges:
//
//	postfix/smtp[12]: A1B2: to=<x@consumer-isp.example>,
//	  relay=mx-20.eu-west.mailhost.example[198.51.100.20]:25, dsn=4.0.0,
//	  status=deferred (host mx-20.eu-west.mailhost.example[198.51.100.20]
//	  refused to talk to me: 451-conn-401: IP [203.0.113.7] is listed on
//	  Cloudmark CSI Suspect - is 451 cu)
//
// This example said "said:" until 11 Dec 2026, and it was wrong. It had been
// reconstructed from the customer's prose rather than copied from their log,
// the parser was written to match the reconstruction, and the tests agreed
// with the parser — so the one refusal the feature exists to surface produced
// no event for a week while everything was green. Paste the line.
//
// These never reach recordAttempt. There is no attacker here: the IP in the
// message is OURS, the remote host is a legitimate receiver, and banning
// anything on the strength of one would be exactly backwards.
var (
	mailDeliveryStatusPattern = regexp.MustCompile(`status=(deferred|bounced)\b`)
	mailDeliveryHostPattern   = regexp.MustCompile(`host (\S+?)\[([0-9a-fA-F.:]+)\] (?:said|refused to talk to me)`)
	mailDeliveryCodePattern   = regexp.MustCompile(`said: (\d{3})`)
	mailDeliveryDSNPattern    = regexp.MustCompile(`dsn=(\d\.\d\.\d+)`)
	mailDeliveryRelayPattern  = regexp.MustCompile(`relay=(\S+?)[\[,]`)
	mailDeliverySaidPattern   = regexp.MustCompile(`said: (.*?)(?: \(in reply to |\)\s*$|$)`)

	// The OTHER wording, and the one that mattered most. When a receiver
	// refuses the CONNECTION rather than a message, Postfix writes "refused to
	// talk to me:" and never "said:" — so the pattern above missed it, and with
	// it the single refusal this whole feature was built to see:
	//
	//	status=deferred (host mx.recv.example[198.51.100.20] refused to talk
	//	  to me: 451-conn-401: IP [203.0.113.7] is listed on Cloudmark CSI
	//	  Suspect - is 451 cu)
	//
	// Measured on a real estate 11 Dec 2026: 3,636 of that customer's 3,894
	// refusal lines in a fortnight were this one shape — 93% of their refusal
	// volume, producing zero events. The doc comment above this block had
	// reconstructed the line with "said:" from the customer's prose rather than
	// from their log, and every test was written against the reconstruction.
	mailDeliveryRefusedToTalkPattern = regexp.MustCompile(`refused to talk to me: (.*?)(?:\)\s*$|$)`)

	// The reply code of a connection-level refusal leads its text
	// ("451-conn-401: ..."), rather than following a "said:".
	mailDeliveryLeadingCodePattern = regexp.MustCompile(`^(\d{3})`)

	// The queue id sits immediately after the program tag and is what makes a
	// refusal traceable: without it the event says a receiver refused
	// something and the operator cannot find WHICH something in their own log.
	// A customer asked for exactly this — "give me the queue ID or the
	// Message-ID and that settles it in one lookup" — and we had been throwing
	// it away. NOQUEUE is excluded on purpose: it marks a rejection of INBOUND
	// mail, which never reaches this path.
	mailQueueIDPattern = regexp.MustCompile(`postfix/[a-z]+\[\d+\]: ([0-9A-Za-z]{6,24}):`)

	// orig_to appears when the message was aliased or forwarded rather than
	// sent by us. That distinction matters more than it looks: a refusal on a
	// forward is the forwarder being blamed for someone else's message, and
	// reading one as if we had sent it produces a confidently wrong diagnosis
	// — which is exactly what happened on 10 Dec 2026, when "SPF did not pass"
	// on a forwarded bounce was read as a broken SPF record and the customer
	// had to disprove it.
	mailOrigToPattern = regexp.MustCompile(`orig_to=<([^>]*)>`)

	// SRS rewrites the envelope sender when forwarding so the forward still
	// passes SPF at the next hop. Its presence is the tell that this is a
	// forward with a rewritten envelope, and it is not personal data.
	mailSRSPattern = regexp.MustCompile(`(?i)\bSRS[01]=`)
)

// mailRefusal is one receiver-side refusal of mail we tried to send.
type mailRefusal struct {
	Host      string // receiving host that refused, e.g. mx-20.eu-west.mailhost.example
	HostIP    string // its IP, when the line carried one
	Code      string // SMTP reply code it answered with, e.g. 451
	DSN       string // enhanced status code, e.g. 4.0.0
	Status    string // deferred | bounced
	Said      string // what the receiver actually said, trimmed
	Rcpt      string // recipient domain we were sending to
	QueueID   string // Postfix queue id, so the operator can find THIS message
	OrigDom   string // domain of orig_to when the message was forwarded, never the mailbox
	Forwarded bool   // orig_to was present: this message was aliased or forwarded by us
	SRS       bool   // an SRS-rewritten address is involved on one side or the other
	SRSSide   string // orig_to (a forward) | recipient (a DSN back up a forward chain)

	// Scope is "message" or "connection", and the difference is not cosmetic.
	// A message refusal is about the message named by QueueID. A connection
	// refusal is the receiver declining to talk to this server AT ALL: it
	// affects every message queued for that host, it carries no recipient and
	// no receiver wording about mail, and its queue id is ours — it names the
	// message that happened to be at the head of the queue, not anything the
	// receiver had an opinion about.
	//
	// So a connection refusal must never be counted as a refused message. The
	// customer who reported the gap warned about exactly this before we built
	// it: "if your agent treats it as a refusal of a message, it will attribute
	// a transport block to a message that never existed."
	Scope string
}

// observeMailRefusal matches an outbound delivery failure. It requires a
// status= and an answer FROM THE FAR SIDE, in either of the two wordings
// Postfix uses: "said:" for a message the receiver refused, and "refused to
// talk to me:" for a connection it declined. A deferral with neither — a
// connection timed out, a DNS failure — is our own plumbing, not a reputation
// signal, and would only add noise to a card about how receivers see us.
//
// Requiring "said:" alone was the original bug: it is the wording a receiver
// uses about a MESSAGE, and the refusal this feature exists to surface is
// about the CONNECTION.
func observeMailRefusal(line string) (mailRefusal, bool) {
	st := mailDeliveryStatusPattern.FindStringSubmatch(line)
	if st == nil {
		return mailRefusal{}, false
	}

	var r mailRefusal
	switch {
	case mailDeliveryCodePattern.MatchString(line):
		r = mailRefusal{Status: st[1], Scope: "message"}
		r.Code = mailDeliveryCodePattern.FindStringSubmatch(line)[1]

	case mailDeliveryRefusedToTalkPattern.MatchString(line):
		said := strings.TrimRight(strings.TrimSpace(
			mailDeliveryRefusedToTalkPattern.FindStringSubmatch(line)[1]), ")")
		c := mailDeliveryLeadingCodePattern.FindStringSubmatch(said)
		if c == nil {
			// The far side answered something, but not with a reply code we can
			// classify as permanent or temporary. Reporting it without that
			// would put a row in the Mail tab that cannot say whether the
			// operator has work to do.
			return mailRefusal{}, false
		}
		r = mailRefusal{Status: st[1], Scope: "connection", Code: c[1], Said: said}

	default:
		return mailRefusal{}, false
	}
	if m := mailDeliveryHostPattern.FindStringSubmatch(line); m != nil {
		r.Host, r.HostIP = m[1], m[2]
	} else if m := mailDeliveryRelayPattern.FindStringSubmatch(line); m != nil {
		r.Host = m[1]
	}
	if m := mailDeliveryDSNPattern.FindStringSubmatch(line); m != nil {
		r.DSN = m[1]
	}
	if m := mailDeliverySaidPattern.FindStringSubmatch(line); m != nil {
		r.Said = strings.TrimRight(strings.TrimSpace(m[1]), ")")
	}
	// A connection refusal names no recipient and no forwarded address: the
	// receiver hung up before any of that was offered. Reading them off the
	// line anyway would describe the message that happened to be at the head
	// of the queue as though the receiver had refused it.
	if r.Scope == "connection" {
		return r, true
	}
	if to := firstSubmatch(line, []*regexp.Regexp{mailRcptPattern}); to != "" {
		if i := strings.LastIndex(to, "@"); i >= 0 && i+1 < len(to) {
			r.Rcpt = to[i+1:]
		}
	}

	if m := mailQueueIDPattern.FindStringSubmatch(line); m != nil && m[1] != "NOQUEUE" {
		r.QueueID = m[1]
	}

	// Only the DOMAIN of the forwarded address, never the mailbox. The queue id
	// above is what lets the operator look the message up in their own log, and
	// they already have the local part there — so storing it here would add a
	// customer's recipient addresses to our database and buy nothing.
	if m := mailOrigToPattern.FindStringSubmatch(line); m != nil {
		r.Forwarded = true
		if mailSRSPattern.MatchString(m[1]) {
			r.SRS, r.SRSSide = true, "orig_to"
		}
		if i := strings.LastIndex(m[1], "@"); i >= 0 && i+1 < len(m[1]) {
			r.OrigDom = m[1][i+1:]
		}
	}

	// An SRS address in `to=` rather than `orig_to=` means we are delivering TO
	// a forwarder's return path — so this line is a DSN travelling back up a
	// forward chain, not a forward itself. It carries no orig_to, so looking
	// only there missed the bounce entirely and reported it as ordinary mail of
	// ours. The customer who found the original misreading asked precisely this:
	// "does forwarded=true arrive for a DSN whose parent was a forward, i.e.
	// the bounce itself, not just the forward?" It did not. Now the SRS flag
	// covers both sides and srs_side says which, because the bounce and the
	// forward need different actions.
	if !r.SRS {
		if m := mailRcptPattern.FindStringSubmatch(line); m != nil && mailSRSPattern.MatchString(m[1]) {
			r.SRS, r.SRSSide = true, "recipient"
		}
	}

	return r, true
}

// details renders the refusal as the event payload. `said` is capped because
// it is remote-controlled text that lands in our database.
func (r mailRefusal) details(occurrences, messages int, capped bool) map[string]string {
	d := map[string]string{
		"direction":   "outbound",
		"status":      r.Status,
		"smtp_code":   r.Code,
		"occurrences": strconv.Itoa(occurrences),
	}
	// Scope tells the reader what this refusal was ABOUT, and a connection
	// refusal is the more serious of the two: it is not one message turned
	// away, it is the receiver declining this server. It deliberately carries
	// no queue_id, no rcpt_domain and no `messages` — the receiver hung up
	// before a message was offered, so every one of those would describe
	// whatever happened to be at the head of the queue.
	if r.Scope != "" {
		d["scope"] = r.Scope
	}
	// `messages` is the number of DISTINCT queued messages behind those
	// occurrences, and it is the figure a human should reason about. Postfix
	// writes one log line per delivery attempt, so `occurrences` counts
	// retries: a customer reading their own log by line count reported 4,850
	// refusals where there were 94 messages, a 51x overcount, and said so
	// himself before we could. Reporting only the line count invites exactly
	// that mistake from the Mail tab.
	if messages > 0 {
		d["messages"] = strconv.Itoa(messages)
		if capped {
			// We stopped collecting ids at mailRefusalMaxMsgIDs, so the count
			// is a floor. Say that rather than report it as exact.
			d["messages_capped"] = "true"
		}
	}
	if r.Host != "" {
		d["receiving_host"] = r.Host
	}
	if r.HostIP != "" {
		d["receiving_ip"] = r.HostIP
	}
	if r.DSN != "" {
		d["dsn"] = r.DSN
	}
	if r.Rcpt != "" {
		d["rcpt_domain"] = r.Rcpt
	}
	if r.QueueID != "" {
		d["queue_id"] = r.QueueID
	}
	if r.Forwarded {
		// Says "this was a forward, not something we composed", which changes
		// how the refusal should be read.
		d["forwarded"] = "true"
	}
	if r.OrigDom != "" {
		d["orig_to_domain"] = r.OrigDom
	}
	if r.SRS {
		d["srs"] = "true"
		// Never the SRS address itself: it encodes the original sender, so it
		// is somebody's mailbox wearing a different hat.
		d["srs_side"] = r.SRSSide
	}
	if r.Said != "" {
		said := r.Said
		if len(said) > mailSaidMaxLen {
			said = said[:mailSaidMaxLen]
		}
		d["refusal"] = said
	}

	return d
}

// mailSaidMaxLen caps the remote receiver's own text.
const mailSaidMaxLen = 300

// ── Outbound delivery tally ───────────────────────────────────────────
//
// The refusal path above reports the failures. On its own a failure count
// cannot be read: "8 refused" is an ordinary morning for a server that sent
// 420 messages and an emergency for one that sent 11, and the panel showed
// the same 8 for both. Postfix writes the successes on the SAME lines, in the
// same format, in the file we already tail — status=sent was parsed nowhere
// and the denominator was discarded. The customer this feature was built with
// worked her own rate out by hand.
//
// These patterns are deliberately separate from the refusal ones above rather
// than a widening of them. A success is not a refusal: it must never reach
// recordRefusal, the dedup windows, the ban path or the whitelist, and the
// cheapest way to guarantee that is for the two to share no gate.
//
// The tally is an aggregate shipped in the heartbeat, never an event — see
// mailwire.Delivery for why one event per delivered message is not an option.
var (
	// All three outcomes, successes included. A deferral is not a failure yet
	// (Postfix will retry) but it is not delivered either, and a server whose
	// mail is all deferring is in trouble that a sent/bounced split hides.
	mailTallyStatusPattern = regexp.MustCompile(`status=(sent|deferred|bounced)\b`)

	// relay=HOST[ADDR]:PORT. The bracketed address is what separates mail
	// going to the internet from mail being dropped in a mailbox here:
	// Postfix writes relay=local, relay=virtual or
	// relay=host[/var/run/dovecot/lmtp] for a local delivery, and those are
	// INBOUND mail arriving, not us sending. On any server that also receives
	// mail they are most of the status=sent lines in the file, so counting
	// them would bury the outbound rate under inbound volume. A unix socket
	// path in the brackets is rejected by ParseIP, which was the whole check
	// until a loopback address walked straight through it — see
	// reachesTheInternet below.
	//
	// relay=none (a DNS failure, a connection that never opened) is skipped
	// for the opposite reason: there is no receiver to attribute it to.
	mailTallyRelayPattern = regexp.MustCompile(`relay=([^\[\s,]+)\[([^\]]+)\]`)

	// The envelope sender is NOT on the delivery line. The delivery line
	// carries the recipient; only the queue line names who sent it, so the
	// sender has to be correlated by queue id across two lines. That is why
	// mailwire.Row.Sender can legitimately be empty, and why there is a
	// bounded correlation table below rather than one more capture group.
	mailSenderPattern = regexp.MustCompile(`postfix/(?:qmgr|pickup)\[\d+\]: ([0-9A-Za-z]{6,24}): .*?from=<([^>]*)>`)
)

// mailDeliveryMaxRows bounds the tally, and with it the heartbeat payload.
// A pair is (receiving host, sending address); a normal server has a handful,
// a busy relay more. Past the cap no new pair is tracked and rows_capped says
// so, because a heartbeat that grows without limit is a worse failure than an
// incomplete reading that admits it.
const mailDeliveryMaxRows = 128

// mailDeliveryMaxMessages bounds the distinct-message table, which is what
// stops forty-one retries of one message counting as forty-one. Past the cap
// a line is still counted as an attempt but not as a message, every message
// count becomes a floor, and messages_capped says so — the same choice, for
// the same reason, as mailRefusalMaxMsgIDs.
const mailDeliveryMaxMessages = 2048

// mailSenderMaxKeys bounds the queue-id to envelope-sender table. At the cap
// it starts over rather than grow, exactly like the refusal dedup table: the
// cost is that some rows lose their sender for a while, which an empty
// Row.Sender already means, and leaking memory on a customer's mail server is
// not a trade we make for a reporting field.
const mailSenderMaxKeys = 2048

// mailDelivery is what one outbound delivery line contributes to the tally.
type mailDelivery struct {
	Host    string // the relay Postfix handed it to, as the log names it
	HostIP  string // that relay's address
	Status  string // sent | deferred | bounced
	QueueID string // Postfix queue id, "" when the line carries none
}

// observeMailDelivery matches an outbound delivery line of any outcome and
// reads out what the tally is keyed on. Returns false for a local delivery,
// for a line with no receiver to attribute (relay=none), and for everything
// that is not a delivery line.
//
// It reuses mailQueueIDPattern rather than its own: the queue id is the same
// field in the same position, and the NOQUEUE exclusion there — NOQUEUE marks
// a rejection of INBOUND mail — applies here for the same reason.
func observeMailDelivery(line string) (mailDelivery, bool) {
	st := mailTallyStatusPattern.FindStringSubmatch(line)
	if st == nil {
		return mailDelivery{}, false
	}

	m := mailTallyRelayPattern.FindStringSubmatch(line)
	if m == nil {
		return mailDelivery{}, false
	}
	ip := net.ParseIP(m[2])
	if ip == nil || !reachesTheInternet(ip) {
		return mailDelivery{}, false
	}

	d := mailDelivery{Host: m[1], HostIP: m[2], Status: st[1]}
	if q := mailQueueIDPattern.FindStringSubmatch(line); q != nil && q[1] != "NOQUEUE" {
		d.QueueID = q[1]
	}

	return d, true
}

// observeMailSender reads the queue line that names the envelope sender, so a
// delivery line arriving later can be attributed to the address that sent it.
//
// A null sender — from=<>, which is what Postfix writes for a bounce we
// generate ourselves — is not recorded: there is no sending address to
// attribute, and reporting one would invent it.
func observeMailSender(line string) (queueID, sender string, ok bool) {
	m := mailSenderPattern.FindStringSubmatch(line)
	if m == nil || m[2] == "" {
		return "", "", false
	}

	return m[1], m[2], true
}

// mailDeliveryKey is one row's identity: who received, and who sent.
type mailDeliveryKey struct {
	Host   string
	Sender string
}

// deliveryTally is one row's running counts. sent/deferred/bounced are
// distinct messages per receiving host; attempts is log lines.
type deliveryTally struct {
	hostIP   string
	sent     int
	deferred int
	bounced  int
	attempts int
}

// add moves a message onto (n=1) or off (n=-1) one of the three states.
func (t *deliveryTally) add(status string, n int) {
	switch status {
	case "sent":
		t.sent += n
	case "deferred":
		t.deferred += n
	case "bounced":
		t.bounced += n
	}
}

// mailMsgState is where one message is currently counted, so that when it
// moves — deferred, then delivered — it is counted once rather than twice.
type mailMsgState struct {
	key    mailDeliveryKey
	status string
}

// mailRefusalDedupWindow collapses a flood of identical refusals. A server in
// reputation trouble retries every queued message against the same MX with the
// same code, so one event per refusal per window — carrying how many were seen
// — is the whole signal at a fraction of the rows.
const mailRefusalDedupWindow = 10 * time.Minute

// mailRefusalMaxKeys bounds the dedup table. The key includes the receiver's
// own words, so a receiver that embeds something we fail to strip (a message
// id in a shape not covered below) would otherwise add an entry per message
// and grow without limit in a long-running agent. At the cap we drop expired
// entries first and, failing that, start the table over: losing dedup for a
// window is acceptable, leaking memory on a customer's server is not.
const mailRefusalMaxKeys = 512

// mailRefusalMaxMsgIDs bounds the distinct queue ids remembered per window.
// A dedup window is ten minutes; a sender producing 256 distinct refused
// messages in ten minutes has a problem whose size is already established,
// so beyond this the count becomes a floor and stops costing memory.
const mailRefusalMaxMsgIDs = 256

// mailReasonKeyMaxLen caps the reason inside the dedup key.
const mailReasonKeyMaxLen = 80

// Tokens that vary between two instances of the SAME refusal and therefore
// must not enter the dedup key: the sender IP a receiver quotes back, queue
// and message ids, counters. Short digit runs are deliberately kept — a
// receiver family that distinguishes its policies as "Policy-DT54" and
// "Policy-DT57" differs only in those two digits, and collapsing them would
// recreate the bug this key exists to fix.
var (
	mailKeyIP        = regexp.MustCompile(`\b\d{1,3}(?:\.\d{1,3}){3}\b`)
	mailKeyLongHex   = regexp.MustCompile(`\b[0-9A-Fa-f]{8,}\b`)
	mailKeyLongDigit = regexp.MustCompile(`\d{4,}`)
	mailKeySpace     = regexp.MustCompile(`\s+`)
)

// reasonKey reduces the receiver's words to a stable identity for one refusal.
//
// Without it the dedup key was (host, SMTP code) alone, and that silently
// swallowed distinct problems: a receiver family answering 550 for a content
// policy, 550 for a different policy and 550 for an SPF failure produced ONE
// event and hid the other two — including the SPF one, which is the only one
// of the three the sender can actually fix. Measured against real refusal
// lines from a customer's log: 3 distinct reasons in, 1 reported.
func (r mailRefusal) reasonKey() string {
	s := strings.ToLower(r.Said)
	s = mailKeyIP.ReplaceAllString(s, " ")
	s = mailKeyLongHex.ReplaceAllString(s, " ")
	s = mailKeyLongDigit.ReplaceAllString(s, " ")
	s = strings.TrimSpace(mailKeySpace.ReplaceAllString(s, " "))
	if len(s) > mailReasonKeyMaxLen {
		s = s[:mailReasonKeyMaxLen]
	}

	return s
}

// MailWatcher tails mail logs and calls onBan when an IP exceeds the threshold.
type MailWatcher struct {
	logPath string
	onBan   BanFunc
	onEvent EventFunc
	checkIP CheckIPFunc

	mu        sync.Mutex
	threshold int
	window    time.Duration
	attempts  map[string][]time.Time
	banned    map[string]bool

	// One failed SMTP AUTH writes two log lines when Dovecot is Postfix's SASL
	// backend: the Dovecot line that names the mailbox, and the Postfix warning
	// that does not. Both are the same attempt. namedSMTP counts how many
	// named ones are still waiting to be paired with their Postfix echo, so the
	// pair is counted once — see pairsWithNamedDovecotLine.
	namedSMTP   map[string][]time.Time
	whitelist   map[string]bool
	wlNets      []*net.IPNet
	monitorMode bool

	// refusals tracks outbound delivery refusals per (receiving host, code)
	// for mailRefusalDedupWindow: first seen, and how many since.
	refusals map[string]*refusalWindow

	// The outbound delivery tally the heartbeat ships, which is the
	// denominator the refusal events above never had. Reset by FlushDelivery.
	//
	// delivery holds one row per (receiving host, envelope sender).
	// deliveryMsgs remembers where each message is currently counted, keyed
	// on (queue id, receiving host), so a retry storm of one message is one
	// message and a message that defers then lands is counted once.
	// senders correlates a queue id to the address that sent it, read off the
	// queue line, because the delivery line never carries it. It deliberately
	// SURVIVES a flush: a message queued just before one is delivered just
	// after, and clearing it would lose the sender for exactly that mail.
	delivery           map[mailDeliveryKey]*deliveryTally
	deliveryMsgs       map[string]mailMsgState
	senders            map[string]string
	deliveryStart      time.Time
	deliveryRowsCapped bool
	deliveryMsgsCapped bool
}

type refusalWindow struct {
	first time.Time
	count int
	// msgs holds the distinct Postfix queue ids seen in this window, so a
	// retry storm of one message is distinguishable from a storm of many.
	// Bounded by mailRefusalMaxMsgIDs; capped records that it filled up.
	msgs   map[string]struct{}
	capped bool
}

// note records one more suppressed attempt, and which message it belonged to.
func (w *refusalWindow) note(queueID string) {
	w.count++
	w.noteMessage(queueID)
}

// noteMessage remembers a message without counting an attempt. The refusal
// that OPENS a window is reported immediately as occurrences 1, so counting it
// here too would double it — but its queue id still belongs to the window.
func (w *refusalWindow) noteMessage(queueID string) {
	if queueID == "" {
		return
	}
	if w.msgs == nil {
		w.msgs = map[string]struct{}{}
	}
	if _, dup := w.msgs[queueID]; dup {
		return
	}
	if len(w.msgs) >= mailRefusalMaxMsgIDs {
		w.capped = true

		return
	}
	w.msgs[queueID] = struct{}{}
}

// reachesTheInternet reports whether a relay address can be a receiver out on
// the internet, which is the question the outbound tally is actually asking.
//
// Postfix writes relay=local, relay=virtual and relay=host[/var/run/.../lmtp]
// for mail being dropped in a mailbox here, and all three are rejected because
// a unix socket path does not parse as an IP. A LOOPBACK address does parse,
// and it walked through: the first two rows this tally ever produced in
// production were both 127.0.0.1 — one from root@ and one a newsletter bounce
// — a local filter chain (amavis, rspamd, Dovecot LMTP over TCP) handling mail
// that ARRIVED here. Counted as outbound, it inflates the delivery rate with
// inbound volume, which is precisely what excluding local delivery was for.
//
// Private addresses are deliberately NOT excluded. An estate relaying through
// an internal smarthost on 10.0.0.0/8 genuinely is sending mail, just via a
// hop of its own, and dropping those would throw away real outbound volume.
func reachesTheInternet(ip net.IP) bool {
	return !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!ip.IsUnspecified() &&
		!ip.IsMulticast()
}

// detectMailLogPath returns the mail log path, checking env first, then auto-detecting.
func detectMailLogPath() string {
	if p := os.Getenv("MAIL_LOG_PATH"); p != "" {
		return p
	}
	if _, err := os.Stat("/var/log/mail.log"); err == nil {
		return "/var/log/mail.log"
	}
	if _, err := os.Stat("/var/log/maillog"); err == nil {
		return "/var/log/maillog"
	}
	if _, err := os.Stat("/var/log/dovecot.log"); err == nil {
		return "/var/log/dovecot.log"
	}
	return ""
}

// HasMailService returns true if a mail server is detected on this system.
func HasMailService() bool {
	for _, svc := range []string{"postfix", "dovecot"} {
		if out, err := exec.Command("systemctl", "is-active", svc).Output(); err == nil {
			if strings.TrimSpace(string(out)) == "active" {
				return true
			}
		}
	}
	return detectMailLogPath() != ""
}

// NewMailWatcher creates a watcher for mail server logs.
// Returns nil if no mail log is found.
func NewMailWatcher(onBan BanFunc) *MailWatcher {
	path := detectMailLogPath()
	if path == "" {
		return nil
	}

	return &MailWatcher{
		logPath:   path,
		threshold: 5,
		window:    5 * time.Minute,
		onBan:     onBan,
		attempts:  make(map[string][]time.Time),
		banned:    make(map[string]bool),
		whitelist: make(map[string]bool),
		namedSMTP: make(map[string][]time.Time),

		// The first heartbeat's window starts now, not at the first message:
		// a window measured from the first delivery would report a rate per
		// "0 seconds" on a server that sent one message and then went quiet.
		delivery:      make(map[mailDeliveryKey]*deliveryTally),
		deliveryMsgs:  make(map[string]mailMsgState),
		senders:       make(map[string]string),
		deliveryStart: time.Now(),
	}
}

// SetCheckIP sets a callback for geoblocking checks.
func (w *MailWatcher) SetCheckIP(fn CheckIPFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.checkIP = fn
}

// SetOnEvent sets the callback for reporting detection events.
func (w *MailWatcher) SetOnEvent(fn EventFunc) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.onEvent = fn
}

// SetMonitorMode enables or disables monitor-only mode.
func (w *MailWatcher) SetMonitorMode(enabled bool) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.monitorMode = enabled
}

// UpdateConfig reconfigures threshold and window at runtime.
func (w *MailWatcher) UpdateConfig(cfg Config) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if cfg.Threshold > 0 {
		w.threshold = cfg.Threshold
	}
	if cfg.Window > 0 {
		w.window = cfg.Window
	}
}

// UpdateWhitelist replaces the whitelist with a new set of IPs/CIDRs.
func (w *MailWatcher) UpdateWhitelist(ips []string, cidrs []string) {
	w.mu.Lock()
	defer w.mu.Unlock()

	w.whitelist = make(map[string]bool, len(ips))
	for _, ip := range ips {
		w.whitelist[ip] = true
	}

	w.wlNets = make([]*net.IPNet, 0, len(cidrs))
	for _, cidr := range cidrs {
		_, ipNet, err := net.ParseCIDR(cidr)
		if err == nil {
			w.wlNets = append(w.wlNets, ipNet)
		}
	}
}

func (w *MailWatcher) isWhitelisted(ip string) bool {
	if w.whitelist[ip] {
		return true
	}
	parsed := net.ParseIP(ip)
	if parsed == nil {
		return false
	}
	for _, n := range w.wlNets {
		if n.Contains(parsed) {
			return true
		}
	}
	return false
}

// Run starts tailing the mail log. Blocks indefinitely.
func (w *MailWatcher) Run() {
	log.Printf("[mailwatcher] watching %s (threshold: %d in %s)", w.logPath, w.threshold, w.window)

	go w.cleanupLoop()

	for {
		if err := w.tail(); err != nil {
			log.Printf("[mailwatcher] error: %v — retrying in 5s", err)
			time.Sleep(5 * time.Second)
		}
	}
}

func (w *MailWatcher) cleanupLoop() {
	ticker := time.NewTicker(60 * time.Second)
	defer ticker.Stop()
	for range ticker.C {
		w.mu.Lock()
		now := time.Now()
		for ip, times := range w.attempts {
			var recent []time.Time
			for _, t := range times {
				if now.Sub(t) <= w.window {
					recent = append(recent, t)
				}
			}
			if len(recent) == 0 {
				delete(w.attempts, ip)
				delete(w.banned, ip)
			} else {
				w.attempts[ip] = recent
			}
		}
		const maxEntries = 50000
		if len(w.attempts) > maxEntries {
			w.attempts = make(map[string][]time.Time)
			w.banned = make(map[string]bool)
			log.Printf("[mailwatcher] attempts map exceeded %d entries — reset", maxEntries)
		}
		w.mu.Unlock()
	}
}

func (w *MailWatcher) tail() error {
	f, err := os.Open(w.logPath)
	if err != nil {
		return err
	}
	defer f.Close()

	fi, err := f.Stat()
	if err != nil {
		return err
	}
	offset := fi.Size()

	ticker := time.NewTicker(500 * time.Millisecond)
	defer ticker.Stop()

	var partial string

	for range ticker.C {
		fi, err = os.Stat(w.logPath)
		if err != nil {
			return err
		}

		size := fi.Size()
		if size <= offset {
			if size < offset {
				offset = 0 // file rotated
			}
			continue
		}

		readF, err := os.Open(w.logPath)
		if err != nil {
			return err
		}

		readF.Seek(offset, io.SeekStart)
		buf := make([]byte, size-offset)
		n, err := io.ReadFull(readF, buf)
		readF.Close()

		if n > 0 {
			partial += string(buf[:n])
			offset += int64(n)

			for {
				idx := strings.IndexByte(partial, '\n')
				if idx < 0 {
					break
				}
				w.processLine(partial[:idx])
				partial = partial[idx+1:]
			}
		}

		if err != nil && err != io.EOF && err != io.ErrUnexpectedEOF {
			return err
		}
	}

	return nil
}

// observeMailLine matches a line against the detection patterns and, if one
// hits, reads out the optional fields. Returns false when the line is not a
// mail security event.
//
// Separate from processLine so the tests can exercise the real extraction
// against real log lines rather than a copy of it.
func observeMailLine(line string) (mailObservation, bool) {
	var obs mailObservation
	for _, p := range mailPatterns {
		m := p.Re.FindStringSubmatch(line)
		if len(m) >= 2 {
			obs = mailObservation{
				IP:       m[1],
				Reason:   p.Reason,
				Protocol: p.Protocol,
				Detail:   p.Detail,
			}
			break
		}
	}
	if obs.IP == "" {
		return obs, false
	}

	// Enrich only after a pattern matched, so a malformed line costs nothing:
	// these run on one line, a handful of times a second at worst.
	obs.User = firstSubmatch(line, mailUserPatterns)
	obs.Method = firstSubmatch(line, mailMethodPatterns)
	obs.Rcpt = firstSubmatch(line, []*regexp.Regexp{mailRcptPattern})
	if obs.Protocol == "" {
		obs.Protocol = firstSubmatch(line, []*regexp.Regexp{mailProtocolPattern})
	}

	// The Dovecot "(user,ip)" extractor picks up the address itself on lines
	// that omit the username. Never report the source IP as the targeted
	// mailbox.
	if obs.User == obs.IP {
		obs.User = ""
	}

	return obs, true
}

func (w *MailWatcher) processLine(line string) {
	// The queue line comes first because it is the only line that names the
	// envelope sender, and the delivery lines below are attributed with it.
	// Postfix writes it before any delivery attempt, so by the time a status=
	// line for that message arrives the sender is already known.
	if qid, sender, ok := observeMailSender(line); ok {
		w.noteSender(qid, sender)

		return
	}

	// The outbound tally reads every delivery line, successes included: it is
	// the denominator that makes a refusal count readable at all. It only
	// counts — no event, no ban, no dedup window, no whitelist. A delivered
	// message must never become an event.
	tallied := false
	if d, ok := observeMailDelivery(line); ok {
		w.recordDelivery(d)
		tallied = true
	}

	// Outbound refusal next and returning either way: a refusal line carries
	// an IP in the receiver's message ("IP [x] is listed on ...") that an
	// inbound pattern could otherwise match and treat as an attacker — ours.
	//
	// This gate is asked independently of the tally above rather than nested
	// inside it, so which lines produce a refusal EVENT is exactly what it was
	// before the tally existed. The two paths answer different questions and
	// neither may narrow the other.
	if r, ok := observeMailRefusal(line); ok {
		w.recordRefusal(r)

		return
	}

	// A delivery line is our own mail going out whatever its outcome, so a
	// success stops here instead of being offered to the inbound patterns.
	if tallied {
		return
	}

	obs, ok := observeMailLine(line)
	if !ok {
		return
	}

	if isPrivateIP(obs.IP) {
		return
	}

	w.recordAttempt(obs)
}

// recordRefusal reports one outbound refusal, deduplicated per (receiving
// host, SMTP code). Never bans, never counts toward the ban threshold, never
// consults the whitelist: none of those apply to a receiver refusing us.
func (w *MailWatcher) recordRefusal(r mailRefusal) {
	if w.onEvent == nil {
		return
	}

	now := time.Now()
	key := r.Host + "|" + r.Code + "|" + r.reasonKey()

	// `occurrences` means: delivery ATTEMPTS of this (host, code) since the
	// last one we reported, this one included. So a lone refusal after a quiet
	// spell reports 1, and a retry storm reports the size of the storm.
	// `messages` means how many distinct messages those attempts were for,
	// which is the smaller and more useful number.
	w.mu.Lock()
	if w.refusals == nil {
		w.refusals = map[string]*refusalWindow{}
	}
	w.pruneRefusalsLocked(now)
	win, seen := w.refusals[key]
	if !seen {
		win = &refusalWindow{first: now}
		win.noteMessage(r.QueueID)
		w.refusals[key] = win
		w.mu.Unlock()

		// A connection refusal has no queue id, so it contributes nothing to
		// the distinct-message count — which is the whole point: 3,636 of one
		// customer's 3,894 refusal lines were connection blocks, and counting
		// those as 3,636 refused messages would be the retry-inflation bug
		// again in a new disguise.
		firstMsgs := 0
		if r.QueueID != "" {
			firstMsgs = 1
		}
		go w.onEvent("", "mail_delivery_refused", "info", r.details(1, firstMsgs, false))

		return
	}

	win.note(r.QueueID)
	if now.Sub(win.first) <= mailRefusalDedupWindow {
		w.mu.Unlock()

		return
	}
	occurrences, messages, capped := win.count, len(win.msgs), win.capped
	win.first, win.count, win.msgs, win.capped = now, 0, nil, false
	w.mu.Unlock()

	// severity info: this is a reputation reading, not an attack on this box,
	// and it must not trip an alert rule written for critical events.
	go w.onEvent("", "mail_delivery_refused", "info", r.details(occurrences, messages, capped))
}

// pruneRefusalsLocked keeps the dedup table under mailRefusalMaxKeys. Expired
// windows go first; if that is not enough the table is emptied, which costs one
// window of deduplication and bounds memory for good. Caller holds w.mu.
func (w *MailWatcher) pruneRefusalsLocked(now time.Time) {
	if len(w.refusals) < mailRefusalMaxKeys {
		return
	}

	for k, win := range w.refusals {
		if now.Sub(win.first) > mailRefusalDedupWindow {
			delete(w.refusals, k)
		}
	}

	if len(w.refusals) >= mailRefusalMaxKeys {
		log.Printf("[mailwatcher] refusal dedup table full (%d keys), starting over", len(w.refusals))
		w.refusals = map[string]*refusalWindow{}
	}
}

// noteSender records which address queued a message, so a delivery line
// arriving later can be attributed to it. Never emits anything: a message
// being queued is not an event.
func (w *MailWatcher) noteSender(queueID, sender string) {
	if queueID == "" || sender == "" {
		return
	}

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.senders == nil {
		w.senders = map[string]string{}
	}
	if len(w.senders) >= mailSenderMaxKeys {
		log.Printf("[mailwatcher] sender table full (%d queue ids), starting over", len(w.senders))
		w.senders = map[string]string{}
	}
	w.senders[queueID] = strings.ToLower(sender)
}

// recordDelivery adds one delivery line to the tally. It never emits an
// event, never bans, never consults the whitelist and never touches the
// refusal dedup windows: this is counting, and the counts leave the agent in
// the heartbeat.
func (w *MailWatcher) recordDelivery(d mailDelivery) {
	w.mu.Lock()
	defer w.mu.Unlock()

	if w.delivery == nil {
		w.delivery = map[mailDeliveryKey]*deliveryTally{}
	}
	if w.deliveryStart.IsZero() {
		w.deliveryStart = time.Now()
	}

	key := mailDeliveryKey{Host: d.Host, Sender: w.senders[d.QueueID]}
	row, ok := w.delivery[key]
	if !ok {
		if len(w.delivery) >= mailDeliveryMaxRows {
			w.deliveryRowsCapped = true

			return
		}
		row = &deliveryTally{hostIP: d.HostIP}
		w.delivery[key] = row
	}
	row.attempts++

	// Without a queue id a retry cannot be told from a second message, and
	// counting the line as a message is the 51x overcount that made us choose
	// distinct messages as the unit in the first place. The attempt above
	// still counts: the line was real.
	if d.QueueID == "" {
		return
	}

	// The tally reads the queue id even on a connection-level refusal, where
	// the EVENT deliberately does not. The two are answering different
	// questions: the event must not claim a receiver refused a particular
	// message when it hung up before any was offered, while the tally only
	// needs to know that the message named on this line is one message and
	// not forty-one retries of it. Postfix will retry it, so counting it as
	// deferred at this host is what happened.
	//
	// Keyed on (message, receiving host) rather than the message alone. A
	// message accepted by one MX and deferred by the fallback is a success at
	// the first and a deferral at the second, and a multi-recipient message
	// delivered to two hosts is one delivery at each. Keying on the message
	// alone would move the count off a host that did take the mail.
	mkey := d.QueueID + "\x00" + d.Host
	prev, seen := w.deliveryMsgs[mkey]
	switch {
	case seen && prev.key == key && prev.status == d.Status:
		// A retry of something already counted in this state: the attempt is
		// counted, the message is not counted twice.
		return

	case seen:
		// The message moved — deferred, then delivered. Take it off the row
		// and state it was counted in, so the window reports it once.
		if old := w.delivery[prev.key]; old != nil {
			old.add(prev.status, -1)
		}

	default:
		if w.deliveryMsgs == nil {
			w.deliveryMsgs = map[string]mailMsgState{}
		}
		if len(w.deliveryMsgs) >= mailDeliveryMaxMessages {
			// Past the cap the message counts become floors and say so,
			// rather than being inflated by retries or silently dropped.
			w.deliveryMsgsCapped = true

			return
		}
	}

	w.deliveryMsgs[mkey] = mailMsgState{key: key, status: d.Status}
	row.add(d.Status, 1)
}

// FlushDelivery returns the outbound delivery tally accumulated since the
// last call and resets it, which is how a periodic heartbeat carries it. It
// is safe on a nil watcher, so a host with no mail server needs no guard at
// the call site and simply sends no block.
//
// The counts live in memory only, and an agent restart — a self-update is one
// — loses the interval in progress. That is a decision, not an oversight:
//
//   - At most one heartbeat interval is ever at risk, because the counters are
//     read and reset on every heartbeat.
//   - Persisting them would mean writing to disk on a customer's mail server
//     as fast as Postfix writes log lines, plus a crash-consistency problem,
//     to protect under a minute of a REPORTING aggregate.
//   - The loss is symmetric: sent, deferred and bounced disappear together,
//     so the rate — the number the product shows — stays correct and only the
//     absolute volume of that one minute is understated. A rate that survives
//     a restart is the property worth having here.
//
// For the same reason a heartbeat that fails to reach the panel loses its
// interval: the flush has already happened by the time the request is sent.
// Known, accepted, and the same symmetric loss.
func (w *MailWatcher) FlushDelivery() *mailwire.Delivery {
	if w == nil {
		return nil
	}

	now := time.Now()

	w.mu.Lock()
	rows := make([]mailwire.Row, 0, len(w.delivery))
	for key, t := range w.delivery {
		rows = append(rows, mailwire.Row{
			ReceivingHost: key.Host,
			ReceivingIP:   t.hostIP,
			Sender:        key.Sender,
			Sent:          t.sent,
			Deferred:      t.deferred,
			Bounced:       t.bounced,
			Attempts:      t.attempts,
		})
	}
	start := w.deliveryStart
	rowsCapped, msgsCapped := w.deliveryRowsCapped, w.deliveryMsgsCapped

	// deliveryMsgs resets with the counts, which means a message still
	// deferring across two heartbeats is counted as deferred in both. That is
	// the honest reading of a per-interval window — it was deferred in each —
	// and the alternative, carrying message state forward for ever, is an
	// unbounded table on a server whose mail is stuck.
	//
	// senders is NOT reset: see the field comment.
	w.delivery = map[mailDeliveryKey]*deliveryTally{}
	w.deliveryMsgs = map[string]mailMsgState{}
	w.deliveryStart = now
	w.deliveryRowsCapped, w.deliveryMsgsCapped = false, false
	w.mu.Unlock()

	// Heaviest pair first, then by name: Go randomises map iteration, and a
	// payload whose rows shuffle between heartbeats is harder to diff, harder
	// to test, and loses the mail that matters first if anything truncates it.
	sort.Slice(rows, func(i, j int) bool {
		if rows[i].Attempts != rows[j].Attempts {
			return rows[i].Attempts > rows[j].Attempts
		}
		if rows[i].ReceivingHost != rows[j].ReceivingHost {
			return rows[i].ReceivingHost < rows[j].ReceivingHost
		}

		return rows[i].Sender < rows[j].Sender
	})

	window := 0
	if !start.IsZero() && now.After(start) {
		window = int(now.Sub(start).Round(time.Second) / time.Second)
	}

	return &mailwire.Delivery{
		WindowSeconds:  window,
		Rows:           rows,
		RowsCapped:     rowsCapped,
		MessagesCapped: msgsCapped,
	}
}

func (w *MailWatcher) recordAttempt(obs mailObservation) {
	now := time.Now()
	ip, reason := obs.IP, obs.Reason

	w.mu.Lock()
	defer w.mu.Unlock()

	if w.banned[ip] {
		return
	}

	if w.isWhitelisted(ip) {
		return
	}

	if w.pairsWithNamedDovecotLine(obs, now) {
		return
	}

	// Geoblocking — immediate ban
	if w.checkIP != nil {
		if banReason := w.checkIP(ip); banReason != "" {
			w.banned[ip] = true
			if w.monitorMode {
				if w.onEvent != nil {
					d := obs.details(1)
					// The geoblock reason is why we acted, which is not the
					// same fact as why the line was suspicious.
					d["geoblock_reason"] = banReason
					go w.onEvent(ip, reason, "critical", d)
				}
			} else {
				go w.onBan(ip, banReason, 1)
			}
			return
		}
	}

	// Count this attempt before reporting, so `attempts` in the payload is the
	// number within the window including this one. The order change is only
	// that: the same single append and the same threshold comparison decide a
	// ban exactly as before.
	var recent []time.Time
	for _, t := range w.attempts[ip] {
		if now.Sub(t) <= w.window {
			recent = append(recent, t)
		}
	}

	recent = append(recent, now)
	w.attempts[ip] = recent

	// Report event for monitor mode or event tracking
	if w.onEvent != nil {
		severity := "warning"
		if reason == "mail_brute_force" {
			severity = "critical"
		}
		go w.onEvent(ip, reason, severity, obs.details(len(recent)))
	}

	if len(recent) >= w.threshold {
		w.banned[ip] = true
		count := len(recent)
		if w.monitorMode {
			// Already reported event above
		} else {
			go w.onBan(ip, reason, count)
		}
	}
}

// smtpPairWindow is how long a Dovecot auth failure waits for the Postfix
// warning about the same attempt. Postfix emits its line as soon as the auth
// socket answers, so the gap is sub-second; a few seconds is slack for a loaded
// box and a log that interleaves, not a guess at a rate.
const smtpPairWindow = 5 * time.Second

// pairsWithNamedDovecotLine reports whether this observation is the second log
// line describing one failed SMTP AUTH, and should therefore not be counted
// again.
//
// When Dovecot is Postfix's SASL backend a single failure is written twice: by
// the Dovecot auth worker, which names the mailbox, and by Postfix, which can
// not. Until we started reading the auth-worker line only the Postfix half was
// seen and one attempt counted once. Reading both without pairing them would
// count every attempt twice, and an IP would reach a 5-attempt ban threshold on
// its third real try.
//
// Pairing is one-for-one rather than time-bucketed, so an attacker making ten
// attempts a second still has ten attempts counted, not one.
//
// Caller must hold w.mu.
func (w *MailWatcher) pairsWithNamedDovecotLine(obs mailObservation, now time.Time) bool {
	if obs.Reason != "mail_brute_force" {
		return false
	}

	// Drop anything too old to belong to a live attempt.
	live := w.namedSMTP[obs.IP][:0]
	for _, t := range w.namedSMTP[obs.IP] {
		if now.Sub(t) <= smtpPairWindow {
			live = append(live, t)
		}
	}

	switch {
	// The Dovecot half: counted, and left waiting for its Postfix echo.
	//
	// An empty protocol is the condition that matters, not merely "not smtp".
	// Postfix reaches Dovecot over the auth socket, and lines from that path
	// carry no service token; an imap-login failure says "imap" and is a
	// different attempt that must never suppress an SMTP one.
	case obs.User != "" && obs.Protocol == "":
		w.namedSMTP[obs.IP] = append(live, now)
		return false

	// The Postfix half: if a named line is waiting, this is its echo.
	//
	// Keyed on the protocol alone. It used to also require obs.User == "", on
	// the assumption that the Postfix warning never names the account — the
	// same false assumption that kept us from reading sasl_username in the
	// first place. Once we started reading it, the echo arrived carrying a user
	// and stopped matching this case, so both halves of one failure were
	// counted: a single SMTP AUTH failure became two attempts, and a threshold
	// of five banned on the third real try.
	//
	// Measured on the reporting MSP's server: 312 of 341 SMTP AUTH failures in
	// seven days carry sasl_username, so this was the common path, not an edge
	// case. The pre-v1.4.97 behaviour was correct only because the field we
	// now read was being thrown away.
	case obs.Protocol == "smtp":
		if len(live) > 0 {
			w.namedSMTP[obs.IP] = live[1:]
			return true
		}
	}

	if len(live) == 0 {
		delete(w.namedSMTP, obs.IP)
	} else {
		w.namedSMTP[obs.IP] = live
	}

	return false
}
