// Package mailwire defines the JSON wire types for the heartbeat's mail
// blocks, shared between the packages that produce them — internal/watcher,
// which tails the mail log and tallies outbound deliveries, and the sending-
// address discovery in internal/mailsender — and internal/api, which marshals
// the heartbeat payload. It is a leaf package (stdlib only) so no producer and
// internal/api ever have to import each other, the same reason
// internal/csfsotwire exists.
//
// Delivery, below, is the per-interval delivery tally. Senders, in senders.go,
// is the set of addresses the host sends that mail from.
package mailwire

import "encoding/json"

// Delivery is this server's outbound mail delivery tally for one heartbeat
// interval: how much mail each receiver took, and how much it turned away.
//
// It exists because a refusal count on its own cannot be read. "8 refused" is
// an ordinary morning on a server that sent 420 messages and a server-down
// emergency on one that sent 11, and until this block the panel showed the
// same 8 for both. Postfix writes the successes on the same lines, in the same
// format, in the file the agent already tails — we parsed only the failures
// and threw the denominator away. The customer this feature was built with had
// to work her own rate out by hand from her log.
//
// It is an AGGREGATE carried by the heartbeat, and deliberately not events. A
// delivered message is not a security event, and one event per delivered
// message would make this the largest table in the product by an order of
// magnitude — bot_crawl, at one event per occurrence, is already 64% of the
// events table on its own.
type Delivery struct {
	// WindowSeconds is how long the counts below were accumulated over,
	// measured between flushes rather than assumed to be the heartbeat
	// period. A heartbeat that slips, or an agent that restarted mid-interval,
	// produces a shorter window, and a rate computed against a 60 that never
	// happened would be wrong in the direction that looks like trouble.
	WindowSeconds int `json:"window_seconds"`

	// Rows is always a list, never null, even on a server that sent nothing
	// at all in the window. An empty list is a real reading — "the mail
	// watcher is running and saw no outbound mail" — and it is what tells a
	// quiet server apart from an agent too old to report at all, which omits
	// the whole block. That distinction is the point: requests_analyzed is a
	// bare counter that reads 0 on all 80 agents in production, and nothing in
	// the payload can say whether that means no traffic or no reporting.
	Rows []Row `json:"rows"`

	// RowsCapped says the window held more (receiving host, sender) pairs than
	// the agent will track, so the rows present are a subset and the totals
	// across them are floors. A rate within a row is still correct.
	RowsCapped bool `json:"rows_capped,omitempty"`

	// MessagesCapped says the distinct-message table filled up, so a message
	// seen after that point was counted as an attempt but not as a message.
	// Every message count in this block is then a floor and says so, rather
	// than being reported as exact.
	MessagesCapped bool `json:"messages_capped,omitempty"`
}

// MarshalJSON normalises nil Rows to an empty (non-null) list, so the panel
// never has to tell `"rows": null` apart from a quiet window.
func (d Delivery) MarshalJSON() ([]byte, error) {
	type alias Delivery

	out := alias(d)
	if out.Rows == nil {
		out.Rows = []Row{}
	}

	return json.Marshal(out)
}

// Row is one (receiving host, sending address) pair's tally.
//
// Sent, Deferred and Bounced count DISTINCT MESSAGES per receiving host, not
// log lines, and the difference is the whole reason the previous version of
// this feature reported a wrong number. Postfix writes one line per delivery
// ATTEMPT, so a message deferred and retried forty-one times writes forty-one
// deferred lines: the customer who reported this parser's first bug counted
// his own log by line and got 4,850 refusals where there were 94 messages, a
// 51x overcount, and caught it himself. Attempts is kept beside them for the
// cases where retry pressure is the thing worth seeing.
//
// A message moves between the three as its state changes within the window: a
// message that defers twice and then goes through is deferred until the
// delivery lands and then sent, counted once, never twice.
type Row struct {
	// ReceivingHost is the relay Postfix handed the message to, as it names
	// it in the log. Local deliveries never appear here: mail landing in a
	// mailbox on this box says nothing about how the internet sees us, and
	// counting it would bury the outbound rate under inbound volume on any
	// server that also receives mail.
	ReceivingHost string `json:"receiving_host"`

	// ReceivingIP is that relay's address, when the line carried one.
	ReceivingIP string `json:"receiving_ip,omitempty"`

	// Sender is the envelope sender the message was queued with, which is
	// absent when the agent never saw the queue line that names it (it starts
	// mid-log, or the correlation table was full). Empty means "not known for
	// these messages", never "no sender".
	//
	// It is the address, not just its domain, because the question a sender
	// actually asks is which of THEIR OWN sending identities a receiver is
	// turning away — the customer who asked for this has two aliases on one
	// domain, and a per-domain figure cannot answer it. That is also why this
	// is not the same privacy call as the recipient addresses the refusal
	// event deliberately reduces to a domain: those belong to third parties,
	// this one is the operator's own mailbox on the operator's own server.
	Sender string `json:"sender,omitempty"`

	// Sent, Deferred and Bounced are distinct messages in each state at the
	// end of the window. Deferred is not a failure yet — Postfix will retry —
	// but it is not delivered either, and a server whose mail is all deferring
	// is in trouble that a sent/bounced split alone would hide.
	Sent     int `json:"sent"`
	Deferred int `json:"deferred"`
	Bounced  int `json:"bounced"`

	// Attempts is every delivery line seen for this pair, successes included.
	// Attempts far above Sent+Deferred+Bounced is a retry storm.
	Attempts int `json:"attempts"`
}
