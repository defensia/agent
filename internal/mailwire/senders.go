package mailwire

import "encoding/json"

// Senders is the set of addresses this host can send mail from, each carrying
// how we know about it.
//
// It exists because the mail reputation card watches ONE address per server —
// the source address of the agent's own HTTPS heartbeat — and that address is
// only the right one when the host has a single route out. On a host that sends
// mail per client domain it can be an address that sends no mail at all: the
// hosting estate's own identity, while the mail a brand's customers receive
// leaves from a different bound address entirely. A card that is clean for one
// of those says nothing about the other, so the gap is not a gap in one
// customer's coverage, it is a gap between two end customers sharing a server.
//
// Like Delivery, this is an AGGREGATE carried by the heartbeat rather than
// events: it is a description of a configuration, not an occurrence, and it
// changes about as often as someone edits Postfix's configuration.
//
// The agent does not re-derive it per heartbeat. Reading it costs two
// subprocesses (`postconf -n` and `postconf -M`), so it is cached and
// refreshed on a long interval, and CheckedAt says when the answer was last
// taken from the host rather than from that cache.
type Senders struct {
	// CheckedAt is when the host itself last answered, RFC3339 in UTC. It is
	// not the heartbeat's own timestamp: this block is cached between
	// refreshes, and an operator looking at a reputation card needs to know
	// whether the address under it was confirmed minutes or hours ago.
	CheckedAt string `json:"checked_at"`

	// Stale says the most recent attempt to re-read the host failed and the
	// addresses below are the previous answer, still being reported.
	//
	// Reporting the previous answer is the point. The alternative — dropping
	// the block on a failed read — makes a host's sending addresses vanish and
	// come back on alternate heartbeats, and the panel cannot tell that apart
	// from addresses genuinely appearing and disappearing. A reputation card
	// that flickers is worse than one that is an hour out of date and says so.
	Stale bool `json:"stale,omitempty"`

	// Addresses is always a list, never null, even when the host has none.
	//
	// An empty list is a real reading — "we asked this mail host and it has no
	// usable sending address" — and it must stay distinguishable from the
	// whole block being absent, which means this host runs no mail service, or
	// has never answered, or is running an agent too old to report at all. The
	// precedent is Delivery.Rows above, and the cautionary tale is the same:
	// requests_analyzed is a bare counter that reads 0 on all 80 agents in
	// production, and nothing in the payload can say whether that 0 is no
	// traffic or no reporting.
	Addresses []SenderAddress `json:"addresses"`

	// AddressesCapped says the host had more addresses than the agent will
	// report, so the list above is a subset. Confirmed senders are never the
	// part dropped — they sort first and there are only ever a handful — so
	// what a capped list loses is candidates.
	//
	// The cap exists because this block is re-sent on every heartbeat and a
	// shared host can have a hundred addresses configured. The same instinct
	// as RowsCapped above: past a limit, say the reading is partial instead of
	// growing the payload on somebody's server.
	AddressesCapped bool `json:"addresses_capped,omitempty"`
}

// MarshalJSON normalises nil Addresses to an empty (non-null) list, so the
// panel never has to tell `"addresses": null` apart from a host with none.
func (s Senders) MarshalJSON() ([]byte, error) {
	type alias Senders

	out := alias(s)
	if out.Addresses == nil {
		out.Addresses = []SenderAddress{}
	}

	return json.Marshal(out)
}

// SenderAddress is one address this host may send mail from, and the evidence
// for it.
//
// Confirmed is the field that decides whether this address is worth a
// reputation card, and it is carried explicitly rather than left for the panel
// to derive from Provenance. The two are not redundant: Provenance says what
// kind of evidence we have and will grow new values as the agent learns new
// sources, while Confirmed is the one boolean a panel that has never heard of
// a new provenance value can still gate on. A candidate rendered as a
// confirmed sender puts a card on an address that sends nothing, which is a
// new version of the bug this block exists to fix — a card answering
// confidently about the wrong address.
type SenderAddress struct {
	// IP in canonical textual form: IPv6 lowercased and compressed, an
	// IPv4-mapped address collapsed to its dotted quad. Each address appears
	// once, carrying its strongest evidence.
	IP string `json:"ip"`

	// Provenance is how we know, and the values are kinds of evidence rather
	// than a confidence score:
	//
	//   postfix_bind       main.cf's own smtp_bind_address/smtp_bind_address6,
	//                      the source address for every delivery no transport
	//                      redirects. Confirmed, and the broadest claim.
	//   postfix_transport  a master.cf transport carries an explicit
	//                      `-o smtp_bind_address=` override, so mail routed
	//                      there leaves from this address. Confirmed.
	//   interface          the address is configured on an interface that is
	//                      up. The host COULD send from it; nothing here says
	//                      it does. A web server, a database replica and an
	//                      unused failover address all look identical from
	//                      here. A CANDIDATE, never a sender.
	Provenance string `json:"provenance"`

	// Confirmed reports whether Postfix's own resolved configuration names
	// this address as a sender, as opposed to the host merely having it
	// configured. Only the two postfix_* provenances confirm anything; an
	// interface address never does, however plausible it looks.
	Confirmed bool `json:"confirmed"`

	// Device is the interface the address was found on, for an interface
	// candidate. Empty otherwise.
	Device string `json:"device,omitempty"`

	// Transport is the master.cf service carrying the bind override, for a
	// postfix_transport sender — `smtp/unix` style, so two transports that
	// differ only by type stay distinguishable. Empty otherwise. It is worth
	// carrying because on a multi-brand host it names WHICH identity the
	// address belongs to, which is the question the operator is really asking.
	Transport string `json:"transport,omitempty"`
}
