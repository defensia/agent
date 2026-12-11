// Package mailsender answers one question, read-only: which IP addresses does
// this host send mail from?
//
// It exists because the mail reputation card watches ONE address per server —
// the source address of the agent's own HTTPS heartbeat — and that address is
// only the right one when the host has a single route out. On a host that sends
// mail per client domain it can be an address that sends no mail at all: the
// hosting estate's own identity, while the mail a brand's customers receive
// leaves from a different bound address entirely. A reputation card that is
// clean for one of those says nothing about the other, so the gap is not a gap
// in coverage of one customer's server, it is a gap between two end customers
// on the same server.
//
// The parser in internal/watcher already learns a sending address the other
// way, from the receiver's own words in a refusal. That works — measured on 20
// real refusal lines, the 4 that named our sending address were exactly the 4
// reputation refusals, because a missing mailbox or a denied relay is not about
// us and names nothing — but it is reactive. An address nobody has complained
// about yet is invisible, which is the wrong time to find out it exists.
//
// So this package reads the two PROACTIVE sources, and keeps them apart:
//
//   - the host's interfaces: complete at host level, says nothing about mail.
//     Every address here is a CANDIDATE.
//   - what Postfix actually binds: narrow, and authoritative. Every address
//     here is a CONFIRMED sender.
//
// Keeping them apart is the point of the package rather than a detail of it. A
// candidate presented as confirmed puts a reputation card on an address that
// sends nothing, which is a new version of the bug this is meant to fix: a card
// that answers confidently about the wrong address.
//
// Everything here is read-only. The agent runs as root on customer servers, so
// the only commands are `postconf -n` and `postconf -M`, with fixed argv, never
// through a shell, and never anything that writes. Nothing in here changes a
// mail configuration, and nothing in here is on the wire.
package mailsender

import (
	"context"
	"fmt"
	"log"
	"net"
	"os/exec"
	"sort"
	"time"
)

// Provenance says HOW we know an address belongs to this host's outbound mail.
// It is not a confidence score; the three values are different kinds of
// evidence, and only two of them are evidence about mail at all.
type Provenance string

const (
	// FromInterface: the address is configured on an interface that is up. The
	// host COULD send from it. Nothing here says it does — a web server, a
	// database replica and an unused failover address all look identical from
	// here. This is a candidate, and the caller must treat it as one.
	FromInterface Provenance = "interface"

	// FromPostfixTransport: a transport in master.cf carries an explicit
	// `-o smtp_bind_address=` (or `smtp_bind_address6=`) override, so mail
	// routed to that transport leaves from this address. Confirmed.
	FromPostfixTransport Provenance = "postfix_transport"

	// FromPostfixBind: main.cf's own smtp_bind_address / smtp_bind_address6
	// resolved to this address, so it is the source address for every delivery
	// that no transport override redirects. Confirmed, and the broadest claim
	// of the three.
	FromPostfixBind Provenance = "postfix_bind"
)

// Confirmed reports whether this provenance is evidence about mail rather than
// evidence about the host. Only Postfix's own resolved configuration confirms a
// sender; an interface address never does, however plausible it looks.
func (p Provenance) Confirmed() bool {
	return p == FromPostfixBind || p == FromPostfixTransport
}

// rank orders provenance from weakest evidence to strongest, and is only used
// to decide which one survives when the same address arrives from more than one
// source. A global bind outranks a transport override because it describes every
// delivery rather than the subset routed to one transport, and both outrank an
// interface address, which describes no delivery at all.
func (p Provenance) rank() int {
	switch p {
	case FromPostfixBind:
		return 3
	case FromPostfixTransport:
		return 2
	case FromInterface:
		return 1
	default:
		return 0
	}
}

// SendingAddress is one address this host may send mail from, carrying how we
// know. The provenance is not decoration: the caller needs it to tell a
// candidate from a sender before it puts a reputation card on anything.
type SendingAddress struct {
	// IP in canonical textual form (net.IP.String(): IPv6 lowercased and
	// compressed, an IPv4-mapped address collapsed to its dotted quad).
	IP string

	Provenance Provenance

	// Device is the interface the address was found on, when Provenance is
	// FromInterface. Empty otherwise.
	Device string

	// Transport is the master.cf service that carries the bind override, when
	// Provenance is FromPostfixTransport. Empty otherwise.
	Transport string
}

// Confirmed reports whether Postfix's own configuration names this address as a
// sender, as opposed to the host merely having it configured.
func (a SendingAddress) Confirmed() bool { return a.Provenance.Confirmed() }

// Test seams. Production always uses the real implementations; tests replace
// these so the suite needs neither Postfix nor a particular host network.
var (
	lookPath        = exec.LookPath
	hostInterfaces  = realHostInterfaces
	runCmd          = realRun
	postconfTimeout = 5 * time.Second // per command; see postconf.go
)

// hostInterface is one network interface reduced to the three things this
// package needs, so that enumeration can be faked in a test.
//
// The seam is here rather than at net.Interfaces because net.Interface.Addrs()
// is a method that goes to the kernel by interface index: a fake list of
// net.Interface values would still ask the real host for its addresses, and the
// suite would then pass or fail depending on whose laptop it ran on.
type hostInterface struct {
	Name  string
	Flags net.Flags
	Addrs []net.IP
}

// realHostInterfaces is the only part of interface enumeration that talks to
// the OS, kept deliberately thin for that reason.
func realHostInterfaces() ([]hostInterface, error) {
	ifaces, err := net.Interfaces()
	if err != nil {
		return nil, err
	}

	out := make([]hostInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		h := hostInterface{Name: iface.Name, Flags: iface.Flags}

		addrs, err := iface.Addrs()
		if err != nil {
			// One interface we cannot read must not cost us the others: a
			// transient failure on the veth of a container that is going away
			// is not a reason to report nothing for the host.
			log.Printf("[mailsender] could not read addresses of %s: %v", iface.Name, err)
			out = append(out, h)
			continue
		}

		for _, addr := range addrs {
			if ip := addrIP(addr); ip != nil {
				h.Addrs = append(h.Addrs, ip)
			}
		}
		out = append(out, h)
	}

	return out, nil
}

// realRun executes name with args under its own timeout, derived from the
// caller's context so a cancelled caller cancels the command too.
//
// WaitDelay is set because the deadline is not the whole story: a preflight on
// one customer's host was killed by the host itself after 3-7 seconds, so a
// command here can die, hang, or leave a child holding stdout open, and none of
// those may become a stalled goroutine inside the agent.
func realRun(parent context.Context, d time.Duration, name string, args ...string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(parent, d)
	defer cancel()

	cmd := exec.CommandContext(ctx, name, args...)
	cmd.WaitDelay = 2 * time.Second

	// Output() and not CombinedOutput(): postconf writes its warnings and its
	// fatal errors to stderr, and folding those into the stream we parse would
	// put a line of prose where a `name = value` pair belongs.
	out, err := cmd.Output()
	if ctx.Err() == context.DeadlineExceeded {
		return out, fmt.Errorf("%s timed out after %s: %w", name, d, ctx.Err())
	}
	return out, err
}

// Addresses reports every address this host may send mail from, strongest
// evidence first, with each address appearing once.
//
// An empty result is a correct answer and not an error: a host with no Postfix,
// or with Postfix and no mail, genuinely has nothing to report. The error
// return is reserved for the case where we could not look at all — neither
// source produced anything AND enumerating the host's own interfaces failed,
// which is the only outcome a caller cannot distinguish from "nothing here".
//
// Degrading quietly is deliberate in every other case: no Postfix, no postconf
// on PATH, a postconf that exits non-zero, a postconf that prints something we
// cannot parse. Each of those costs us the confirmed senders and leaves the
// candidates, which is strictly better than the single heartbeat address the
// reputation card uses today, and far better than refusing to answer.
func Addresses(ctx context.Context) ([]SendingAddress, error) {
	// Check before spending anything. A caller whose context is already done
	// gets its own error back rather than a list we would have to pretend is
	// complete.
	if err := ctx.Err(); err != nil {
		return nil, fmt.Errorf("mailsender: %w", err)
	}

	confirmed := postfixSenders(ctx)

	candidates, ifaceErr := interfaceCandidates()
	if ifaceErr != nil {
		if len(confirmed) == 0 {
			return nil, fmt.Errorf("mailsender: no sending address could be determined: %w", ifaceErr)
		}
		// Postfix told us what it binds, which is the better answer anyway.
		log.Printf("[mailsender] could not enumerate interfaces (%v) — reporting %d confirmed sender(s) only", ifaceErr, len(confirmed))
	}

	return merge(append(confirmed, candidates...)), nil
}

// interfaceCandidates returns every usable address on every interface that is
// up. These are candidates, never senders.
//
// Interfaces that are down are skipped: an address that cannot carry a packet
// cannot carry mail, and reporting one would invite a reputation lookup on an
// address that has never sent anything. Loopback interfaces are skipped for the
// same reason, and usable() drops the individual addresses that are not
// routable even on an interface that is.
func interfaceCandidates() ([]SendingAddress, error) {
	ifaces, err := hostInterfaces()
	if err != nil {
		return nil, err
	}

	var out []SendingAddress
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}

		for _, ip := range iface.Addrs {
			if !usable(ip) {
				continue
			}
			out = append(out, SendingAddress{
				IP:         ip.String(),
				Provenance: FromInterface,
				Device:     iface.Name,
			})
		}
	}

	return out, nil
}

// addrIP pulls the IP out of the two concrete types net.Addr can be here,
// returning nil for anything else.
func addrIP(addr net.Addr) net.IP {
	switch v := addr.(type) {
	case *net.IPNet:
		return v.IP
	case *net.IPAddr:
		return v.IP
	default:
		return nil
	}
}

// usable reports whether an address could plausibly be the source of mail
// leaving this host, in either family.
//
// Loopback, link-local and the unspecified address are excluded because no mail
// reaches the internet from them. Multicast is excluded because it is not a
// source address at all.
//
// Addresses in the private ranges (and IPv6 ULAs) are deliberately KEPT. A host
// behind NAT binds Postfix to a private address and the world sees the NAT
// address instead, so dropping them would hide the only sender configured on
// such a host — and when Postfix names one explicitly, that is a fact about
// where mail leaves from, whatever the receiver ends up seeing. Whether a
// non-public address is worth a reputation lookup is a decision for the caller,
// which knows what it is going to do with it; this package's job is to not lose
// it.
func usable(ip net.IP) bool {
	if ip == nil || ip.IsUnspecified() {
		return false
	}
	return !ip.IsLoopback() &&
		!ip.IsLinkLocalUnicast() &&
		!ip.IsLinkLocalMulticast() &&
		!ip.IsInterfaceLocalMulticast() &&
		!ip.IsMulticast()
}

// merge collapses duplicates by canonical IP, keeping the strongest provenance,
// and returns a deterministic order: confirmed senders first, then candidates,
// each group sorted by address.
//
// The collapse matters for correctness and not only for tidiness. A bound
// sending address is nearly always also configured on an interface, so it
// arrives from both sources; reporting it twice would put two reputation cards
// on one address, and reporting only the interface copy would quietly demote a
// confirmed sender to a candidate.
func merge(all []SendingAddress) []SendingAddress {
	best := make(map[string]SendingAddress, len(all))
	for _, a := range all {
		if a.IP == "" {
			continue
		}
		if cur, seen := best[a.IP]; seen && cur.Provenance.rank() >= a.Provenance.rank() {
			continue
		}
		best[a.IP] = a
	}

	out := make([]SendingAddress, 0, len(best))
	for _, a := range best {
		out = append(out, a)
	}

	sort.Slice(out, func(i, j int) bool {
		ri, rj := out[i].Provenance.rank(), out[j].Provenance.rank()
		if ri != rj {
			return ri > rj
		}
		return out[i].IP < out[j].IP
	})

	return out
}
