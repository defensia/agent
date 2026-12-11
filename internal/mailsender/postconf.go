package mailsender

import (
	"context"
	"log"
	"net"
	"strings"
)

// The Postfix side of the package: the authoritative answer to "what does this
// host send mail from", and the only source here that confirms anything.
//
// It is read through postconf and not by reading main.cf or master.cf, and that
// is a firm constraint rather than a preference. postconf prints RESOLVED
// values: defaults filled in, $parameter references expanded, continuation
// lines joined, include directives already followed. Hand-parsing the files
// means reimplementing all of that to arrive at the same two numbers, with far
// more surface to get wrong and no way to notice when we have.
//
// Two commands, both read-only, both fixed argv:
//
//	postconf -n   main.cf as Postfix sees it, one `name = value` per line
//	postconf -M   master.cf as Postfix sees it, one service per line
const (
	postconfBinary = "postconf"

	keyBind      = "smtp_bind_address"
	keyBind6     = "smtp_bind_address6"
	keySenderMap = "sender_dependent_default_transport_maps"

	// The override as it appears in a master.cf command line. Postfix accepts
	// it as two arguments (`-o smtp_bind_address=203.0.113.7`) or one
	// (`-osmtp_bind_address=203.0.113.7`), and postconf -M prints back
	// whichever the operator wrote, so both forms are handled below.
	overrideFlag = "-o"
)

// postconfPaths are tried when postconf is not on PATH. The agent runs under
// systemd, whose PATH does not always include the sbin directories where mail
// administration tools live, and "not on PATH" would otherwise be reported as
// "this host sends no mail" on a host that sends plenty.
var postconfPaths = []string{
	"/usr/sbin/postconf",
	"/usr/local/sbin/postconf",
	"/usr/bin/postconf",
}

// postfixSenders returns the addresses Postfix is configured to send from.
//
// It never returns an error. Every failure here — no Postfix, no postconf, a
// postconf that exits non-zero, output we cannot parse — means the same thing
// to the caller: we have no confirmed senders, only candidates. Which failure
// it was belongs in the log, not in the return value, because there is nothing
// different for the caller to do about any of them.
func postfixSenders(ctx context.Context) []SendingAddress {
	bin, ok := postconfPath()
	if !ok {
		// The overwhelmingly common case on a web server, and not worth a
		// warning: most hosts we protect have no Postfix at all. It is also
		// what a containerised agent sees, since the host's postconf is not
		// ours to execute from inside our own mount namespace.
		return nil
	}

	// The two commands are read independently on purpose. main.cf failing is no
	// reason to skip master.cf: the per-transport binds are the ones a
	// multi-brand host actually sends from, so they are the half we least want
	// to lose, and one more bounded read-only command is a cheap way to keep
	// them.
	var senders []SendingAddress

	if out, err := runCmd(ctx, postconfTimeout, bin, "-n"); err != nil {
		log.Printf("[mailsender] %s -n failed (%v) — main.cf bind addresses not read", bin, err)
	} else {
		params := parseParams(string(out))

		for _, key := range []string{keyBind, keyBind6} {
			if ip, ok := parseBindAddress(params[key]); ok {
				senders = append(senders, SendingAddress{IP: ip.String(), Provenance: FromPostfixBind})
			}
		}

		// sender_dependent_default_transport_maps is the reason this host may
		// have more than one sending identity at all: it routes mail to a
		// different transport depending on who it is from. Its VALUE is a
		// lookup table (`hash:/etc/postfix/sender_transport`), so the transport
		// names live in a file — and opening that file would be the
		// hand-parsing this package refuses to do.
		//
		// We do not need it. A transport that carries a bind override sends
		// from that address whatever routes to it, so harvesting the overrides
		// from master.cf finds the same addresses without reading a map. The
		// map is therefore logged as the signal it is — per-sender routing is
		// in play — and is not a precondition for the harvest below.
		if params[keySenderMap] != "" {
			log.Printf("[mailsender] sender-dependent transport routing is configured; reading per-transport bind overrides")
		}
	}

	return append(senders, transportSenders(ctx, bin)...)
}

// transportSenders returns the addresses bound by individual master.cf
// transports. These are what a multi-brand host actually uses: one transport per
// client identity, each pinned to its own address with -o smtp_bind_address.
func transportSenders(ctx context.Context, bin string) []SendingAddress {
	out, err := runCmd(ctx, postconfTimeout, bin, "-M")
	if err != nil {
		log.Printf("[mailsender] %s -M failed (%v) — per-transport bind overrides not read", bin, err)
		return nil
	}

	var senders []SendingAddress
	for _, line := range strings.Split(string(out), "\n") {
		service, overrides := parseMasterLine(line)
		if service == "" {
			continue
		}
		for _, value := range overrides {
			if ip, ok := parseBindAddress(value); ok {
				senders = append(senders, SendingAddress{
					IP:         ip.String(),
					Provenance: FromPostfixTransport,
					Transport:  service,
				})
			}
		}
	}

	return senders
}

// postconfPath locates the postconf binary, PATH first, then the usual
// locations. The second argument reports whether anything was found; an empty
// first argument always means Postfix is not here as far as we can tell.
func postconfPath() (string, bool) {
	if p, err := lookPath(postconfBinary); err == nil {
		return p, true
	}
	for _, candidate := range postconfPaths {
		if p, err := lookPath(candidate); err == nil {
			return p, true
		}
	}
	return "", false
}

// parseParams reads `postconf -n` output into a map.
//
// Lines that do not contain "=" are skipped, which is also what makes garbage
// harmless: a page of anything that is not key/value pairs yields an empty map,
// the caller finds no bind address, and the host reports candidates only.
//
// Continuation lines — which begin with whitespace — are skipped rather than
// merged. Every parameter this package reads holds a single IP address, so a
// wrapped value is by definition not one of ours, and merging one could only
// append a stray token to a neighbouring parameter.
func parseParams(out string) map[string]string {
	params := make(map[string]string)

	for _, line := range strings.Split(out, "\n") {
		if line == "" || strings.HasPrefix(line, " ") || strings.HasPrefix(line, "\t") {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		params[strings.TrimSpace(key)] = strings.TrimSpace(value)
	}

	return params
}

// parseMasterLine reads one line of `postconf -M` output, returning the service
// name and the values of any smtp_bind_address/smtp_bind_address6 overrides on
// its command line.
//
// The format is the master.cf one with whitespace normalised and continuations
// already joined: eight fixed fields (service, type, private, unpriv, chroot,
// wakeup, maxproc) followed by the command and its arguments. A line shorter
// than that is a comment, a blank, or something we do not understand, and is
// skipped — the service name comes back empty and the caller moves on.
func parseMasterLine(line string) (service string, overrides []string) {
	fields := strings.Fields(line)
	const fixedFields = 7 // service type private unpriv chroot wakeup maxproc
	if len(fields) <= fixedFields || strings.HasPrefix(fields[0], "#") {
		return "", nil
	}

	// The service as Postfix names it, `smtp/unix` style, so two transports
	// that differ only by type stay distinguishable.
	service = fields[0] + "/" + fields[1]

	args := fields[fixedFields:]
	for i := 0; i < len(args); i++ {
		arg := args[i]

		// `-o key=value`: the override is the NEXT argument.
		if arg == overrideFlag {
			if i+1 < len(args) {
				i++
				if value, ok := bindOverride(args[i]); ok {
					overrides = append(overrides, value)
				}
			}
			continue
		}

		// `-okey=value`, and the bare `key=value` that appears when an
		// operator wrote the override without its flag.
		if value, ok := bindOverride(strings.TrimPrefix(arg, overrideFlag)); ok {
			overrides = append(overrides, value)
		}
	}

	return service, overrides
}

// bindOverride reports whether arg is a smtp_bind_address or
// smtp_bind_address6 assignment, and returns its right-hand side.
func bindOverride(arg string) (string, bool) {
	key, value, found := strings.Cut(arg, "=")
	if !found {
		return "", false
	}
	switch strings.TrimSpace(key) {
	case keyBind, keyBind6:
		return strings.TrimSpace(value), true
	default:
		return "", false
	}
}

// parseBindAddress turns a configured bind value into an IP address.
//
// Postfix documents these parameters as taking a numerical address, so a value
// that will not parse is a misconfiguration (or a hostname someone expected to
// be resolved) and is dropped with a warning rather than guessed at: a
// reputation card is only worth having if the address on it is the address that
// sends.
//
// An empty value is normal and silent. `postconf -n` prints only parameters
// that differ from their default, and the default for both is empty — which is
// Postfix saying it binds nothing and lets the kernel pick the source address
// per route. That is precisely the case where the heartbeat's source address
// was a reasonable proxy, and precisely the case where it stops being one as
// soon as the host has more than one route out.
//
// Square brackets are stripped because `[2001:db8::25]` is how an IPv6 address
// is written in most other Postfix settings, and an operator who writes it that
// way here has made an understandable mistake about a real address rather than
// named a different one.
func parseBindAddress(value string) (net.IP, bool) {
	value = strings.TrimSpace(value)
	if value == "" {
		return nil, false
	}

	value = strings.TrimPrefix(value, "[")
	value = strings.TrimSuffix(value, "]")

	ip := net.ParseIP(value)
	if ip == nil {
		log.Printf("[mailsender] ignoring bind address %q: not an IP address", value)
		return nil, false
	}
	if !usable(ip) {
		// A bind to loopback is a real configuration and a real statement
		// about routing, but no mail reaches a receiver from it, so there is
		// no reputation to report and nothing for the caller to do with it.
		return nil, false
	}

	return ip, true
}
