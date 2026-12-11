package mailsender

import (
	"context"
	"errors"
	"reflect"
	"testing"
)

// ── captured postconf output ──────────────────────────────────────────
//
// These are the shapes of real `postconf -n` and `postconf -M` output with
// every address replaced by a documentation range and every name by a .example
// one. Holding them as strings is what lets the suite run anywhere: a test that
// needed Postfix installed would be skipped on every developer machine and on
// CI, which is the same as not having it.
//
// `postconf -n` prints only parameters that DIFFER from their default, which is
// why the no-bind fixture simply has no smtp_bind_address line rather than an
// empty one. The default is empty, and empty means Postfix binds nothing and
// lets the kernel choose a source address per route.

const mainCfNoBind = `alias_maps = hash:/etc/aliases
command_directory = /usr/sbin
inet_interfaces = all
inet_protocols = all
mydestination = $myhostname, localhost.$mydomain, localhost
mydomain = hosting.example
myhostname = mail.hosting.example
smtpd_tls_cert_file = /etc/ssl/certs/mail.hosting.example.pem
smtpd_tls_security_level = may
`

const mainCfBindsEstateOnly = `alias_maps = hash:/etc/aliases
inet_interfaces = all
inet_protocols = all
mydomain = hosting.example
myhostname = mail.hosting.example
smtp_bind_address = 203.0.113.7
smtpd_tls_security_level = may
`

const mainCfBindsBothFamilies = `inet_interfaces = all
inet_protocols = all
myhostname = mail.hosting.example
smtp_bind_address = 203.0.113.7
smtp_bind_address6 = 2001:db8::25
`

// The configuration the whole feature is about: one default identity, and mail
// routed to a different transport depending on who it is from.
const mainCfSenderDependent = `inet_interfaces = all
inet_protocols = all
myhostname = mail.hosting.example
sender_dependent_default_transport_maps = hash:/etc/postfix/sender_transport
smtp_bind_address = 203.0.113.7
`

// Explicitly set to empty, which Postfix reads as "bind nothing" — the same
// outcome as the parameter being absent, and it must not be reported as a
// sender.
const mainCfEmptyBind = `inet_interfaces = all
myhostname = mail.hosting.example
smtp_bind_address =
smtp_bind_address6 =
`

// smtp_bind_address takes a numerical address. A hostname here is a
// misconfiguration, and resolving it ourselves would be guessing at which
// address the mail leaves from.
const mainCfHostnameBind = `inet_interfaces = all
myhostname = mail.hosting.example
smtp_bind_address = mail.hosting.example
`

const mainCfLoopbackBind = `inet_interfaces = loopback-only
myhostname = mail.hosting.example
smtp_bind_address = 127.0.0.1
`

// `[2001:db8::25]` is how an IPv6 address is written in most other Postfix
// settings, so an operator who writes it that way here has named a real
// address in an understandable way.
const mainCfBracketedIPv6 = `inet_interfaces = all
myhostname = mail.hosting.example
smtp_bind_address6 = [2001:db8::25]
`

// A wrapped value, as a long list parameter can appear. No parameter this
// package reads holds more than one address, so a continuation line is by
// definition not ours and must not be glued onto the one above it.
const mainCfWithContinuation = `inet_interfaces = all
myhostname = mail.hosting.example
smtp_bind_address = 203.0.113.7
smtpd_recipient_restrictions = permit_mynetworks,
	reject_unauth_destination,
	check_policy_service unix:private/policy
`

const masterCfPlain = `smtp       inet  n       -       y       -       -       smtpd
pickup     unix  n       -       y       60      1       pickup
cleanup    unix  n       -       y       -       0       cleanup
qmgr       unix  n       -       n       300     1       qmgr
bounce     unix  -       -       y       -       0       bounce
local      unix  -       n       n       -       -       local
smtp       unix  -       -       y       -       -       smtp
relay      unix  -       -       y       -       -       smtp
`

// Two client brands on one host, each pinned to its own address. The second
// uses the one-argument form of the override, which Postfix also accepts and
// postconf prints back exactly as the operator wrote it.
const masterCfPerBrandBinds = `smtp       inet  n       -       y       -       -       smtpd
pickup     unix  n       -       y       60      1       pickup
smtp       unix  -       -       y       -       -       smtp
brand      unix  -       -       y       -       -       smtp -o smtp_bind_address=198.51.100.23 -o syslog_name=postfix-brand
brand6     unix  -       -       y       -       -       smtp -osmtp_bind_address6=2001:db8:dd::23
`

// A transport that overrides the bind to something that cannot send, and one
// whose override is not an address at all. Neither may become a sender.
const masterCfUnusableBinds = `smtp       unix  -       -       y       -       -       smtp
nullbind   unix  -       -       y       -       -       smtp -o smtp_bind_address=127.0.0.1
namebind   unix  -       -       y       -       -       smtp -o smtp_bind_address=relay.hosting.example
`

// What a postconf that cannot read its own configuration prints, and what a
// non-postconf binary on the same path prints. Neither is key/value pairs, and
// both must cost us the confirmed senders and nothing else.
const postconfGarbage = `postconf: fatal: open /etc/postfix/main.cf: No such file or directory
usage: postconf [-dhnoHMvX] [-c config_dir] [parameter ...]
`

// Output that stops partway, as it does when the process is killed while
// writing — the shape a host that kills a preflight after a few seconds leaves
// behind.
const truncatedOutput = `inet_interfaces = all
myhostname = mail.hosti`

// ── postconf, end to end ──────────────────────────────────────────────

// One table over captured output: given what postconf printed, these and only
// these addresses are confirmed senders. Interfaces are taken out of the
// picture entirely so a failure here can only be about the Postfix side.
func TestPostconfOutputDecidesTheConfirmedSenders(t *testing.T) {
	tests := []struct {
		name   string
		mainCf string
		master string
		want   []string
	}{
		{
			name:   "no bind address set: postconf omits the parameter entirely",
			mainCf: mainCfNoBind,
			master: masterCfPlain,
			want:   nil,
		},
		{
			name:   "an explicit bind address",
			mainCf: mainCfBindsEstateOnly,
			master: masterCfPlain,
			want:   []string{"203.0.113.7 postfix_bind"},
		},
		{
			name:   "both families bound",
			mainCf: mainCfBindsBothFamilies,
			master: masterCfPlain,
			want:   []string{"203.0.113.7 postfix_bind", "2001:db8::25 postfix_bind"},
		},
		{
			name:   "IPv6 written in brackets, as it is everywhere else in Postfix",
			mainCf: mainCfBracketedIPv6,
			master: masterCfPlain,
			want:   []string{"2001:db8::25 postfix_bind"},
		},
		{
			name:   "sender-dependent routing with a bind override per transport",
			mainCf: mainCfSenderDependent,
			master: masterCfPerBrandBinds,
			want: []string{
				"203.0.113.7 postfix_bind",
				"198.51.100.23 postfix_transport transport=brand/unix",
				"2001:db8:dd::23 postfix_transport transport=brand6/unix",
			},
		},
		{
			name:   "transport overrides without the sender-dependent map still send",
			mainCf: mainCfNoBind,
			master: masterCfPerBrandBinds,
			want: []string{
				"198.51.100.23 postfix_transport transport=brand/unix",
				"2001:db8:dd::23 postfix_transport transport=brand6/unix",
			},
		},
		{
			name:   "bind set but empty: Postfix binds nothing",
			mainCf: mainCfEmptyBind,
			master: masterCfPlain,
			want:   nil,
		},
		{
			name:   "a hostname where an address belongs is dropped, not resolved",
			mainCf: mainCfHostnameBind,
			master: masterCfPlain,
			want:   nil,
		},
		{
			name:   "a bind to loopback sends nothing a receiver can see",
			mainCf: mainCfLoopbackBind,
			master: masterCfPlain,
			want:   nil,
		},
		{
			name:   "unusable transport overrides are dropped",
			mainCf: mainCfNoBind,
			master: masterCfUnusableBinds,
			want:   nil,
		},
		{
			name:   "a continuation line is not glued onto the parameter above it",
			mainCf: mainCfWithContinuation,
			master: masterCfPlain,
			want:   []string{"203.0.113.7 postfix_bind"},
		},
		{
			name:   "garbage confirms nothing",
			mainCf: postconfGarbage,
			master: postconfGarbage,
			want:   nil,
		},
		{
			name:   "output truncated by a kill confirms nothing",
			mainCf: truncatedOutput,
			master: truncatedOutput,
			want:   nil,
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			withInterfaces(t, nil, nil)
			withPostconf(t, map[string]string{"-n": tt.mainCf, "-M": tt.master}, nil)

			got := summary(postfixSenders(context.Background()))
			if len(got) == 0 && len(tt.want) == 0 {
				return
			}
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("confirmed senders = %v, want %v", got, tt.want)
			}
		})
	}
}

// The two commands are read independently, and the direction that matters is
// the one that is easy to get wrong: main.cf failing must not cost us the
// per-transport binds, because on a multi-brand host those are the addresses
// the mail actually leaves from — the half we least want to lose.
func TestOneFailingPostconfCommandDoesNotCostUsTheOther(t *testing.T) {
	tests := []struct {
		name string
		out  map[string]string
		errs map[string]error
		want []string
	}{
		{
			name: "main.cf fails, master.cf answers",
			out:  map[string]string{"-M": masterCfPerBrandBinds},
			errs: map[string]error{"-n": errors.New("exit status 1")},
			want: []string{
				"198.51.100.23 postfix_transport transport=brand/unix",
				"2001:db8:dd::23 postfix_transport transport=brand6/unix",
			},
		},
		{
			name: "master.cf fails, main.cf answers",
			out:  map[string]string{"-n": mainCfBindsEstateOnly},
			errs: map[string]error{"-M": errors.New("exit status 1")},
			want: []string{"203.0.113.7 postfix_bind"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			runner := withPostconf(t, tt.out, tt.errs)

			got := summary(postfixSenders(context.Background()))
			if !reflect.DeepEqual(got, tt.want) {
				t.Errorf("confirmed senders = %v, want %v", got, tt.want)
			}

			// Both commands must still have been attempted: skipping the
			// second after the first fails is exactly the bug.
			if n := len(runner.argv()); n != 2 {
				t.Errorf("ran %d command(s), want both: %v", n, runner.argv())
			}
		})
	}
}

// Postfix is not here, so nothing is confirmed and nothing is executed. This is
// the majority of the fleet — most servers we protect have no Postfix at all —
// and also what a containerised agent sees, since the host's postconf is not
// ours to execute from inside our own mount namespace.
func TestPostconfAbsentConfirmsNothingAndRunsNothing(t *testing.T) {
	runner := withoutPostconf(t)

	if got := postfixSenders(context.Background()); got != nil {
		t.Errorf("confirmed senders = %v with no postconf on the host", summary(got))
	}
	if n := len(runner.argv()); n != 0 {
		t.Errorf("ran %d command(s): %v", n, runner.argv())
	}
}

// ── parsing units ─────────────────────────────────────────────────────

func TestParseMasterLine(t *testing.T) {
	tests := []struct {
		name      string
		line      string
		service   string
		overrides []string
	}{
		{
			name:    "a transport with no overrides",
			line:    "smtp       unix  -       -       y       -       -       smtp",
			service: "smtp/unix",
		},
		{
			name:      "the two-argument override form",
			line:      "brand      unix  -       -       y       -       -       smtp -o smtp_bind_address=198.51.100.23",
			service:   "brand/unix",
			overrides: []string{"198.51.100.23"},
		},
		{
			name:      "the one-argument override form",
			line:      "brand      unix  -       -       y       -       -       smtp -osmtp_bind_address=198.51.100.23",
			service:   "brand/unix",
			overrides: []string{"198.51.100.23"},
		},
		{
			name:      "IPv6 override",
			line:      "brand6     unix  -       -       y       -       -       smtp -o smtp_bind_address6=2001:db8:dd::23",
			service:   "brand6/unix",
			overrides: []string{"2001:db8:dd::23"},
		},
		{
			name:      "both families on one transport",
			line:      "dual       unix  -       -       y       -       -       smtp -o smtp_bind_address=198.51.100.23 -o smtp_bind_address6=2001:db8:dd::23",
			service:   "dual/unix",
			overrides: []string{"198.51.100.23", "2001:db8:dd::23"},
		},
		{
			name:      "the bind override is not the only -o on the line",
			line:      "brand      unix  -       -       y       -       -       smtp -o syslog_name=postfix-brand -o smtp_bind_address=198.51.100.23 -o smtp_helo_name=mail.brand.example",
			service:   "brand/unix",
			overrides: []string{"198.51.100.23"},
		},
		{
			name:    "an inet service, which is inbound and binds nothing outbound",
			line:    "smtp       inet  n       -       y       -       -       smtpd",
			service: "smtp/inet",
		},
		{
			name: "a comment line",
			line: "# service type  private unpriv  chroot  wakeup  maxproc command",
		},
		{
			name: "a blank line",
			line: "",
		},
		{
			name: "a line with fewer fields than master.cf has columns",
			line: "smtp       unix  -       -       y",
		},
		{
			name:    "a dangling -o with nothing after it",
			line:    "brand      unix  -       -       y       -       -       smtp -o",
			service: "brand/unix",
		},
		{
			name:      "an override written without its flag",
			line:      "brand      unix  -       -       y       -       -       smtp smtp_bind_address=198.51.100.23",
			service:   "brand/unix",
			overrides: []string{"198.51.100.23"},
		},
	}

	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			service, overrides := parseMasterLine(tt.line)
			if service != tt.service {
				t.Errorf("service = %q, want %q", service, tt.service)
			}
			if len(overrides) == 0 && len(tt.overrides) == 0 {
				return
			}
			if !reflect.DeepEqual(overrides, tt.overrides) {
				t.Errorf("overrides = %v, want %v", overrides, tt.overrides)
			}
		})
	}
}

func TestParseBindAddress(t *testing.T) {
	tests := []struct {
		value string
		want  string // empty means "not a usable bind address"
	}{
		{value: "203.0.113.7", want: "203.0.113.7"},
		{value: "  203.0.113.7  ", want: "203.0.113.7"},
		{value: "2001:db8::25", want: "2001:db8::25"},
		{value: "[2001:db8::25]", want: "2001:db8::25"},
		// Canonicalised, so the same address written two ways collapses to one
		// reputation card rather than two.
		{value: "2001:0db8:0000:0000:0000:0000:0000:0025", want: "2001:db8::25"},
		{value: "::ffff:203.0.113.7", want: "203.0.113.7"},
		{value: "", want: ""},
		{value: "   ", want: ""},
		{value: "mail.hosting.example", want: ""},
		{value: "203.0.113.7:25", want: ""},
		{value: "203.0.113.0/24", want: ""},
		{value: "127.0.0.1", want: ""},
		{value: "::1", want: ""},
		{value: "0.0.0.0", want: ""},
	}

	for _, tt := range tests {
		ip, ok := parseBindAddress(tt.value)
		if tt.want == "" {
			if ok {
				t.Errorf("parseBindAddress(%q) = %s, want it dropped", tt.value, ip)
			}
			continue
		}
		if !ok {
			t.Errorf("parseBindAddress(%q) was dropped, want %s", tt.value, tt.want)
			continue
		}
		if ip.String() != tt.want {
			t.Errorf("parseBindAddress(%q) = %s, want %s", tt.value, ip, tt.want)
		}
	}
}

func TestParseParams(t *testing.T) {
	params := parseParams(mainCfWithContinuation)

	if got := params[keyBind]; got != "203.0.113.7" {
		t.Errorf("%s = %q, want 203.0.113.7", keyBind, got)
	}
	if got := params["smtpd_recipient_restrictions"]; got != "permit_mynetworks," {
		t.Errorf("a wrapped value was merged: %s = %q", "smtpd_recipient_restrictions", got)
	}
	if got, present := params["reject_unauth_destination,"]; present {
		t.Errorf("a continuation line became a parameter of its own: %q", got)
	}

	if got := len(parseParams(postconfGarbage)); got != 0 {
		t.Errorf("garbage yielded %d parameters, want 0", got)
	}
	if got := len(parseParams("")); got != 0 {
		t.Errorf("empty output yielded %d parameters, want 0", got)
	}
}

// Provenance is a property of the source, so it must be impossible to get a
// confirmed label out of the interface source or a candidate label out of
// Postfix. Asserted on the constants themselves, because the whole package
// leans on this classification.
func TestOnlyPostfixProvenancesAreConfirmed(t *testing.T) {
	confirmed := map[Provenance]bool{
		FromPostfixBind:      true,
		FromPostfixTransport: true,
		FromInterface:        false,
		Provenance(""):       false,
		Provenance("guess"):  false,
	}

	for p, want := range confirmed {
		if got := p.Confirmed(); got != want {
			t.Errorf("Provenance(%q).Confirmed() = %v, want %v", p, got, want)
		}
		if got := (SendingAddress{Provenance: p}).Confirmed(); got != want {
			t.Errorf("SendingAddress{%q}.Confirmed() = %v, want %v", p, got, want)
		}
	}

	// A global bind outranks a transport override, which outranks an interface
	// address. merge() depends on this ordering to decide which provenance
	// survives when one address arrives from two sources.
	if !(FromPostfixBind.rank() > FromPostfixTransport.rank() && FromPostfixTransport.rank() > FromInterface.rank() && FromInterface.rank() > Provenance("").rank()) {
		t.Error("provenance ranking is not strictly ordered bind > transport > interface > unknown")
	}
}
