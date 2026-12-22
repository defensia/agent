// Package fanwire is the line protocol between the fanotify helper and the
// agent, plus the rule deciding which file writes earn a line at all.
//
// It is a leaf package on purpose. The helper is a separate, downloaded binary
// that runs in the host mount namespace; it must not link the scanner, and the
// agent must not keep a second, drifting copy of the format it parses. Keeping
// both sides on one definition also makes the whole protocol — and the
// classifier, which is where the interesting bug was — testable without a
// Linux kernel.
package fanwire

import (
	"path/filepath"
	"strconv"
	"strings"

	"github.com/defensia/agent/internal/procinfo"
)

// FormatFlag asks the helper for attributed output. The agent passes it; a
// helper that does not understand it ignores it (see ParseArgs) and keeps
// writing bare paths, and the agent reads those too. That is not politeness:
// the helper is downloaded once and only re-fetched when the file is missing,
// so a freshly updated agent will meet an old helper on every host that
// already has one.
const FormatFlag = "--attr"

// File classes. The helper reports the class and the agent decides what to do
// with it; the helper's own opinion about malware scanning is no longer
// allowed to decide whether an event exists.
const (
	// ClassScan marks a write to a file whose extension can carry executable
	// content. These are the paths the malware scanner is for.
	ClassScan = "scan"

	// ClassConfig marks a write to a credential or server-configuration file.
	// There are no malware signatures in a .env — scanning one would come back
	// clean every time, so refusing to scan it was always defensible. What was
	// not defensible is that the same decision deleted the event, and a write
	// to .env or .htaccess is precisely the change a customer asks us to
	// explain.
	ClassConfig = "config"
)

// Wire shape: one line per event.
//
//	ev1<TAB>class=scan<TAB>pid=1234<TAB>uid=33<TAB>comm=php-fpm<TAB>path=/var/www/x.php
//
// Two properties are load-bearing. First, the line cannot be mistaken for a
// legacy one: a legacy line is an absolute path, so anything not starting with
// "/" is new-format and the agent can read either. Second, the path is the
// whole remainder after the path= marker, raw. A path is a byte string, not
// text — it may hold tabs, "=" signs and invalid UTF-8 — and the agent has to
// open it afterwards, so it must survive the trip exactly. Only the three
// bytes that would break a line protocol at all are escaped.
const (
	prefix   = "ev1"
	sep      = "\t"
	pathMark = "\tpath="
	fieldCap = 240 // per metadata value; the path is never truncated
	keyClass = "class"
	keyPID   = "pid"
	keyUID   = "uid"
	keyComm  = "comm"
	keyExe   = "exe"
	keyCmd   = "cmd"
)

// Event is one file write the helper saw.
type Event struct {
	Path  string
	Class string

	// Actor is the process that wrote the file, or nil when it could not be
	// identified — the writer exited before /proc could be read, or the
	// helper refused to guess. Nil must stay nil all the way to the panel.
	Actor *procinfo.Actor
}

// Classify decides whether a written path is worth reporting, and as what.
func Classify(path string) (string, bool) {
	base := strings.ToLower(filepath.Base(path))
	ext := strings.ToLower(filepath.Ext(base))

	switch ext {
	case ".php", ".phtml", ".php5", ".php7", ".php8",
		".js", ".jsx", ".ts",
		".html", ".htm",
		".py", ".rb", ".sh",
		".asp", ".aspx",
		".svg":
		return ClassScan, true
	}

	// filepath.Ext(".env") is ".env", not "" — a leading dot is the only dot
	// there is. So a dotfile with no real extension matched neither the switch
	// above nor the empty-extension rule below, and .env, .htaccess and
	// .htpasswd fell straight through to "not interesting". Measured across the
	// fleet, those are four of the five most frequently written files in a
	// docroot.
	if sensitiveConfig(base) {
		return ClassConfig, true
	}

	if ext == "" {
		dir := strings.ToLower(filepath.Base(filepath.Dir(path)))
		switch dir {
		case "uploads", "upload", "tmp", "temp", "files":
			return ClassScan, true
		}
	}

	return "", false
}

// sensitiveConfig matches the files that hold credentials or tell the web
// server what to execute. The list is deliberately the one the integrity
// monitor already keeps a hash of, because that is the subsystem that reports
// a change to them — this is the half of the answer it has never had.
func sensitiveConfig(base string) bool {
	switch {
	case base == ".env", strings.HasPrefix(base, ".env."):
		return true
	case base == ".htaccess", base == ".htpasswd":
		return true
	case base == ".user.ini": // PHP per-directory override
		return true
	case base == "web.config": // IIS
		return true
	}
	return false
}

// Encode renders an event as one line, without the newline.
func Encode(ev Event) string {
	var b strings.Builder
	b.WriteString(prefix)

	if ev.Class != "" {
		writeField(&b, keyClass, ev.Class)
	}
	if a := ev.Actor; a != nil {
		if a.PID > 0 {
			writeField(&b, keyPID, strconv.Itoa(a.PID))
		}
		if a.UID >= 0 {
			writeField(&b, keyUID, strconv.Itoa(a.UID))
		}
		if a.Comm != "" {
			writeField(&b, keyComm, a.Comm)
		}
		if a.Exe != "" {
			writeField(&b, keyExe, a.Exe)
		}
		if a.Cmdline != "" {
			writeField(&b, keyCmd, a.Cmdline)
		}
	}

	b.WriteString(pathMark)
	b.WriteString(escape(ev.Path))
	return b.String()
}

// DecodeLine reads a helper line, whichever protocol the helper speaks.
//
// A v1 helper writes a bare absolute path and nothing else; it had already
// applied its own scannability filter, so such a line is a scan-class event
// with no attribution. Anything that is neither is dropped — better a lost
// line than a path assembled out of a format we do not recognise.
func DecodeLine(line string) (Event, bool) {
	if ev, ok := decode(line); ok {
		return ev, true
	}
	if strings.HasPrefix(line, "/") {
		return Event{Path: line, Class: ClassScan}, true
	}
	return Event{}, false
}

func decode(line string) (Event, bool) {
	if !strings.HasPrefix(line, prefix+sep) {
		return Event{}, false
	}
	mark := strings.Index(line, pathMark)
	if mark < 0 {
		return Event{}, false
	}

	path, ok := unescape(line[mark+len(pathMark):])
	if !ok || path == "" {
		return Event{}, false
	}

	ev := Event{Path: path}
	actor := procinfo.Actor{UID: -1}
	attributed := false

	// The head starts with the separator, so the first split element is empty
	// and falls out on the Cut below. Unknown keys are ignored: a newer helper
	// may carry fields this agent has never heard of.
	for _, field := range strings.Split(line[len(prefix):mark], sep) {
		key, value, found := strings.Cut(field, "=")
		if !found {
			continue
		}
		switch key {
		case keyClass:
			ev.Class = value
		case keyPID:
			if n, err := strconv.Atoi(value); err == nil && n > 0 {
				actor.PID = n
				attributed = true
			}
		case keyUID:
			if n, err := strconv.Atoi(value); err == nil && n >= 0 {
				actor.UID = n
				attributed = true
			}
		case keyComm:
			actor.Comm = value
			attributed = attributed || value != ""
		case keyExe:
			actor.Exe = value
			attributed = attributed || value != ""
		case keyCmd:
			actor.Cmdline = value
			attributed = attributed || value != ""
		}
	}

	if attributed {
		ev.Actor = &actor
	}
	return ev, true
}

// ParseArgs splits the helper's argv into the flags it was given and the
// directories to watch. Unrecognised flags are returned as flags, not as
// directories, and the caller ignores them — a flag added to the agent later
// must not become a bogus watch path on a helper that predates it.
func ParseArgs(args []string) (flags []string, dirs []string) {
	for _, a := range args {
		if strings.HasPrefix(a, "-") {
			flags = append(flags, a)
			continue
		}
		dirs = append(dirs, a)
	}
	return flags, dirs
}

// HasFlag reports whether a flag was passed.
func HasFlag(flags []string, want string) bool {
	for _, f := range flags {
		if f == want {
			return true
		}
	}
	return false
}

func writeField(b *strings.Builder, key, value string) {
	b.WriteString(sep)
	b.WriteString(key)
	b.WriteByte('=')
	b.WriteString(clean(value))
}

// clean makes a metadata value safe to put between tabs. These values are
// descriptive — a process name, an exe path, a command line — and nothing
// reopens them, so flattening a separator out of one is harmless where doing
// the same to the file path would not be.
func clean(s string) string {
	if len(s) > fieldCap {
		s = s[:fieldCap]
	}
	return strings.Map(func(r rune) rune {
		switch r {
		case '\t', '\n', '\r':
			return ' '
		}
		return r
	}, s)
}

// escape protects the only three bytes that would break the line framing. It
// works on bytes, not runes, so a path that is not valid UTF-8 round-trips
// unchanged — the agent has to be able to open what it is handed.
func escape(s string) string {
	if !strings.ContainsAny(s, "\\\n\r") {
		return s
	}
	var b strings.Builder
	b.Grow(len(s) + 8)
	for i := 0; i < len(s); i++ {
		switch s[i] {
		case '\\':
			b.WriteString(`\\`)
		case '\n':
			b.WriteString(`\n`)
		case '\r':
			b.WriteString(`\r`)
		default:
			b.WriteByte(s[i])
		}
	}
	return b.String()
}

func unescape(s string) (string, bool) {
	if !strings.Contains(s, `\`) {
		return s, true
	}
	var b strings.Builder
	b.Grow(len(s))
	for i := 0; i < len(s); i++ {
		if s[i] != '\\' {
			b.WriteByte(s[i])
			continue
		}
		i++
		if i >= len(s) {
			return "", false
		}
		switch s[i] {
		case '\\':
			b.WriteByte('\\')
		case 'n':
			b.WriteByte('\n')
		case 'r':
			b.WriteByte('\r')
		default:
			return "", false
		}
	}
	return b.String(), true
}
