package fanwire

import (
	"path/filepath"
	"strings"
	"testing"

	"github.com/defensia/agent/internal/procinfo"
)

func TestClassify(t *testing.T) {
	cases := []struct {
		path  string
		class string
		want  bool
	}{
		// Executable content: what the malware scanner is for.
		{"/var/www/site/index.php", ClassScan, true},
		{"/var/www/site/app.JS", ClassScan, true},
		{"/var/www/site/wp-config.php", ClassScan, true},
		{"/var/www/site/uploads/payload", ClassScan, true},

		// The files this change exists for. filepath.Ext returns ".env" for
		// ".env", so none of these reached either branch of the old filter.
		{"/var/www/site/.env", ClassConfig, true},
		{"/var/www/site/.env.production", ClassConfig, true},
		{"/var/www/site/.env.local", ClassConfig, true},
		{"/var/www/site/.htaccess", ClassConfig, true},
		{"/var/www/site/.HTACCESS", ClassConfig, true},
		{"/var/www/site/.htpasswd", ClassConfig, true},
		{"/var/www/site/.user.ini", ClassConfig, true},
		{"/var/www/site/web.config", ClassConfig, true},

		// Still uninteresting, and must stay that way: a docroot writes these
		// constantly and none of them is a question anyone asks.
		{"/var/www/site/readme.txt", "", false},
		{"/var/www/site/logo.png", "", false},
		{"/var/www/site/.environment", "", false},
		{"/var/www/site/environment", "", false},
		{"/var/www/site/cache/data", "", false},
	}

	for _, c := range cases {
		class, ok := Classify(c.path)
		if ok != c.want || class != c.class {
			t.Errorf("Classify(%q) = %q, %v; want %q, %v", c.path, class, ok, c.class, c.want)
		}
	}
}

// legacyIsScannable is the filter as it shipped, copied verbatim as an oracle.
//
// The helper still has to produce byte-identical output when the agent does
// not ask for attribution, because an agent that predates this change will be
// reading it. The only way to be sure is to compare against the original.
func legacyIsScannable(path string) bool {
	ext := strings.ToLower(filepath.Ext(path))
	switch ext {
	case ".php", ".phtml", ".php5", ".php7", ".php8",
		".js", ".jsx", ".ts",
		".html", ".htm",
		".py", ".rb", ".sh",
		".asp", ".aspx",
		".svg":
		return true
	}
	if ext == "" {
		dir := filepath.Base(filepath.Dir(path))
		switch dir {
		case "uploads", "upload", "tmp", "temp", "files":
			return true
		}
	}
	return false
}

func TestClassifyScanSetMatchesLegacy(t *testing.T) {
	paths := []string{
		"/var/www/a/index.php", "/var/www/a/x.phtml", "/var/www/a/x.php5",
		"/var/www/a/x.js", "/var/www/a/x.jsx", "/var/www/a/x.ts",
		"/var/www/a/x.html", "/var/www/a/x.htm", "/var/www/a/x.py",
		"/var/www/a/x.rb", "/var/www/a/x.sh", "/var/www/a/x.asp",
		"/var/www/a/x.aspx", "/var/www/a/x.svg",
		"/var/www/a/uploads/blob", "/var/www/a/upload/blob",
		"/var/www/a/tmp/blob", "/var/www/a/temp/blob", "/var/www/a/files/blob",
		"/var/www/a/other/blob", "/var/www/a/x.txt", "/var/www/a/x.png",
		"/var/www/a/.env", "/var/www/a/.htaccess", "/var/www/a/.htpasswd",
		"/var/www/a/.user.ini", "/var/www/a/web.config", "/var/www/a/.env.prod",
		"/var/www/a/uploads/.env", "/var/www/a/x.PHP",
	}

	for _, p := range paths {
		class, _ := Classify(p)
		if (class == ClassScan) != legacyIsScannable(p) {
			t.Errorf("Classify(%q) scan=%v, legacy scannable=%v — legacy output would change",
				p, class == ClassScan, legacyIsScannable(p))
		}
	}
}

func TestEncodeDecodeRoundTrip(t *testing.T) {
	cases := []struct {
		name string
		ev   Event
	}{
		{
			name: "fully attributed",
			ev: Event{
				Path:  "/var/www/site/shell.php",
				Class: ClassScan,
				Actor: &procinfo.Actor{PID: 4321, UID: 33, Comm: "php-fpm", Exe: "/usr/sbin/php-fpm8.2", Cmdline: "php-fpm: pool www"},
			},
		},
		{
			name: "root wrote it",
			ev: Event{
				Path:  "/var/www/site/.env",
				Class: ClassConfig,
				Actor: &procinfo.Actor{PID: 1, UID: 0, Comm: "systemd"},
			},
		},
		{
			// A path is a byte string. It can hold the separator, the
			// delimiter, and bytes that are not UTF-8 at all, and the agent
			// has to open what it is handed.
			name: "hostile path",
			ev: Event{
				Path:  "/var/www/site/we\tird=name\xff\xfe/x.php",
				Class: ClassScan,
				Actor: &procinfo.Actor{PID: 9, UID: -1},
			},
		},
		{
			name: "path with newline and backslash",
			ev: Event{
				Path:  "/var/www/site/a\nb\\c\r/x.php",
				Class: ClassScan,
				Actor: &procinfo.Actor{PID: 9, UID: -1},
			},
		},
	}

	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			line := Encode(c.ev)
			if strings.ContainsAny(line, "\n\r") {
				t.Fatalf("encoded line is not one line: %q", line)
			}

			got, ok := DecodeLine(line)
			if !ok {
				t.Fatalf("DecodeLine(%q) refused its own output", line)
			}
			if got.Path != c.ev.Path {
				t.Errorf("path = %q, want %q", got.Path, c.ev.Path)
			}
			if got.Class != c.ev.Class {
				t.Errorf("class = %q, want %q", got.Class, c.ev.Class)
			}
			if got.Actor == nil {
				t.Fatalf("actor lost in transit")
			}
			if *got.Actor != *c.ev.Actor {
				t.Errorf("actor = %+v, want %+v", *got.Actor, *c.ev.Actor)
			}
		})
	}
}

// The hard rule: an unattributed write arrives with the keys missing, never
// with a pid of 0 or a uid of 0 that nothing on the box ever had.
func TestUnattributedStaysUnattributed(t *testing.T) {
	line := Encode(Event{Path: "/var/www/site/.env", Class: ClassConfig})

	for _, key := range []string{"pid=", "uid=", "comm=", "exe=", "cmd="} {
		if strings.Contains(line, key) {
			t.Errorf("line %q carries %q for a write with no known writer", line, key)
		}
	}

	ev, ok := DecodeLine(line)
	if !ok {
		t.Fatalf("DecodeLine refused %q", line)
	}
	if ev.Actor != nil {
		t.Errorf("actor = %+v, want nil", *ev.Actor)
	}
	if ev.Actor.Fields() != nil {
		t.Errorf("fields = %v, want nil", ev.Actor.Fields())
	}
}

func TestDecodeLineLegacyHelper(t *testing.T) {
	// Every host that already has a helper keeps it: the agent only downloads
	// one when the file is missing. So a bare path is not a historical
	// curiosity, it is what most of the fleet will send on the day this ships.
	ev, ok := DecodeLine("/var/www/site/shell.php")
	if !ok {
		t.Fatal("legacy bare path rejected")
	}
	if ev.Path != "/var/www/site/shell.php" {
		t.Errorf("path = %q", ev.Path)
	}
	if ev.Class != ClassScan {
		t.Errorf("class = %q, want %q", ev.Class, ClassScan)
	}
	if ev.Actor != nil {
		t.Error("legacy line produced an actor out of nowhere")
	}
}

func TestDecodeLineRejects(t *testing.T) {
	bad := []string{
		"",
		"relative/path.php",
		"ev1",                         // no path marker
		"ev1\tclass=scan",             // same
		"ev1\tclass=scan\tpath=",      // empty path
		"ev1\tclass=scan\tpath=/a\\",  // dangling escape
		"ev1\tclass=scan\tpath=/a\\q", // unknown escape
		"ev2\tclass=scan\tpath=/a",    // unknown protocol, and not a path
	}
	for _, line := range bad {
		if ev, ok := DecodeLine(line); ok {
			t.Errorf("DecodeLine(%q) accepted, giving %+v", line, ev)
		}
	}
}

func TestDecodeIgnoresUnknownKeys(t *testing.T) {
	// A helper newer than the agent must not break the agent.
	ev, ok := DecodeLine("ev1\tclass=scan\tpid=7\tcgroup=/docker/abc\tpath=/var/www/x.php")
	if !ok {
		t.Fatal("rejected a line with an unknown key")
	}
	if ev.Actor == nil || ev.Actor.PID != 7 {
		t.Fatalf("actor = %+v, want pid 7", ev.Actor)
	}
	if ev.Path != "/var/www/x.php" {
		t.Errorf("path = %q", ev.Path)
	}
}

func TestMetadataValuesCannotBreakFraming(t *testing.T) {
	// A process can be named with a tab in it. The path must still be the
	// whole remainder, and the line must still be one line.
	line := Encode(Event{
		Path:  "/var/www/site/x.php",
		Class: ClassScan,
		Actor: &procinfo.Actor{PID: 5, UID: -1, Comm: "ev\til\tpath=/etc/shadow", Cmdline: "a\nb"},
	})
	ev, ok := DecodeLine(line)
	if !ok {
		t.Fatalf("DecodeLine refused %q", line)
	}
	if ev.Path != "/var/www/site/x.php" {
		t.Errorf("path = %q — a process name redirected the path", ev.Path)
	}
}

// Lines captured verbatim from the helper running against a real kernel, so
// the agent is tested against what the helper actually emits rather than only
// against what this package's own Encode produces.
func TestDecodeRealHelperOutput(t *testing.T) {
	cases := []struct {
		line    string
		path    string
		class   string
		pid     int
		uid     int
		comm    string
		exe     string
		cmdline string
	}{
		{
			line:  "ev1\tclass=config\tpid=945\tuid=0\tcomm=sh\tpath=/var/www/site/.env",
			path:  "/var/www/site/.env",
			class: ClassConfig,
			pid:   945, uid: 0, comm: "sh",
		},
		{
			// A writer still alive when /proc was read: every field resolved,
			// and the command line holds spaces, quotes, ">" and ";" without
			// disturbing the path that follows it.
			line:  "ev1\tclass=scan\tpid=945\tuid=0\tcomm=sh\texe=/usr/bin/dash\tcmd=sh -c echo \"<?php\" > /var/www/site/live.php; while true; do :; done\tpath=/var/www/site/live.php",
			path:  "/var/www/site/live.php",
			class: ClassScan,
			pid:   945, uid: 0, comm: "sh", exe: "/usr/bin/dash",
			cmdline: `sh -c echo "<?php" > /var/www/site/live.php; while true; do :; done`,
		},
		{
			// The writer had already exited. This is the race, and the only
			// correct output for it is a path with no actor at all.
			line:  "ev1\tclass=scan\tpath=/var/www/site/a.php",
			path:  "/var/www/site/a.php",
			class: ClassScan,
			pid:   0,
		},
	}

	for _, c := range cases {
		ev, ok := DecodeLine(c.line)
		if !ok {
			t.Errorf("DecodeLine(%q) refused a line the helper really wrote", c.line)
			continue
		}
		if ev.Path != c.path {
			t.Errorf("path = %q, want %q", ev.Path, c.path)
		}
		if ev.Class != c.class {
			t.Errorf("class = %q, want %q", ev.Class, c.class)
		}
		if c.pid == 0 {
			if ev.Actor != nil {
				t.Errorf("actor = %+v for an unattributed line, want nil", *ev.Actor)
			}
			continue
		}
		if ev.Actor == nil {
			t.Errorf("actor lost for %q", c.line)
			continue
		}
		got := *ev.Actor
		want := procinfo.Actor{PID: c.pid, UID: c.uid, Comm: c.comm, Exe: c.exe, Cmdline: c.cmdline}
		if got != want {
			t.Errorf("actor = %+v, want %+v", got, want)
		}
	}
}

func TestParseArgs(t *testing.T) {
	flags, dirs := ParseArgs([]string{FormatFlag, "/var/www/a", "--whatever-comes-next", "/var/www/b"})

	if !HasFlag(flags, FormatFlag) {
		t.Errorf("flags = %v, want %s", flags, FormatFlag)
	}
	if len(dirs) != 2 || dirs[0] != "/var/www/a" || dirs[1] != "/var/www/b" {
		t.Errorf("dirs = %v — an unknown flag must not become a watch path", dirs)
	}
	if HasFlag(flags, "--absent") {
		t.Error("HasFlag found a flag that was not passed")
	}
}
