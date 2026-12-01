package modsecurity

import (
	"os"
	"path/filepath"
	"testing"
)

// A customer serving from OpenLiteSpeed with ols-modsecurity, OWASP CRS and thousands of
// 403s in their error log was told ModSecurity was "not installed", because detection
// only ever asked apachectl.
func TestLiteSpeedModSecurityDetection(t *testing.T) {
	// The block shape OpenLiteSpeed writes in httpd_config.conf.
	enabled := `
serverName                OLS
module mod_security {
  modsecurity  on
  modsecurity_rules ` + "`" + `
    SecRuleEngine On
  ` + "`" + `
  ls_enabled              1
}
`
	disabled := `
module mod_security {
  modsecurity  off
  ls_enabled              0
}
`
	absent := `
serverName                OLS
module cache {
  ls_enabled              1
}
`

	cases := []struct {
		name        string
		config      string
		writeModule bool
		want        bool
	}{
		{"module present and switched on", enabled, true, true},
		{"module present but switched off", disabled, true, false},
		{"no mod_security block at all", absent, true, false},
		// The .so missing means OpenLiteSpeed cannot load it whatever the config says.
		{"config says on but module is not installed", enabled, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			cfg := filepath.Join(dir, "httpd_config.conf")
			if err := os.WriteFile(cfg, []byte(tc.config), 0o600); err != nil {
				t.Fatal(err)
			}

			so := filepath.Join(dir, "mod_security.so")
			if tc.writeModule {
				if err := os.WriteFile(so, []byte("ELF"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			if got := liteSpeedModSecurityAt([]string{so}, cfg); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

func TestLiteSpeedDetectionIsSafeWhenNothingIsInstalled(t *testing.T) {
	dir := t.TempDir()
	if liteSpeedModSecurityAt(
		[]string{filepath.Join(dir, "nope.so")},
		filepath.Join(dir, "nope.conf"),
	) {
		t.Error("reported ModSecurity on a box with no OpenLiteSpeed at all")
	}
}

// A cPanel host running LiteSpeed Enterprise 6.3.8 with ModSecurity in Apache was
// told three times in eleven minutes that its WAF was guarding the wrong door.
// Enterprise executes Apache's configuration, so Apache carrying the module is
// exactly where it belongs — the detector simply had no idea Enterprise existed.
func TestLiteSpeedEnterpriseIsToldApartFromOpenLiteSpeed(t *testing.T) {
	cases := []struct {
		name            string
		writeEnterprise bool
		writeOLSBinary  bool
		want            bool
	}{
		{"Enterprise: XML config, no openlitespeed binary", true, false, true},
		{"OpenLiteSpeed: its binary is present", false, true, false},
		// The negative guard: a host carrying both is not read as Enterprise,
		// because the OpenLiteSpeed path can be checked directly and this one cannot.
		{"both present reads as OpenLiteSpeed", true, true, false},
		{"neither: no LiteSpeed at all", false, false, false},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			dir := t.TempDir()
			xml := filepath.Join(dir, "httpd_config.xml")
			bin := filepath.Join(dir, "openlitespeed")

			if tc.writeEnterprise {
				if err := os.WriteFile(xml, []byte("<httpdConfig/>"), 0o600); err != nil {
					t.Fatal(err)
				}
			}
			if tc.writeOLSBinary {
				if err := os.WriteFile(bin, []byte("ELF"), 0o600); err != nil {
					t.Fatal(err)
				}
			}

			if got := liteSpeedEnterpriseAt(xml, bin); got != tc.want {
				t.Errorf("got %v, want %v", got, tc.want)
			}
		})
	}
}

// The mismatch must stay silent for LiteSpeed Enterprise with ModSecurity in Apache,
// and must still fire for OpenLiteSpeed without it — the warning is correct there.
func TestMismatchWordingForLiteSpeed(t *testing.T) {
	cases := []struct {
		name    string
		serving string
		apache  bool
		nginx   bool
		lite    bool
		want    string
	}{
		{
			// detectLiteSpeedModSecurity reports lite=true on Enterprise when Apache
			// carries the module, which is what silences this.
			name:    "Enterprise serving with ModSecurity inherited from Apache",
			serving: "litespeed",
			apache:  true,
			lite:    true,
			want:    "",
		},
		{
			name:    "LiteSpeed serving and nothing carries the module",
			serving: "litespeed",
			apache:  true,
			lite:    false,
			want:    "ModSecurity is loaded in Apache, but litespeed serves the public ports",
		},
		{
			name:    "LiteSpeed serving and it carries the module itself",
			serving: "litespeed",
			lite:    true,
			want:    "",
		},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := describeMismatch(tc.serving, tc.apache, tc.nginx, tc.lite); got != tc.want {
				t.Errorf("got %q, want %q", got, tc.want)
			}
		})
	}
}
