package modsecurity

import (
	"fmt"
	"github.com/defensia/agent/internal/webserver"
	"log"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"
)

const (
	rulesDir      = "/etc/modsecurity/defensia"
	staticRules   = "defensia-static.conf"
	dynamicRules  = "defensia-dynamic.conf"
	ipBanRules    = "defensia-ipbans.conf"
	includeMarker = "# Defensia ModSecurity rules"
)

// Engine manages ModSecurity rule generation and Apache integration.
type Engine struct {
	mu            sync.Mutex
	available     bool
	apachectl     string
	modsecDir     string
	lastReload    time.Time
	reloadPending bool
}

// New detects if ModSecurity is installed and returns an engine.
func New() *Engine {
	e := &Engine{modsecDir: rulesDir}

	if !e.detectModSecurity() {
		return e
	}

	e.available = true
	os.MkdirAll(rulesDir, 0755)
	log.Printf("[modsec] ModSecurity detected, rules dir: %s", rulesDir)
	return e
}

// IsAvailable returns true if ModSecurity is installed.
func (e *Engine) IsAvailable() bool {
	return e.available
}

// Setup writes static rules and configures Apache to include them.
func (e *Engine) Setup() error {
	if !e.available {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	if err := e.writeStaticRules(); err != nil {
		return fmt.Errorf("write static rules: %w", err)
	}

	for _, f := range []string{dynamicRules, ipBanRules} {
		path := filepath.Join(rulesDir, f)
		if _, err := os.Stat(path); os.IsNotExist(err) {
			os.WriteFile(path, []byte("# Defensia dynamic rules\n"), 0644)
		}
	}

	if err := e.ensureInclude(); err != nil {
		return fmt.Errorf("ensure include: %w", err)
	}

	if err := e.reloadApache(); err != nil {
		return fmt.Errorf("reload apache: %w", err)
	}

	log.Printf("[modsec] setup complete — static rules active")
	return nil
}

// UpdateBannedIPs writes IP ban rules synced from the dashboard.
func (e *Engine) UpdateBannedIPs(ips []string) error {
	if !e.available || len(ips) == 0 {
		return nil
	}

	e.mu.Lock()
	defer e.mu.Unlock()

	var rules strings.Builder
	rules.WriteString("# Defensia banned IPs (synced from dashboard)\n")

	for i, ip := range ips {
		if i >= 500 {
			break // cap to prevent huge configs
		}
		id := 9900000 + i + 1
		rules.WriteString(fmt.Sprintf(
			"SecRule REMOTE_ADDR \"@ipMatch %s\" \"id:%d,phase:1,deny,status:403,nolog,msg:'Defensia: Banned IP'\"\n",
			ip, id,
		))
	}

	path := filepath.Join(rulesDir, ipBanRules)
	if err := os.WriteFile(path, []byte(rules.String()), 0644); err != nil {
		return err
	}

	return e.scheduleReload()
}

// detectLiteSpeedModSecurity reports whether the LiteSpeed on this host has
// ModSecurity inspecting requests.
//
// Two LiteSpeeds, two different answers.
//
// **OpenLiteSpeed** keeps ModSecurity in its own module tree and enables it with a
// `module mod_security { modsecurity on }` block in httpd_config.conf — nothing that
// apachectl can see. A customer serving from OpenLiteSpeed with ols-modsecurity, OWASP
// CRS and thousands of 403s in their error log was being told ModSecurity was "not
// installed", and offered an Apache install command that would have sat in front of no
// traffic.
//
// **LiteSpeed Enterprise** is a drop-in Apache replacement: it parses Apache's own
// httpd.conf, ModSecurity directives included, and applies them itself. Neither the
// OpenLiteSpeed module file nor its config format exists, so the check above returns
// false on every Enterprise host — and because Enterprise holds the public ports while
// the module answers to apachectl, Mismatch() then reports a WAF guarding the wrong
// door. Measured on `svr.radioenergy.to` (cPanel 11.138, LSWS Enterprise 6.3.8) on
// 1 Dec 2026: three waf_disabled events in eleven minutes on a host whose ModSecurity
// was where it belonged. That customer reinstalled the agent three times, rebuilt
// eight whitelists and toggled blocking on and off eight times chasing it.
//
// So on Enterprise, Apache carrying the module IS the answer — Apache's configuration
// is what LiteSpeed is executing.
//
// This leans toward reporting protection, in the one case where the arrangement cannot
// be read directly: Enterprise can in principle have ModSecurity switched off in its
// own admin console while Apache still carries the module, and we would miss it. That
// is the deliberate direction, the same one proxy.go takes — telling a protected
// customer their WAF is in the wrong place is the error that costs trust. Making it
// exact needs Enterprise's own config parsed, which needs a licensed Enterprise host
// to read; until there is one in the lab, this is the honest approximation.
//
// Detection only. Rule management stays Apache-only: writing an Apache rules file on an
// OpenLiteSpeed box would be dead weight, and claiming otherwise is worse than
// reporting nothing.
func detectLiteSpeedModSecurity(apacheHasModule bool) bool {
	if apacheHasModule && isLiteSpeedEnterprise() {
		return true
	}

	return liteSpeedModSecurityAt(
		[]string{
			"/usr/local/lsws/modules/mod_security.so",
			"/usr/local/lsws/modules/modsecurity.so",
		},
		"/usr/local/lsws/conf/httpd_config.conf",
	)
}

// isLiteSpeedEnterprise reports whether the LiteSpeed installed here is the
// Enterprise build rather than OpenLiteSpeed.
//
// The two are told apart by their configuration format, which is the distinction
// that matters: Enterprise stores its own config as XML (httpd_config.xml) and reads
// Apache's httpd.conf for everything else; OpenLiteSpeed stores plain text
// (httpd_config.conf) and reads no Apache config at all.
//
// The `openlitespeed` binary is checked as a negative guard rather than trusting the
// XML alone, so a host that somehow carries both files is not read as Enterprise.
func isLiteSpeedEnterprise() bool {
	return liteSpeedEnterpriseAt(
		"/usr/local/lsws/conf/httpd_config.xml",
		"/usr/local/lsws/bin/openlitespeed",
	)
}

// liteSpeedEnterpriseAt is isLiteSpeedEnterprise with its paths injected, so the
// decision can be tested without a licensed Enterprise install.
func liteSpeedEnterpriseAt(enterpriseConfig, openLiteSpeedBinary string) bool {
	if _, err := os.Stat(openLiteSpeedBinary); err == nil {
		return false
	}

	_, err := os.Stat(enterpriseConfig)

	return err == nil
}

// liteSpeedModSecurityAt is detectLiteSpeedModSecurity with its paths injected, so the
// config parsing can be tested without an OpenLiteSpeed install.
func liteSpeedModSecurityAt(modulePaths []string, configPath string) bool {
	moduleFound := false
	for _, so := range modulePaths {
		if _, err := os.Stat(so); err == nil {
			moduleFound = true
			break
		}
	}
	if !moduleFound {
		return false
	}

	// The module being present is not the same as it being switched on.
	data, err := os.ReadFile(configPath)
	if err != nil {
		return false
	}

	lower := strings.ToLower(string(data))
	idx := strings.Index(lower, "module mod_security")
	if idx < 0 {
		return false
	}

	// Look for `modsecurity on` inside the block that follows. Whitespace is not fixed:
	// OpenLiteSpeed writes its directives column-aligned, so the real file says
	// "modsecurity  on" with two spaces, and an exact-string match misses every
	// genuinely protected server.
	block := lower[idx:]
	if end := strings.Index(block, "\n}"); end > 0 {
		block = block[:end]
	}

	return modSecOnPattern.MatchString(block)
}

// `modsecurity<space>on` with any run of whitespace. Anchored on a word boundary so the
// neighbouring `modsecurity_rules` directive cannot satisfy it.
var modSecOnPattern = regexp.MustCompile(`\bmodsecurity\s+on\b`)

// IsActive reports whether ModSecurity is protecting this server, by any web server
// we recognise.
//
// Distinct from IsAvailable, which answers "can this engine manage rules here" and
// stays Apache-only. The panel needs the first question answered: telling an
// OpenLiteSpeed operator that ModSecurity is missing — and handing them an Apache
// install command — is wrong in a way that costs them trust and time.
// IsActive reports whether ModSecurity can actually inspect this host's public
// traffic.
//
// Three questions had been collapsed into one, and each collapse hid the next.
//
// The detection used to fall back to os.Stat on /etc/modsecurity/modsecurity.conf,
// so any host where the package had ever been installed reported ModSecurity
// active for ever after. That is the obvious bug. The subtler one is that even a
// genuinely loaded module proves nothing on its own: measured on one of our own
// servers on 19 Nov 2026, Apache had security2_module loaded and the agent had
// written its rules correctly — while nginx held :80 and :443 and nginx carried
// no ModSecurity at all. Module present, rules present, traffic unprotected.
//
// So the question is asked of the server that actually serves: whatever holds
// the public ports is the one that has to carry the module. Across the fleet,
// 15 of 127 agents reported ModSecurity active and only 5 had ever intercepted
// anything — and this is why.
//
// A container holding the port answers false: the module would live inside an
// image we cannot inspect from here, and claiming protection we cannot see is
// the failure this whole function exists to stop.
func (e *Engine) IsActive() bool {
	serving := webserver.OnPublicPorts()
	if serving != "" {
		apache := e != nil && e.IsAvailable()
		return decideActive(serving, apache, detectNginxModSecurity(), detectLiteSpeedModSecurity(apache))
	}

	// Nothing is serving the public ports — a box mid-provision, or with the
	// server stopped. There is no traffic to protect and no server to ask, so
	// fall back to whether any installed server carries the module. Never to
	// whether a configuration file exists.
	if e != nil && e.IsAvailable() {
		return true
	}

	if detectNginxModSecurity() {
		return true
	}

	return detectLiteSpeedModSecurity(e != nil && e.IsAvailable())
}

// Mismatch describes a ModSecurity that is loaded and configured correctly but
// sits in front of a server nobody reaches.
//
// Measured on one of our own hosts on 19 Nov 2026, and it explains the fleet-wide
// silence on its own: Apache had security2_module loaded, SecRuleEngine On,
// SecRequestBodyAccess On, and our rules included and working — a SQL injection
// against it returns 403 — while Apache listened on :8080 and :8443 and nginx
// served the public :80 and :443 with no ModSecurity at all. Everything was
// right except which door it was guarding.
//
// Empty string means no mismatch worth reporting: either the serving server
// carries the module, or there is nothing to compare.
func Mismatch(e *Engine) string {
	serving := webserver.OnPublicPorts()
	if serving == "" || serving == webserver.ContainerPublished {
		return ""
	}

	apache := e != nil && e.IsAvailable()
	nginx := detectNginxModSecurity()
	lite := detectLiteSpeedModSecurity(apache)

	// Owning the public ports is not the same as being in the request path.
	// nginx in front of Apache — what cPanel and Plesk build by default — runs
	// every request through Apache's ModSecurity without Apache holding a
	// public port at all. See proxy.go.
	if proxiedToInspector(serving, apache) {
		return ""
	}

	return describeMismatch(serving, apache, nginx, lite)
}

// describeMismatch is Mismatch's wording, separated from the probing so it can
// be tested without a web server.
//
// Naming the server that DOES have the module is the whole point of the message:
// the customer has already done the work, and telling them "no WAF" would be
// both wrong and insulting.
func describeMismatch(serving string, apache, nginx, lite bool) string {
	if serving == "" || serving == webserver.ContainerPublished {
		return ""
	}

	if decideActive(serving, apache, nginx, lite) {
		return ""
	}

	switch {
	case apache && serving != "apache":
		return "ModSecurity is loaded in Apache, but " + serving + " serves the public ports"
	case nginx && serving != "nginx":
		return "ModSecurity is loaded in nginx, but " + serving + " serves the public ports"
	case lite && serving != "litespeed":
		return "ModSecurity is loaded in LiteSpeed, but " + serving + " serves the public ports"
	}

	return ""
}

// decideActive is IsActive's rule, separated from the probing so it can be
// tested: OnPublicPorts reads live sockets and cannot be faked in a unit test,
// but the decision it feeds is the part worth pinning.
func decideActive(serving string, apacheHasModule, nginxHasModule, liteSpeedHasModule bool) bool {
	switch serving {
	case "apache":
		return apacheHasModule
	case "nginx":
		return nginxHasModule
	case "litespeed":
		return liteSpeedHasModule
	case webserver.ContainerPublished:
		return false
	}

	return false
}

func (e *Engine) detectModSecurity() bool {
	for _, cmd := range []string{"apachectl", "apache2ctl", "/usr/sbin/apachectl", "/usr/sbin/apache2ctl"} {
		if path, err := exec.LookPath(cmd); err == nil {
			e.apachectl = path
			break
		}
	}

	if e.apachectl == "" {
		return false
	}

	out, err := exec.Command(e.apachectl, "-M").CombinedOutput()
	if err != nil {
		return false
	}

	return ParseApacheModules(string(out))
}

// ParseApacheModules reports whether `apachectl -M` lists a ModSecurity module.
func ParseApacheModules(output string) bool {
	return strings.Contains(output, "security2_module") || strings.Contains(output, "security_module")
}

// nginxModSecurityPaths are the configuration files to search for a dynamic
// module load, when `nginx -V` does not name the module as compiled in.
var nginxModSecurityPaths = []string{
	"/etc/nginx/nginx.conf",
	"/usr/local/nginx/conf/nginx.conf",
	"/opt/nginx/conf/nginx.conf",
}

// detectNginxModSecurity reports whether the host's nginx can actually run
// ModSecurity rules.
//
// Two ways it can: compiled in, which `nginx -V` names on stderr, or loaded
// dynamically, which needs a load_module line in the configuration. Both are
// checked because distributions differ and because a module file sitting on
// disk is not a module that is loaded.
func detectNginxModSecurity() bool {
	return nginxModSecurityAt(nginxVersionOutput, nginxModSecurityPaths)
}

// nginxVersionOutput runs `nginx -V`, which writes to stderr.
func nginxVersionOutput() string {
	path, err := exec.LookPath("nginx")
	if err != nil {
		return ""
	}

	out, err := exec.Command(path, "-V").CombinedOutput()
	if err != nil {
		return ""
	}

	return string(out)
}

// nginxModSecurityAt is detectNginxModSecurity with its inputs injected, so the
// decision can be tested without an nginx install.
func nginxModSecurityAt(version func() string, configPaths []string) bool {
	if strings.Contains(strings.ToLower(version()), "modsecurity") {
		return true
	}

	for _, conf := range configPaths {
		data, err := os.ReadFile(conf)
		if err != nil {
			continue
		}

		if HasModSecurityLoadModule(string(data)) {
			return true
		}
	}

	return false
}

// HasModSecurityLoadModule reports whether an nginx configuration loads the
// ModSecurity module dynamically, ignoring commented-out lines.
func HasModSecurityLoadModule(config string) bool {
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}

		if strings.HasPrefix(line, "load_module") && strings.Contains(strings.ToLower(line), "modsecurity") {
			return true
		}
	}

	return false
}

func (e *Engine) writeStaticRules() error {
	rules := `# Defensia ModSecurity Static Rules
# Auto-generated — do not edit manually

# ─── SQL Injection ───
SecRule ARGS|ARGS_NAMES|REQUEST_URI "@rx (?i)(union\s+(all\s+)?select|select\s+.*from\s+information_schema|or\s+1\s*=\s*1|'\s*or\s*'|benchmark\s*\(|sleep\s*\(\d)" \
    "id:9910001,phase:2,deny,status:403,log,msg:'Defensia: SQL Injection',severity:'CRITICAL'"

# ─── XSS ───
SecRule ARGS|REQUEST_URI "@rx (?i)(<script[^>]*>|javascript\s*:|onerror\s*=|onload\s*=|document\.cookie|\.fromCharCode)" \
    "id:9910002,phase:2,deny,status:403,log,msg:'Defensia: XSS',severity:'CRITICAL'"

# ─── RCE ───
SecRule ARGS|REQUEST_URI "@rx (?i)(eval\s*\(|exec\s*\(|system\s*\(|passthru\s*\(|shell_exec\s*\(|proc_open\s*\(|popen\s*\(|\$\{jndi:|php://filter|php://input)" \
    "id:9910003,phase:2,deny,status:403,log,msg:'Defensia: RCE',severity:'CRITICAL'"

# ─── Path Traversal ───
# ARGS and phase:2 together, not either alone: REQUEST_URI already carries the
# query string, so the only ground left to gain is the request body — and ARGS
# is not populated from a body until phase 2. Widening the target while staying
# in phase:1 measured as exactly inert (+0.000 TPR).
SecRule ARGS|ARGS_NAMES|REQUEST_URI "@rx (?:\.\.\/|\.\.\\|%2e%2e%2f|%2e%2e\/|\.\.%2f|%252e%252e)" \
    "id:9910004,phase:2,deny,status:403,log,msg:'Defensia: Path Traversal',severity:'HIGH'"

# ─── SSRF ───
SecRule ARGS|REQUEST_URI "@rx (?i)(169\.254\.169\.254|metadata\.google|file:\/\/|gopher:\/\/|dict:\/\/)" \
    "id:9910005,phase:2,deny,status:403,log,msg:'Defensia: SSRF',severity:'CRITICAL'"

# ─── Shellshock ───
SecRule REQUEST_HEADERS "@rx \(\)\s*\{" \
    "id:9910006,phase:1,deny,status:403,log,msg:'Defensia: Shellshock',severity:'CRITICAL'"

# ─── Web Shell Access ───
SecRule REQUEST_URI "@rx (?i)(c99\.php|r57\.php|shell\.php|cmd\.php|wso\.php|b374k|alfa\.php)" \
    "id:9910007,phase:1,deny,status:403,log,msg:'Defensia: Web Shell Access',severity:'CRITICAL'"

# ─── Env File Probe ───
SecRule REQUEST_URI "@rx (?i)(\.env$|\.env\.local|\.env\.production|\.env\.backup)" \
    "id:9910008,phase:1,deny,status:403,log,msg:'Defensia: Env Probe',severity:'HIGH'"

# ─── Config Probe ───
SecRule REQUEST_URI "@rx (?i)(wp-config\.php\.bak|\.git/config|web\.config|\.htpasswd|server-status|server-info)" \
    "id:9910009,phase:1,deny,status:403,log,msg:'Defensia: Config Probe',severity:'HIGH'"

# ─── Header Injection ───
# Literal CR/LF only. REQUEST_HEADERS holds values the HTTP parser has already
# split on CRLF, so a percent-encoded newline sitting inside one of those values
# cannot split a header — header injection needs a literal CR/LF to be there.
# The encoded alternatives therefore detected nothing this rule is named for and
# did match opaque session data: %0a/%0d inside Cookie values accounted for
# 1,084 of 2,261 measured false positives (48% of all of them).
SecRule REQUEST_HEADERS "@rx (\r\n|\n|\r)" \
    "id:9910010,phase:1,deny,status:403,log,msg:'Defensia: Header Injection',severity:'HIGH'"

# ─── Log4Shell ───
SecRule ARGS|REQUEST_HEADERS "@rx \$\{jndi:" \
    "id:9910012,phase:1,deny,status:403,log,msg:'Defensia: Log4Shell',severity:'CRITICAL'"

# ─── Spring4Shell ───
SecRule ARGS_NAMES "@rx class\.module\.classLoader" \
    "id:9910013,phase:2,deny,status:403,log,msg:'Defensia: Spring4Shell',severity:'CRITICAL'"

# ─── Scanner Blocking ───
SecRule REQUEST_HEADERS:User-Agent "@rx (?i)(sqlmap|nikto|nmap|masscan|dirbuster|gobuster|wpscan|nuclei|acunetix|nessus)" \
    "id:9910014,phase:1,deny,status:403,nolog,msg:'Defensia: Scanner',severity:'MEDIUM'"

# ─── php2shell (CVE-2026-109618 / CVE-2026-109619) ───
# Multipart body that drives the session upload_progress handler AND carries a
# PHP open tag or a serialized object in a filename or a body-supplied session id.
# Phase 2: the discriminating data is in the request body. Specific by design —
# a legit upload sends filename="x.php" (no "<?php" tag) and PHPSESSID in a cookie,
# not the body. Partial detector of the known exploit shape, not a complete block.
SecRule ARGS_NAMES "@streq PHP_SESSION_UPLOAD_PROGRESS" \
    "id:9910015,phase:2,deny,status:403,log,msg:'Defensia: php2shell CVE-2026-109618/109619 attempt',severity:'CRITICAL',chain"
    SecRule FILES_NAMES|ARGS:PHPSESSID "@rx (?i)(<\?php|\|O:[0-9]+:|php_serialize|<\?=)"
`

	path := filepath.Join(rulesDir, staticRules)
	return os.WriteFile(path, []byte(rules), 0644)
}

func (e *Engine) ensureInclude() error {
	includeTargets := []string{
		"/etc/modsecurity/modsecurity.conf",
		"/etc/apache2/mods-enabled/security2.conf",
		"/etc/httpd/conf.d/mod_security.conf",
		"/usr/local/apache/conf/modsec2.conf",
	}

	for _, target := range includeTargets {
		content, err := os.ReadFile(target)
		if err != nil {
			continue
		}

		if strings.Contains(string(content), includeMarker) {
			return nil
		}

		include := fmt.Sprintf("\n%s\nIncludeOptional %s/*.conf\n", includeMarker, rulesDir)
		f, err := os.OpenFile(target, os.O_APPEND|os.O_WRONLY, 0644)
		if err != nil {
			continue
		}
		_, err = f.WriteString(include)
		f.Close()
		if err != nil {
			continue
		}

		log.Printf("[modsec] added Include directive to %s", target)
		return nil
	}

	confDirs := []string{"/etc/apache2/conf-enabled", "/etc/httpd/conf.d", "/usr/local/apache/conf/includes"}
	for _, dir := range confDirs {
		if _, err := os.Stat(dir); err == nil {
			confPath := filepath.Join(dir, "defensia-modsec.conf")
			content := fmt.Sprintf("%s\n<IfModule security2_module>\n    IncludeOptional %s/*.conf\n</IfModule>\n", includeMarker, rulesDir)
			if err := os.WriteFile(confPath, []byte(content), 0644); err == nil {
				log.Printf("[modsec] created include conf at %s", confPath)
				return nil
			}
		}
	}

	return fmt.Errorf("could not find suitable Apache config for Include")
}

func (e *Engine) scheduleReload() error {
	if time.Since(e.lastReload) < 5*time.Minute {
		if !e.reloadPending {
			e.reloadPending = true
			go func() {
				time.Sleep(5*time.Minute - time.Since(e.lastReload))
				e.mu.Lock()
				defer e.mu.Unlock()
				if e.reloadPending {
					e.reloadApache()
					e.reloadPending = false
				}
			}()
		}
		return nil
	}
	return e.reloadApache()
}

func (e *Engine) reloadApache() error {
	if e.apachectl == "" {
		return fmt.Errorf("apachectl not found")
	}

	if out, err := exec.Command(e.apachectl, "configtest").CombinedOutput(); err != nil {
		log.Printf("[modsec] config test failed: %s", string(out))
		return fmt.Errorf("config test failed: %w", err)
	}

	if err := exec.Command(e.apachectl, "graceful").Run(); err != nil {
		return fmt.Errorf("graceful reload failed: %w", err)
	}

	e.lastReload = time.Now()
	log.Printf("[modsec] Apache reloaded gracefully")
	return nil
}
