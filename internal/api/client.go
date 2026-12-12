package api

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"strings"
	"sync/atomic"
	"time"

	"github.com/defensia/agent/internal/csfsotwire"
	"github.com/defensia/agent/internal/mailwire"
)

type Client struct {
	baseURL    string
	token      string
	userAgent  string
	httpClient *http.Client

	// Async event queue: producers (watchers) push via QueueEvent(); a single
	// consumer goroutine batches and flushes to /events. Decouples detection
	// throughput from API latency and bounds goroutine count under flood.
	eventCh      chan EventRequest
	eventDropped uint64

	// legacyFwModeWarned: logged once per process, not once per fallback
	// heartbeat (phase 17 NFT-03) — see Heartbeat.
	legacyFwModeWarned atomic.Bool

	// Event aggregation (phase 19 AGG-02/AGG-04): agg merges repeated,
	// non-critical events into rollups behind an explicit panel capability
	// handshake (see pipeline.go, ConfigureAggregation). now/sleep are
	// overridden in tests for determinism; aggTick governs how often
	// agg.FlushDue is polled by eventConsumerLoop.
	agg     *Aggregator
	now     func() time.Time
	sleep   func(time.Duration)
	aggTick time.Duration

	// consumerRunning/stopCh let Shutdown flush and drain deterministically
	// whether or not StartEventConsumer was ever called (see pipeline.go).
	consumerRunning atomic.Bool
	stopCh          chan shutdownRequest

	// Event pipeline counters (phase 19 AGG-04): every loss is now counted
	// instead of silently discarded. See pipeline.go EventPipelineStats.
	droppedQueueFull  uint64
	droppedSendFailed uint64
	droppedRejected   uint64
	batchesSent       uint64
	eventsSent        uint64
	retries           uint64
}

const (
	eventQueueSize  = 2000
	eventBatchSize  = 50
	eventFlushEvery = 5 * time.Second
)

func New(baseURL, token string) *Client {
	return &Client{
		baseURL:   baseURL,
		token:     token,
		userAgent: "DefensiaAgent/1.0",
		httpClient: &http.Client{
			Timeout: 15 * time.Second,
		},
		eventCh: make(chan EventRequest, eventQueueSize),
		agg:     NewAggregator(),
		now:     time.Now,
		sleep:   time.Sleep,
		aggTick: time.Second,
		stopCh:  make(chan shutdownRequest),
	}
}

// QueueEvent enqueues an event for async batched delivery. Non-blocking: if the
// queue is full, the event is dropped and a counter is incremented. Use this
// from hot paths (watchers, scorer) instead of calling ReportEvents directly.
//
// Every event first passes through the Aggregator (phase 19 AGG-02): when
// aggregation is disabled (the default, and the only state possible against
// a panel that never advertised support — see ConfigureAggregation), Add is
// a pass-through and this behaves exactly as before. Add returns zero, one,
// or (via FlushDue/FlushAll elsewhere) more events; QueueEvent enqueues
// whatever it returns right now.
func (c *Client) QueueEvent(e EventRequest) {
	e.SourceIP = cleanSourceIP(e.Type, e.SourceIP)
	for _, out := range c.agg.Add(e, c.now()) {
		c.enqueue(out)
	}
}

// enqueue is the non-blocking send QueueEvent used before aggregation
// existed. Also used by the aggregator's own leading-edge/rollup output and
// by ConfigureAggregation's reconfigure flush, so every path that puts an
// event on the wire counts a full queue the same way.
func (c *Client) enqueue(e EventRequest) {
	select {
	case c.eventCh <- e:
	default:
		atomic.AddUint64(&c.eventDropped, 1)
		atomic.AddUint64(&c.droppedQueueFull, 1)
	}
}

// badSourceIPs counts events whose source_ip was not an IP and was cleared.
var badSourceIPs uint64

// cleanSourceIP returns ip if it parses as an IP address (brackets stripped),
// or "" otherwise. The server rejects the whole batch with a 422 when a single
// event carries a malformed source_ip, so a bad value must never be sent.
func cleanSourceIP(eventType, ip string) string {
	if ip == "" {
		return ""
	}
	trimmed := strings.Trim(strings.TrimSpace(ip), "[]")
	if net.ParseIP(trimmed) != nil {
		return trimmed
	}
	if n := atomic.AddUint64(&badSourceIPs, 1); n == 1 || n%100 == 0 {
		if len(ip) > 64 {
			ip = ip[:64]
		}
		log.Printf("[api] cleared invalid source_ip %q on %s event (%d so far)", ip, eventType, n)
	}
	return ""
}

// EventQueueStats returns current queue depth and total dropped count.
func (c *Client) EventQueueStats() (depth int, dropped uint64) {
	return len(c.eventCh), atomic.LoadUint64(&c.eventDropped)
}

// StartEventConsumer launches the background goroutine that drains the event
// queue and ships events in batches. Call once at agent startup.
func (c *Client) StartEventConsumer() {
	// Set synchronously (not inside the goroutine) so a Shutdown called
	// immediately after StartEventConsumer never races the "is the consumer
	// running" check against the goroutine's own startup.
	c.consumerRunning.Store(true)
	go c.eventConsumerLoop()
}

// eventConsumerLoop drains c.eventCh, batches events up to eventBatchSize,
// and ships each batch via sendWithRetry (phase 19 AGG-04: bounded retry,
// every drop counted — see pipeline.go). A second ticker polls the
// Aggregator for windows that have closed (FlushDue) at c.aggTick cadence,
// feeding its output into the same batch/flush path. On Shutdown's signal
// (stopCh) it flushes everything pending (aggregator + queue) once, within
// the caller's deadline, and exits.
func (c *Client) eventConsumerLoop() {
	batch := make([]EventRequest, 0, eventBatchSize)
	ticker := time.NewTicker(eventFlushEvery)
	defer ticker.Stop()

	aggTicker := time.NewTicker(c.aggTick)
	defer aggTicker.Stop()

	// noShutdownDeadline bounds retry scheduling for ordinary (non-shutdown)
	// flushes so far in the future that maxSendAttempts, not the deadline,
	// is what actually stops retrying — Shutdown is the only caller that
	// supplies a real, tight deadline.
	noShutdownDeadline := func() time.Time {
		return c.now().Add(24 * time.Hour)
	}

	flush := func(deadline time.Time) {
		if len(batch) == 0 {
			return
		}
		c.sendWithRetry(batch, deadline)
		batch = batch[:0]
	}

	appendOut := func(items []EventRequest, deadline time.Time) {
		for _, item := range items {
			batch = append(batch, item)
			if len(batch) >= eventBatchSize {
				flush(deadline)
			}
		}
	}

	for {
		select {
		case e := <-c.eventCh:
			appendOut([]EventRequest{e}, noShutdownDeadline())

		case <-aggTicker.C:
			appendOut(c.agg.FlushDue(c.now()), noShutdownDeadline())

		case <-ticker.C:
			flush(noShutdownDeadline())
			if dropped := atomic.SwapUint64(&c.eventDropped, 0); dropped > 0 {
				log.Printf("[api] event queue: %d events dropped in last %s (queue cap=%d)", dropped, eventFlushEvery, eventQueueSize)
			}

		case req := <-c.stopCh:
			appendOut(c.agg.FlushAll(c.now()), req.deadline)
			for draining := true; draining; {
				select {
				case e := <-c.eventCh:
					appendOut([]EventRequest{e}, req.deadline)
				default:
					draining = false
				}
			}
			flush(req.deadline)
			close(req.done)
			return
		}
	}
}

// SetVersion updates the User-Agent string with the actual agent version.
func (c *Client) SetVersion(version string) {
	c.userAgent = "DefensiaAgent/" + version
}

// RegisterRequest holds the data sent during agent registration.
type RegisterRequest struct {
	InstallToken string `json:"install_token"`
	Name         string `json:"name"`
	Hostname     string `json:"hostname"`
	IPAddress    string `json:"ip_address"`
	OS           string `json:"os"`
	OSVersion    string `json:"os_version"`
	Version      string `json:"version"`
}

// RegisterResponse is what the server returns after registration.
type RegisterResponse struct {
	Token string `json:"token"`
	Agent struct {
		ID int64 `json:"id"`
	} `json:"agent"`
	Reverb struct {
		URL          string `json:"url"`
		AppKey       string `json:"app_key"`
		AuthEndpoint string `json:"auth_endpoint"`
	} `json:"reverb"`
}

// SystemMetrics holds server performance data.
type SystemMetrics struct {
	CPUPercent    float64 `json:"cpu_percent"`
	MemoryTotal   uint64  `json:"memory_total"`
	MemoryUsed    uint64  `json:"memory_used"`
	MemoryPercent float64 `json:"memory_percent"`
	DiskTotal     uint64  `json:"disk_total"`
	DiskUsed      uint64  `json:"disk_used"`
	DiskPercent   float64 `json:"disk_percent"`
	LoadAvg1      float64 `json:"load_avg_1"`
	LoadAvg5      float64 `json:"load_avg_5"`
	LoadAvg15     float64 `json:"load_avg_15"`
	NetBytesIn    uint64  `json:"net_bytes_in"`
	NetBytesOut   uint64  `json:"net_bytes_out"`
}

// HeartbeatRequest is sent every 60s.
type HeartbeatRequest struct {
	Status            string         `json:"status"`
	Version           string         `json:"version"`
	Timestamp         string         `json:"timestamp"`
	IPAddress         string         `json:"ip_address,omitempty"`
	ZombieCount       int            `json:"zombie_count"`
	WebServer         string         `json:"web_server,omitempty"`
	WebServerVersion  string         `json:"web_server_version,omitempty"`
	Metrics           *SystemMetrics `json:"metrics,omitempty"`
	MonitoredDomains  []string       `json:"monitored_domains,omitempty"`
	MonitoredLogPaths []string       `json:"monitored_log_paths,omitempty"`
	FirewallMode      string         `json:"firewall_mode,omitempty"`
	// Pointers so false and 0 are reported, not dropped: the panel needs to
	// tell "geoblocking configured but not running" apart from an old agent.
	GeoIPLoaded       *bool              `json:"geoip_loaded,omitempty"`
	GeoblockEnforced  *bool              `json:"geoblock_enforced,omitempty"`
	GeoblockCountries *int               `json:"geoblock_countries,omitempty"`
	BanCapacity       int                `json:"ban_capacity,omitempty"`
	ActiveBans        int                `json:"active_bans,omitempty"`
	KubernetesInfo    interface{}        `json:"kubernetes_info,omitempty"`
	YaraInstalled     bool               `json:"yara_installed,omitempty"`
	ModsecActive      bool               `json:"modsec_active,omitempty"`
	RequestsAnalyzed  uint64             `json:"requests_analyzed,omitempty"`
	ListeningServices []ListeningService `json:"listening_services,omitempty"`
	Runtime           *RuntimeStats      `json:"runtime,omitempty"`
	// Capabilities is always sent by a 16.1+ agent binary (CONTRACT §2), even
	// when CSFSot below is nil -- it is how the panel tells "old agent" from
	// "new agent that just has nothing to report yet" apart.
	Capabilities []string `json:"capabilities,omitempty"`
	// CSFSot is the csf_sot heartbeat block (CONTRACT §2): omitted entirely
	// when CSF is absent or the org's integration is paused.
	CSFSot *csfsotwire.Report `json:"csf_sot,omitempty"`
	// CSFHeartbeatFields is embedded as a pointer (not tagged) so
	// encoding/json promotes its fields to the top level. A nil pointer
	// means "nothing to report"
	// and drops every csf_* key entirely (COL-06) — see csf.go for why this
	// replaces the old flat CSF* fields with `omitempty` on bool/int, which
	// could never distinguish "false" from "absent".
	*CSFHeartbeatFields
	// CSFPaused reports the kill-switch state independently of CSF being
	// installed: a non-nil pointer is always sent (so csf_paused:false is a
	// real signal, not noise), while nil (integration never touched) omits
	// the key entirely.
	CSFPaused           *bool    `json:"csf_paused,omitempty"`
	ControlPanel        string   `json:"control_panel,omitempty"`
	ControlPanelVersion string   `json:"control_panel_version,omitempty"`
	PanelDomains        []string `json:"panel_domains,omitempty"`
	FanotifyActive      bool     `json:"fanotify_active,omitempty"`
	FanotifyPermMode    bool     `json:"fanotify_perm_mode,omitempty"`
	RtFilesInspected    int64    `json:"rt_files_inspected,omitempty"`
	RtFilesBlocked      int64    `json:"rt_files_blocked,omitempty"`
	// BanExecutorState (phase 18): omitted entirely (not even a null) when
	// CSF is not installed on this host — the one case it is ever nil.
	BanExecutorState *BanExecutorState `json:"ban_executor_state,omitempty"`
	// EventPipeline reports the agent's own event queue/aggregation/drop
	// counters (phase 19 AGG-04), stored by the panel and used to warn once
	// per hour on rising drops. See EventPipelineStats in pipeline.go.
	EventPipeline *EventPipelineStats `json:"event_pipeline,omitempty"`
	// MailDelivery is the outbound mail delivery tally for the interval just
	// ended: per receiving host and sending address, how much mail each
	// receiver took and how much it turned away. It is the denominator the
	// mail_delivery_refused events never had — "8 refused" cannot be read
	// without it.
	//
	// nil (key absent) means this host runs no mail server, or the agent is
	// too old to report. A block with an empty rows list means the mail
	// watcher is running and saw no outbound mail, which is a real reading and
	// must stay distinguishable from the other two: requests_analyzed above is
	// a bare counter reading 0 on all 80 agents in production precisely
	// because nothing in the payload can tell those cases apart.
	//
	// Deliberately an aggregate and not events — see mailwire.Delivery.
	MailDelivery *mailwire.Delivery `json:"mail_delivery,omitempty"`
	// MailSenders is the set of addresses this host can send mail from, each
	// with the evidence for it: a candidate read off the host's interfaces, or
	// a sender confirmed by Postfix's own resolved configuration.
	//
	// It is what lets the mail reputation card stop assuming the agent's own
	// heartbeat source address is the address that sends mail. On a host
	// sending per client domain it often is not, and a clean card on the wrong
	// address is worse than no card.
	//
	// nil (key absent) means this host runs no mail service and Postfix
	// confirms no sender, or the discovery has not answered yet, or the agent
	// is too old to report. A block whose addresses list is empty means we
	// asked a mail host and it has no usable sending address — a real reading,
	// and one that must stay distinguishable from the three above for the
	// reason requests_analyzed's 0 cannot be.
	//
	// Cached in the agent and refreshed on a long interval, not re-derived per
	// heartbeat: see mailwire.Senders and mail_senders.go.
	MailSenders *mailwire.Senders `json:"mail_senders,omitempty"`
}

// RuntimeStats reports the agent's own resource usage so we can detect leaks
// remotely instead of waiting for the host to OOM.
type RuntimeStats struct {
	GoroutineCount int    `json:"goroutine_count"`
	HeapAllocBytes uint64 `json:"heap_alloc_bytes"`
	HeapSysBytes   uint64 `json:"heap_sys_bytes"`
	RSSBytes       uint64 `json:"rss_bytes,omitempty"`
	UptimeSeconds  int64  `json:"uptime_seconds"`
	EventQueueLen  int    `json:"event_queue_len,omitempty"`
	EventDropped   uint64 `json:"event_dropped,omitempty"`
}

// ListeningService represents a TCP port in LISTEN state with its process.
type ListeningService struct {
	Port    int    `json:"port"`
	Process string `json:"process"`
	Proto   string `json:"proto"` // "tcp" or "tcp6"
}

// HeartbeatResponse is the server's reply to a heartbeat.
type HeartbeatResponse struct {
	Status               string  `json:"status"`
	LastSeenAt           string  `json:"last_seen_at"`
	LatestAgentVersion   *string `json:"latest_agent_version,omitempty"`
	AgentDownloadBaseURL *string `json:"agent_download_base_url,omitempty"`
	K8sDomainLimit       int     `json:"k8s_domain_limit,omitempty"`

	// PendingSoftwareAudit carries an audit the panel asked for and we never ran.
	//
	// Audit requests used to arrive only as a WebSocket broadcast, so an agent that
	// was offline at that moment never heard about it and the request sat unanswered
	// for ever. Across the fleet that left servers whose newest inventory was from
	// February still being matched against today's advisories. Offering it on the
	// heartbeat means a request survives being missed.
	PendingSoftwareAudit *int64 `json:"pending_software_audit,omitempty"`

	// CSFSot is the heartbeat response's sync-trigger hint (CONTRACT §3):
	// present only when a csf_sot_states row exists at all (mode csf -> just
	// {"mode":"csf"}).
	CSFSot *csfsotwire.Hint `json:"csf_sot,omitempty"`
}

// BanRequest reports a newly banned IP to the server.
type BanRequest struct {
	IPAddress string  `json:"ip_address"`
	Reason    string  `json:"reason"`
	BanCount  int     `json:"ban_count"`
	ExpiresAt *string `json:"expires_at,omitempty"`
}

// AgentUpdateInfo contains version information for auto-updates.
type AgentUpdateInfo struct {
	LatestVersion   string `json:"latest_version"`
	DownloadBaseURL string `json:"download_base_url"`
}

// WafRule is a dynamic WAF detection pattern synced from the panel.
// Target: "uri" | "ua" | "referer" | "honeypot"
// Category maps to an existing eventType (sql_injection, rce_attempt, etc.)
type WafRule struct {
	ID       int64  `json:"id"`
	Category string `json:"category"`
	Pattern  string `json:"pattern"`
	Target   string `json:"target"`
	IsRegex  bool   `json:"is_regex"`
}

// BotFingerprint describes a known bot pattern synced from the panel.
type BotFingerprint struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Pattern  string `json:"ua_pattern"`
	IsRegex  bool   `json:"is_regex"`
	Category string `json:"category"`
	Action   string `json:"action"` // allow, log, block
}

// ThreatEntry is a blocked IP or CIDR from an external threat feed.
// Source identifies the feed slug (e.g. "spamhaus-drop", "feodo-tracker").
type ThreatEntry struct {
	IP     *string `json:"ip"`
	CIDR   *string `json:"cidr"`
	Source string  `json:"source"`
}

// DetectionRule is a log-based detection pattern synced from the panel.
type DetectionRule struct {
	ID      int64  `json:"id"`
	Service string `json:"service"`
	Pattern string `json:"pattern"`
	Reason  string `json:"reason"`
}

// SyncResponse is the initial state fetched at startup.
type SyncResponse struct {
	Config               SyncConfig             `json:"config"`
	Rules                []Rule                 `json:"rules"`
	Bans                 []Ban                  `json:"bans"`
	Whitelists           []WhitelistEntry       `json:"whitelists"`
	AgentUpdate          *AgentUpdateInfo       `json:"agent_update,omitempty"`
	DetectionRules       []DetectionRule        `json:"detection_rules"`
	BotFingerprints      []BotFingerprint       `json:"bot_fingerprints"`
	WafRules             []WafRule              `json:"waf_rules"`
	ThreatFeed           []ThreatEntry          `json:"threat_feed"`
	MalwareAllowlist     []MalwareIgnoreEntry   `json:"malware_allowlist"`
	MalwareSignatures    []MalwareSyncSignature `json:"malware_signatures"`
	YaraRules            *YaraRulesSync         `json:"yara_rules,omitempty"`
	YaraInstallRequested bool                   `json:"yara_install_requested"`
	MalwareScanRequested bool                   `json:"malware_scan_requested"`
	QuarantinePending    []string               `json:"quarantine_pending"`
	CSFPortActions       []CSFPortAction        `json:"csf_port_actions"`

	// CSFIntegrationDisabled is the org-level kill switch (plan 15-04): the
	// panel always serializes this field (default false), never omits it, so
	// an old agent never has to guess that an absent key means false. The
	// agent echoes no field back for it; it only gates whether the agent
	// applies sync.CSFPortActions (runtime wiring is plan 15-11).
	CSFIntegrationDisabled *bool `json:"csf_integration_disabled,omitempty"`
}

// CSFPortAction is a pending CSF port management command from the panel.
type CSFPortAction struct {
	// ID correlates this action with the panel's pending-action queue
	// (plan 15-04). The agent echoes it back as action_id on the resulting
	// csf_port_changed/csf_port_error event so the panel can match the exact
	// action instead of falling back to an ambiguous FIFO guess. Absent on
	// an old (pre-15-04) panel, in which case ID decodes to "".
	ID        string `json:"id,omitempty"`
	Port      int    `json:"port"`
	Direction string `json:"direction"` // "in" or "out"
	Action    string `json:"action"`    // "add" or "remove"
}

// YaraRulesSync is the YARA rules content synced from the backend.
type YaraRulesSync struct {
	Rules   string `json:"rules"`
	Version string `json:"version"`
}

// MalwareSyncSignature is a dynamic malware signature synced from the backend.
type MalwareSyncSignature struct {
	SignatureID string `json:"signature_id"`
	Name        string `json:"name"`
	Pattern     string `json:"pattern"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	IsRegex     bool   `json:"is_regex"`
	PHPOnly     bool   `json:"php_only"`
}

// MalwareIgnoreEntry is a user-ignored malware finding synced from the backend.
type MalwareIgnoreEntry struct {
	FilePath    string `json:"file_path"`
	SignatureID string `json:"signature_id"`
}

type SyncConfig struct {
	Suspended        bool       `json:"suspended"`
	BFThreshold      int        `json:"bf_threshold"`
	BFWindow         int        `json:"bf_window"`
	BFBanDuration    *int       `json:"bf_ban_duration"`
	MonitorMode      bool       `json:"monitor_mode"`
	WAFConfig        *WAFConfig `json:"waf_config"`
	BlockedCountries []string   `json:"blocked_countries"`
	// Traffic geoblocking must never drop: CDN edges, search-engine crawlers,
	// uptime monitors (IPv4 CIDRs), and ports such as mail and, where Let's
	// Encrypt needs it, 80. Computed by the panel from official IP lists.
	GeoExemptCIDRs    []string           `json:"geo_exempt_cidrs"`
	GeoExemptPorts    []int              `json:"geo_exempt_ports"`
	MonitorConfig     *MonitorConfig     `json:"monitor_config,omitempty"`
	MalwareScanConfig *MalwareScanConfig `json:"malware_scan_config,omitempty"`
	SigmaConfig       *SigmaConfig       `json:"sigma_config,omitempty"`
	SessionConfig     *SessionConfig     `json:"session_config,omitempty"`
	// CSFSot is the config.csf_sot block (CONTRACT §1), sent on every sync.
	// An absent key (old panel) decodes as nil, which the runtime treats
	// identically to mode "csf" (not source-of-truth managed).
	CSFSot *csfsotwire.Config `json:"csf_sot,omitempty"`

	// BanExecutor (phase 18 SYNC-01): "defensia" (default) or "csf". An old
	// panel never sends this key, decoding as "" — buildSyncInput treats ""
	// identically to "defensia", so an old panel's agent behaves exactly
	// like Phase 17.
	BanExecutor string `json:"ban_executor"`
	// BanExecutorEmergency (SYNC-05/07): the panel's own kill switch for the
	// ban executor specifically, independent of the Phase 15 CSFIntegrationDisabled
	// kill switch (buildSyncInput treats either as true -> Emergency).
	BanExecutorEmergency bool `json:"ban_executor_emergency"`
	// CSFUndoToken (SYNC-06) is a nullable generation token: nil means "no
	// undo requested, or none pending", a non-nil string (even "") is a
	// concrete token the agent must act on exactly once (UndoToken()
	// normalises nil to "" so callers never juggle the pointer).
	CSFUndoToken *string `json:"csf_undo_token"`
	// EventAggregation is the config.event_aggregation capability block
	// (phase 19 AGG-04): its mere PRESENCE with Supported=true is part of
	// the handshake an old panel can never send. See
	// AggregationConfigFromSync in pipeline.go for how this is decoded.
	EventAggregation *EventAggregationSync `json:"event_aggregation,omitempty"`
}

// UndoToken returns the undo generation token, or "" when none was sent
// (nil) or requested by an old panel.
func (c SyncConfig) UndoToken() string {
	if c.CSFUndoToken == nil {
		return ""
	}
	return *c.CSFUndoToken
}

// MonitorConfig holds monitoring settings synced from the panel.
type MonitorConfig struct {
	CustomLogPaths []string `json:"custom_log_paths"` // additional access log paths to monitor
}

// SigmaConfig controls Sigma rule-based detection.
type SigmaConfig struct {
	Enabled  bool   `json:"enabled"`
	MinLevel string `json:"min_level,omitempty"`
}

// SessionConfig controls SSH session timeline tracking.
type SessionConfig struct {
	Enabled bool `json:"enabled"`
}

// MalwareScanConfig controls scheduled malware scanning.
type MalwareScanConfig struct {
	Enabled             bool     `json:"enabled"`
	Frequency           string   `json:"frequency"`             // "daily", "weekly", "disabled"
	Time                string   `json:"time"`                  // "03:00" (HH:MM in server local time)
	Intensity           string   `json:"intensity"`             // "low", "medium", "high"
	CustomScanPaths     []string `json:"custom_scan_paths"`     // additional paths to scan (e.g. "/home/*/public_html")
	ExcludePaths        []string `json:"exclude_paths"`         // paths never to scan, scheduled or realtime
	FanotifyEnabled     bool     `json:"fanotify_enabled"`      // user toggle: enable/disable real-time monitoring
	FanotifyPermEnabled bool     `json:"fanotify_perm_enabled"` // opt-in: allow fanotify to block malicious files
}

type WAFConfig struct {
	EnabledTypes    []string       `json:"enabled_types"`
	DetectOnlyTypes []string       `json:"detect_only_types"`
	Thresholds      map[string]int `json:"thresholds"`
	ScorePoints     map[string]int `json:"score_points"`
}

type Rule struct {
	ID          int64   `json:"id"`
	Type        string  `json:"type"`
	Protocol    string  `json:"protocol"`
	IPAddress   *string `json:"ip_address"`
	IPRange     *string `json:"ip_range"`
	CountryCode *string `json:"country_code"`
	Port        *int    `json:"port"`
	Status      string  `json:"status"`
	Reason      *string `json:"reason"`
	Priority    int     `json:"priority"`
}

type WhitelistEntry struct {
	ID        int64   `json:"id"`
	IPAddress *string `json:"ip_address"`
	IPRange   *string `json:"ip_range"`
}

// RuleAckRequest is sent by the agent after applying (or failing) a rule.
type RuleAckRequest struct {
	Status       string  `json:"status"`
	ErrorMessage *string `json:"error_message,omitempty"`
}

type Ban struct {
	ID        int64   `json:"id"`
	IPAddress string  `json:"ip_address"`
	ExpiresAt *string `json:"expires_at"`
	// Reason/BanCount (phase 18 SYNC-02/04): nil on an old panel or a ban
	// row that never recorded one; buildSyncInput defaults a nil/empty
	// Reason to "ban" and a nil BanCount to 0, matching Phase 17's existing
	// ReportBan default rather than inventing a new one.
	Reason   *string `json:"reason"`
	BanCount *int    `json:"ban_count"`
}

// BanExecutorState is the ban-executor half of the heartbeat payload
// (phase 18 SYNC-01..07 contract, 15 keys — see firewall.ExecutorStatus,
// which this mirrors field-for-field except CSFLimit's nullability).
type BanExecutorState struct {
	Mode             string `json:"mode"`
	EffectiveMode    string `json:"effective_mode"`
	State            string `json:"state"`
	Reason           string `json:"reason"`
	CSFReady         bool   `json:"csf_ready"`
	CSFLimit         *int   `json:"csf_limit"` // nil = unknown (never a guessed number)
	CSFTempbanTotal  int    `json:"csf_tempban_total"`
	DefensiaInCSF    int    `json:"defensia_in_csf"`
	Deferred         int    `json:"deferred"`
	DeferredIPv6     int    `json:"deferred_ipv6"`
	PendingMigration int    `json:"pending_migration"`
	SkippedProtected int    `json:"skipped_protected"`
	LastUndoToken    string `json:"last_undo_token"`
	LastUndoRemoved  int    `json:"last_undo_removed"`
	UpdatedAt        string `json:"updated_at"`
}

func (c *Client) Register(req RegisterRequest) (*RegisterResponse, error) {
	var resp RegisterResponse
	if err := c.post("/api/v1/agents/register", "", req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// heartbeatOnce posts the heartbeat exactly once.
func (c *Client) heartbeatOnce(req HeartbeatRequest) (*HeartbeatResponse, error) {
	var resp HeartbeatResponse
	if err := c.post("/api/v1/agent/heartbeat", c.token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// Heartbeat posts the heartbeat. Panels older than agent phase 17 validate
// firewall_mode as in:ipset,iptables and reject the WHOLE heartbeat with 422
// when the agent reports nftables or none; in that case resend once without
// the firewall fields so the server never looks offline.
func (c *Client) Heartbeat(req HeartbeatRequest) (*HeartbeatResponse, error) {
	resp, err := c.heartbeatOnce(req)
	var he *HTTPError
	if err != nil && errors.As(err, &he) && he.Status == http.StatusUnprocessableEntity &&
		(req.FirewallMode == "nftables" || req.FirewallMode == "none") &&
		strings.Contains(he.Body, "firewall_mode") {
		if c.legacyFwModeWarned.CompareAndSwap(false, true) {
			log.Printf("[api] panel rejected firewall_mode=%q (panel predates nftables support) — sending heartbeat without firewall fields", req.FirewallMode)
		}
		req.FirewallMode, req.BanCapacity, req.ActiveBans = "", 0, 0
		return c.heartbeatOnce(req)
	}
	return resp, err
}

func (c *Client) Sync() (*SyncResponse, error) {
	var resp SyncResponse
	if err := c.get("/api/v1/agent/sync", &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

func (c *Client) ReportBan(req BanRequest) error {
	return c.post("/api/v1/agent/bans", c.token, req, nil)
}

func (c *Client) AckRule(ruleID int64, req RuleAckRequest) error {
	path := fmt.Sprintf("/api/v1/agent/rules/%d/ack", ruleID)
	return c.post(path, c.token, req, nil)
}

// ScanResultRequest sends vulnerability scan findings to the server.
type ScanResultRequest struct {
	ScanID   int64         `json:"scan_id"`
	Findings []ScanFinding `json:"findings"`
}

type ScanFinding struct {
	Category       string            `json:"category"`
	Severity       string            `json:"severity"`
	CheckID        string            `json:"check_id"`
	Title          string            `json:"title"`
	Description    string            `json:"description"`
	Recommendation string            `json:"recommendation,omitempty"`
	Details        map[string]string `json:"details,omitempty"`
	Passed         bool              `json:"passed"`
}

func (c *Client) SubmitScanResults(req ScanResultRequest) error {
	return c.post("/api/v1/agent/scan-results", c.token, req, nil)
}

// ImportedRule represents a single iptables rule to import.
type ImportedRule struct {
	RawRule  string `json:"raw_rule"`
	Type     string `json:"type"`
	Protocol string `json:"protocol"`
	Source   string `json:"source,omitempty"`
	Port     int    `json:"port,omitempty"`
}

// ImportRulesRequest sends discovered iptables rules to the server.
type ImportRulesRequest struct {
	Rules []ImportedRule `json:"rules"`
}

// ImportRulesResponse is the server's reply after importing rules.
type ImportRulesResponse struct {
	Imported int `json:"imported"`
	Skipped  int `json:"skipped"`
	Total    int `json:"total"`
}

// ImportRules sends discovered iptables rules to the server for import.
func (c *Client) ImportRules(req ImportRulesRequest) (*ImportRulesResponse, error) {
	var resp ImportRulesResponse
	if err := c.post("/api/v1/agent/rules/import", c.token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// EventRequest represents a security event to report to the server.
type EventRequest struct {
	Type       string            `json:"type"`
	Severity   string            `json:"severity"`
	SourceIP   string            `json:"source_ip,omitempty"`
	SourcePort *int              `json:"source_port,omitempty"`
	TargetPort *int              `json:"target_port,omitempty"`
	Protocol   string            `json:"protocol,omitempty"`
	Details    map[string]string `json:"details,omitempty"`
	OccurredAt string            `json:"occurred_at"`
	// Count, FirstSeen and LastSeen are set only on an aggregated rollup row
	// (phase 19 AGG-02): Count is the number of occurrences merged into this
	// row (zero/omitted for a non-aggregated event), FirstSeen/LastSeen are
	// RFC3339 UTC timestamps bracketing the window. See internal/api/aggregator.go.
	Count     int    `json:"count,omitempty"`
	FirstSeen string `json:"first_seen,omitempty"`
	LastSeen  string `json:"last_seen,omitempty"`
}

// ReportEvents sends security events to the server.
func (c *Client) ReportEvents(events []EventRequest) error {
	return c.post("/api/v1/agent/events", c.token, map[string]any{"events": events}, nil)
}

// SoftwareAuditRequest sends software audit results to the server.
type SoftwareAuditRequest struct {
	AuditID     int64       `json:"audit_id"`
	Summary     interface{} `json:"summary"`
	KeySoftware interface{} `json:"key_software"`
	Packages    interface{} `json:"packages,omitempty"`
}

// SubmitSoftwareAudit sends software audit results to the server.
func (c *Client) SubmitSoftwareAudit(req SoftwareAuditRequest) error {
	return c.post("/api/v1/agent/software-audit-results", c.token, req, nil)
}

// MalwareScanResultRequest sends malware scan results to the server.
type MalwareScanResultRequest struct {
	WebRoots          []MalwareScanWebRoot    `json:"web_roots"`
	Findings          []MalwareScanFinding    `json:"findings"`
	FrameworkFindings []MalwareFrameworkIssue `json:"framework_findings"`
	FilesScanned      int64                   `json:"files_scanned"`
	FilesSkipped      int64                   `json:"files_skipped"`
	DurationSeconds   float64                 `json:"duration_seconds"`
	SecurityScore     *MalwareSecurityScore   `json:"security_score,omitempty"`
}

type MalwareSecurityScore struct {
	Score                int    `json:"score"`
	Grade                string `json:"grade"`
	MalwareDeductions    int    `json:"malware_deductions"`
	FrameworkDeductions  int    `json:"framework_deductions"`
	CredentialDeductions int    `json:"credential_deductions"`
	IntegrityDeductions  int    `json:"integrity_deductions"`
}

type MalwareScanWebRoot struct {
	Path             string `json:"path"`
	Domain           string `json:"domain,omitempty"`
	FrameworkName    string `json:"framework_name"`
	FrameworkVersion string `json:"framework_version,omitempty"`
}

type MalwareScanFinding struct {
	FilePath    string `json:"file_path"`
	SignatureID string `json:"signature_id"`
	Name        string `json:"name"`
	Severity    string `json:"severity"`
	Type        string `json:"type"`
	MatchLine   int    `json:"match_line"`
	MatchText   string `json:"match_text"`
	Domain      string `json:"domain,omitempty"`
	Framework   string `json:"framework,omitempty"`
}

type MalwareFrameworkIssue struct {
	CheckID     string `json:"check_id"`
	Title       string `json:"title"`
	Severity    string `json:"severity"`
	Description string `json:"description"`
	FilePath    string `json:"file_path"`
	Domain      string `json:"domain,omitempty"`
	Framework   string `json:"framework"`
}

// SubmitMalwareScanResults sends malware scan results to the server (legacy — full payload).
func (c *Client) SubmitMalwareScanResults(req MalwareScanResultRequest) error {
	return c.postLong("/api/v1/agent/malware-scan-results", c.token, req, nil)
}

// MalwareScanChunkRequest sends results for a single web root (incremental).
type MalwareScanChunkRequest struct {
	WebRoot           MalwareScanWebRoot      `json:"web_root"`
	Findings          []MalwareScanFinding    `json:"findings"`
	FrameworkFindings []MalwareFrameworkIssue `json:"framework_findings"`
	FilesScanned      int64                   `json:"files_scanned"`
	FilesSkipped      int64                   `json:"files_skipped"`
}

type MalwareScanChunkResponse struct {
	ScanID        int64 `json:"scan_id"`
	RootsReceived int   `json:"roots_received"`
}

// SubmitMalwareScanChunk sends results for one root directory.
func (c *Client) SubmitMalwareScanChunk(req MalwareScanChunkRequest) (*MalwareScanChunkResponse, error) {
	var resp MalwareScanChunkResponse
	if err := c.post("/api/v1/agent/malware-scan-results/chunk", c.token, req, &resp); err != nil {
		return nil, err
	}
	return &resp, nil
}

// MalwareScanCompleteRequest finalizes an incremental scan.
type MalwareScanCompleteRequest struct {
	ScanID          int64                 `json:"scan_id"`
	DurationSeconds float64               `json:"duration_seconds"`
	SecurityScore   *MalwareSecurityScore `json:"security_score,omitempty"`
}

// CompleteMalwareScan marks an incremental scan as completed.
func (c *Client) CompleteMalwareScan(req MalwareScanCompleteRequest) error {
	return c.post("/api/v1/agent/malware-scan-results/complete", c.token, req, nil)
}

// HashLookupRequest is a batch of SHA256 hashes to check against known malware.
type HashLookupRequest struct {
	Hashes []string `json:"hashes"`
}

// HashLookupResponse returns which hashes are known malware.
type HashLookupResponse struct {
	Matches map[string]HashMatch `json:"matches"`
	Checked int                  `json:"checked"`
	Found   int                  `json:"found"`
}

// HashMatch is a single known malware hash.
type HashMatch struct {
	SHA256 string `json:"sha256"`
	Name   string `json:"name"`
	Type   string `json:"type"`
	Source string `json:"source"`
	Tags   string `json:"tags"`
}

// LookupMalwareHashes checks a batch of file hashes against the backend's malware DB.
func (c *Client) LookupMalwareHashes(hashes []string) (*HashLookupResponse, error) {
	var resp HashLookupResponse
	err := c.post("/api/v1/agent/malware-hash-lookup", c.token, HashLookupRequest{Hashes: hashes}, &resp)
	return &resp, err
}

// WpInventoryRequest is the payload for WordPress plugin/theme inventory.
type WpInventoryRequest struct {
	WpSites []WpSite `json:"wp_sites"`
}

// WpSite represents a WordPress installation.
type WpSite struct {
	WebRoot    string        `json:"web_root"`
	Domain     string        `json:"domain,omitempty"`
	WpVersion  string        `json:"wp_version,omitempty"`
	Components []WpComponent `json:"components"`
}

// WpComponent represents a plugin or theme.
type WpComponent struct {
	Slug     string `json:"slug"`
	Name     string `json:"name"`
	Version  string `json:"version"`
	Type     string `json:"type"`
	IsActive bool   `json:"is_active"`
}

// ReportWpInventory sends WordPress plugin/theme inventory to the panel.
func (c *Client) ReportWpInventory(req WpInventoryRequest) error {
	return c.post("/api/v1/agent/wp-inventory", c.token, req, nil)
}

// MonitorRunRequest is a single monitor scan result.
type MonitorRunRequest struct {
	Monitor    string            `json:"monitor"`
	Detections int               `json:"detections"`
	Summary    map[string]string `json:"summary"`
	RanAt      string            `json:"ran_at"`
}

// ReportMonitorRun sends a background monitor result to the panel.
func (c *Client) ReportMonitorRun(req MonitorRunRequest) error {
	return c.post("/api/v1/agent/monitor-runs", c.token, req, nil)
}

func (c *Client) post(path, token string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	req, err := http.NewRequest(http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return &HTTPError{
			Status:     resp.StatusCode,
			Body:       string(b),
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}
	}

	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}

	return nil
}

// postLong is like post but uses a 5-minute timeout for large payloads.
func (c *Client) postLong(path, token string, body, out any) error {
	data, err := json.Marshal(body)
	if err != nil {
		return err
	}

	log.Printf("[api] postLong %s: payload size %d bytes (%.1f MB)", path, len(data), float64(len(data))/1024/1024)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
	defer cancel()

	req, err := http.NewRequestWithContext(ctx, http.MethodPost, c.baseURL+path, bytes.NewReader(data))
	if err != nil {
		return err
	}

	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", c.userAgent)

	if token != "" {
		req.Header.Set("Authorization", "Bearer "+token)
	}

	// Use a fresh client without the 15s default timeout
	resp, err := (&http.Client{}).Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return &HTTPError{
			Status:     resp.StatusCode,
			Body:       string(b),
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}
	}

	if out != nil {
		return json.NewDecoder(resp.Body).Decode(out)
	}

	return nil
}

func (c *Client) get(path string, out any) error {
	req, err := http.NewRequest(http.MethodGet, c.baseURL+path, nil)
	if err != nil {
		return err
	}

	req.Header.Set("Accept", "application/json")
	req.Header.Set("Authorization", "Bearer "+c.token)
	req.Header.Set("User-Agent", c.userAgent)

	resp, err := c.httpClient.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()

	if resp.StatusCode >= 400 {
		b, _ := io.ReadAll(resp.Body)
		return &HTTPError{
			Status:     resp.StatusCode,
			Body:       string(b),
			RetryAfter: parseRetryAfter(resp.Header.Get("Retry-After"), time.Now()),
		}
	}

	return json.NewDecoder(resp.Body).Decode(out)
}
