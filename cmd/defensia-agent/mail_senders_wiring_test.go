package main

import (
	"strings"
	"testing"
)

// internal/mailsender shipped in 1.4.121 and 1.4.122 with no caller at all: 21
// passing tests, two releases, and not one line of it ever executed on a
// server. That is the same failure as HeartbeatRequest.RequestsAnalyzed, which
// is validated and stored by the panel and reads 0 on all 83 production agents
// because nobody checked the number arrived.
//
// mail_senders_test.go proves the block's contents. This file proves the block
// LEAVES, from the one heartbeat it belongs on. It reads main.go's own source
// for the reason its siblings in aggregation_wiring_test.go and
// mail_delivery_wiring_test.go do: runAgent dials real sockets and reads the
// host's firewall state, so this is far easier to prove about the source than
// to run.

const mailSendersWiring = `MailSenders: mailSendersHeartbeatBlock(hasMailService)`

func TestPeriodicHeartbeatCarriesTheSendingAddresses(t *testing.T) {
	src := readMainSource(t)

	if !strings.Contains(src, mailSendersWiring) {
		t.Fatalf("main.go does not wire %s — the addresses would be discovered and never sent, which is exactly how internal/mailsender spent two releases doing nothing", mailSendersWiring)
	}
}

// The gate on the candidates-only case is the agent's startup mail-service
// detection. Calling watcher.HasMailService() inside the heartbeat instead
// would run `systemctl is-active` twice a minute for ever, so main.go hoists
// it into a variable the heartbeat closes over.
func TestTheHeartbeatUsesTheHoistedMailServiceDetection(t *testing.T) {
	src := readMainSource(t)

	if !strings.Contains(src, "hasMailService := watcher.HasMailService()") {
		t.Fatal("main.go no longer hoists HasMailService() into a variable; the heartbeat would have to re-run it on every tick")
	}
	if got := strings.Count(src, "watcher.HasMailService()"); got != 1 {
		t.Errorf("watcher.HasMailService() call sites = %d, want exactly 1: the detection runs two subprocesses and belongs at startup only", got)
	}
}

// Unlike the delivery tally, reading this block resets nothing, so a second
// caller would not steal an interval's counts. One call site is still the
// thing to pin: a block built in two places drifts, and the refresh it kicks
// belongs to the periodic heartbeat's cadence and not to a failed update
// check's.
func TestOnlyThePeriodicHeartbeatCarriesTheSendingAddresses(t *testing.T) {
	src := readMainSource(t)

	if got := strings.Count(src, "mailSendersHeartbeatBlock("); got != 1 {
		t.Fatalf("mailSendersHeartbeatBlock( call sites = %d, want exactly 1", got)
	}

	// Anchor on the update-check heartbeat's own literal: the block must not
	// be built inside it.
	updateIdx := strings.Index(src, "OnUpdateRequested: func(")
	if updateIdx == -1 {
		t.Fatal("main.go no longer has the OnUpdateRequested handler this test anchors against")
	}
	hbIdx := strings.Index(src[updateIdx:], "apiClient.Heartbeat(api.HeartbeatRequest{")
	if hbIdx == -1 {
		t.Fatal("OnUpdateRequested no longer builds its own HeartbeatRequest literal")
	}
	end := strings.Index(src[updateIdx+hbIdx:], "})")
	if end == -1 {
		t.Fatal("could not find the end of the update-check heartbeat literal")
	}
	if strings.Contains(src[updateIdx+hbIdx:updateIdx+hbIdx+end], "mailSendersHeartbeatBlock") {
		t.Error("the update-check heartbeat builds the mail_senders block; the refresh cadence then depends on how often an update check runs")
	}
}
