package main

import (
	"strings"
	"testing"
)

// A tally nobody ships is worth nothing, and this repository already has the
// cautionary tale: HeartbeatRequest.RequestsAnalyzed reads 0 on all 80 agents
// in production — a field someone added, nobody verified, and which has been
// reporting nothing ever since.
//
// internal/watcher proves the arithmetic. These two assert the other half:
// that the number leaves the agent, from the one heartbeat it belongs on.
// They read main.go's own source for the same reason the siblings in
// aggregation_wiring_test.go do — runAgent dials real sockets and reads the
// host's firewall state, so this is easier to prove about the source than to
// run.

const mailDeliveryWiring = `MailDelivery: mailW.FlushDelivery()`

func TestPeriodicHeartbeatCarriesTheMailDeliveryTally(t *testing.T) {
	src := readMainSource(t)

	if !strings.Contains(src, mailDeliveryWiring) {
		t.Fatalf("main.go does not wire %s — the tally would be counted and never sent", mailDeliveryWiring)
	}
}

// FlushDelivery READS AND RESETS the counters, so exactly one heartbeat may
// call it. The update-check heartbeat in the OnUpdateRequested handler must
// not: its error path logs and returns, so an interval's counts handed to it
// would be thrown away on every failed update check.
func TestOnlyThePeriodicHeartbeatFlushesTheMailTally(t *testing.T) {
	src := readMainSource(t)

	if got := strings.Count(src, "FlushDelivery()"); got != 1 {
		t.Fatalf("FlushDelivery() call sites = %d, want exactly 1: a second caller would steal an interval's counts from the heartbeat that reports them", got)
	}

	// Anchor on the update-check heartbeat's own literal: the flush must not
	// be inside it.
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
	if strings.Contains(src[updateIdx+hbIdx:updateIdx+hbIdx+end], "FlushDelivery") {
		t.Error("the update-check heartbeat flushes the mail tally; a failed update check would then discard an interval's counts")
	}
}
