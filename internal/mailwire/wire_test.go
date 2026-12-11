package mailwire

import (
	"encoding/json"
	"testing"
)

// The key names are the contract with the panel, so they are pinned here
// rather than left to whatever a later rename produces. A field renamed in Go
// is a field the panel silently stops reading, and the failure looks exactly
// like a mail server with no outbound traffic.
func TestRowCarriesTheAgreedKeys(t *testing.T) {
	raw, err := json.Marshal(Row{
		ReceivingHost: "mx1.receiver.example",
		ReceivingIP:   "203.0.113.60",
		Sender:        "billing@sender.example",
		Sent:          412,
		Deferred:      22,
		Bounced:       8,
		Attempts:      463,
	})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	want := []string{"receiving_host", "receiving_ip", "sender", "sent", "deferred", "bounced", "attempts"}
	for _, key := range want {
		if _, ok := got[key]; !ok {
			t.Errorf("missing key %q in %s", key, raw)
		}
	}
	if len(got) != len(want) {
		t.Errorf("keys = %d (%s), want %d", len(got), raw, len(want))
	}
}

// Sent, Deferred and Bounced have no omitempty, deliberately: a zero is a
// reading. "This receiver took none of our mail" is the single most important
// thing this block can say, and omitempty would delete it.
func TestZeroCountsAreStillReported(t *testing.T) {
	raw, err := json.Marshal(Row{ReceivingHost: "mx1.receiver.example", Bounced: 11, Attempts: 11})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	var got map[string]any
	if err := json.Unmarshal(raw, &got); err != nil {
		t.Fatalf("unmarshal: %v", err)
	}

	for _, key := range []string{"sent", "deferred"} {
		if _, ok := got[key]; !ok {
			t.Errorf("%q was dropped from %s — a zero here is the whole alarm", key, raw)
		}
	}
}

// A quiet window must marshal as an empty list, never null: "the mail watcher
// is running and saw nothing" has to stay distinguishable from an agent too
// old to report at all, which omits the block entirely. That distinction is
// the one requests_analyzed cannot make, which is why its 0 on all 80
// production agents is unreadable.
func TestQuietWindowMarshalsRowsAsAnEmptyList(t *testing.T) {
	raw, err := json.Marshal(Delivery{WindowSeconds: 60})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	const want = `{"window_seconds":60,"rows":[]}`
	if string(raw) != want {
		t.Errorf("marshalled as %s, want %s", raw, want)
	}
}

func TestCappedFlagsOnlyAppearWhenSet(t *testing.T) {
	raw, err := json.Marshal(Delivery{WindowSeconds: 60, Rows: []Row{}, RowsCapped: true, MessagesCapped: true})
	if err != nil {
		t.Fatalf("marshal: %v", err)
	}

	const want = `{"window_seconds":60,"rows":[],"rows_capped":true,"messages_capped":true}`
	if string(raw) != want {
		t.Errorf("marshalled as %s, want %s", raw, want)
	}
}
