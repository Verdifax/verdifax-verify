package psleval

import (
	"encoding/json"
	"fmt"
	"testing"
)

// B-gate-14: a time_window whose start is not after its end includes its
// start minute: a clock exactly on start_utc matches, a minute before does not.
func TestCaseB_Gate14_TimeWindowIncludesItsStartMinute(t *testing.T) {
	const tmpl = `{"default_effect":"deny","inputs":{"classification":"INTERNAL","evaluated_at":"%s","mfa_satisfied":true,
"object_id":"loans/42","object_type":"data","session_age_seconds":600,"subject_id":"agent-7","subject_role":"analyst",
"subject_type":"agent","verb":"tool.send_email"},"name":"x","rules":[{"conditions":[{"end_utc":"18:00","start_utc":"14:30",
"type":"time_window"}],"effect":"allow","object":{"id_match":{"operator":"any"},"type":"any"},"rule_id":"r",
"subject":{"id_match":{"operator":"any"},"type":"any"},"verb":{"match":{"operator":"any"}}}]}`
	for _, c := range []struct {
		clock string
		want  Effect
		fired string
	}{
		{"2026-11-06T14:30:00Z", EffectAllow, "r"},
		{"2026-11-06T14:29:00Z", EffectDeny, "default"},
	} {
		var sc sharedCase
		if err := json.Unmarshal([]byte(fmt.Sprintf(tmpl, c.clock)), &sc); err != nil {
			t.Fatal(err)
		}
		got, err := Decide(sc.Rules, sc.DefaultEffect, sc.Inputs.Context())
		if err != nil {
			t.Fatal(err)
		}
		if got.Outcome != c.want || got.FiredRuleID != c.fired {
			t.Fatalf("clock %s: got %+v, want %s by %q", c.clock, got, c.want, c.fired)
		}
	}
	if !inTimeWindow("14:30", "18:00", "2026-11-06T14:30:00Z") {
		t.Fatal("inTimeWindow excludes its start minute")
	}
}
