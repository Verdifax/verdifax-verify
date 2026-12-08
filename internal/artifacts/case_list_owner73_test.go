package artifacts

import (
	"strings"
	"testing"
)

// D-owner-73: a webhook change's value for the kind signoff.target_passed
// did not match the value pattern, so the subscription could not be sealed.
// Every signal kind the feed carries is a value a webhook change takes.
func TestCaseD_Owner73_WebhookValueTakesEveryKind(t *testing.T) {
	kinds := []string{SignalSignOffTargetPassed, SignalRunRefused, SignalSetupChanged, SignalReviewDue}
	for _, set := range [][]string{nil, {SignalSignOffTargetPassed}, kinds} {
		v := WebhookValue("https://hooks.example.test/x", set)
		if !webhookValuePattern.MatchString(v) {
			t.Errorf("kinds %v: value %q does not match the webhook value pattern", set, v)
		}
	}
	for _, bad := range []string{"run.Refused", "run._refused", "run.refused_", "run", "run.refused.x", "run.re-fused"} {
		v := WebhookValue("https://hooks.example.test/x", []string{bad})
		if webhookValuePattern.MatchString(v) {
			t.Errorf("kind %q must not match the webhook value pattern", bad)
		}
	}
	if strings.Contains(WebhookValue("a", nil), "_") {
		t.Fatal("no kinds is all")
	}
}
