package aivpcheck

// Case list group D findings fixed in the fix batch of December 8, 2026.
// The same file sits in the orchestrator's and the verifier's copy of this
// directory.

import "testing"

// D-aireview-40: a dotted capital I (U+0130) inside a word. The review
// engine lowercases with Rust's str::to_lowercase, which turns U+0130 into
// "i" plus U+0307 COMBINING DOT ABOVE; U+0307 is not alphanumeric, so the
// engine splits "VALİD" into "vali" and "d" and finds no "valid"
// (AIVP_T4/crates/contradiction_engine/src/lib.rs:144-149). Go's
// strings.ToLower maps U+0130 to a plain "i", so this check used to read
// "valid" and report a contradiction with "invalid" the engine never
// reaches. The engine's answer is no finding.
func TestCaseD_AiReview40_DottedCapitalIInsideAWordMatchesTheEngine(t *testing.T) {
	for _, text := range []string{
		"The claim is VALİD.\n\nThe claim is invalid.",
		"The claim is valid.\n\nThe claim is INVALİD.",
	} {
		if got := KeywordV1(ParseTrace(text)); got != nil {
			t.Errorf("D-aireview-40: %q: the engine finds nothing, Go found %+v", text, *got)
		}
	}
	// A plain capital I still lowercases to "i" in both.
	if got := KeywordV1(ParseTrace("The claim is VALID.\n\nThe claim is INVALID.")); got == nil || got.Term != "valid" {
		t.Errorf("D-aireview-40: VALID and INVALID must still contradict, got %+v", got)
	}
}
