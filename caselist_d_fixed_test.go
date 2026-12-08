package main

// Case list group D findings fixed in the fix batch of December 8, 2026.
// Each test was a guarded (caselist_open) new finding and now runs by
// default.

import (
	"strings"
	"testing"
)

// D-aireview-18: a trace_hash of 64 characters that are not lowercase hex
// used to pass the review block's shape check, which tested the length
// only. The verifier now fails a trace_hash that is not 64 lowercase hex
// characters, the form the server writes.
func TestCaseD_AiReview18_TraceHashMustBeLowercaseHex(t *testing.T) {
	for _, h := range []string{strings.Repeat("A", 64), strings.Repeat("z", 64), strings.Repeat("a", 63) + "G"} {
		r := reviewBlock("halt", "clean", false)
		r.TraceHash = h
		if c := aiReviewOf(r, true); c.Consistent || !aiReviewFailed(c) || !strings.Contains(c.Reason, "SHA-256") {
			t.Errorf("D-aireview-18: trace hash %q must fail the review block's shape check: consistent %v, reason %q", h, c.Consistent, c.Reason)
		}
	}
	r := reviewBlock("halt", "clean", false)
	r.TraceHash = strings.Repeat("0123456789abcdef", 4)
	if c := aiReviewOf(r, true); !c.Consistent {
		t.Errorf("D-aireview-18: a lowercase hex trace hash must pass the shape check: %q", c.Reason)
	}
}
