package main

import (
	"strings"
	"testing"
)

func receiptStep(kind, hash, id string, final bool, previous ...string) jobRecord {
	r := step(hash, id, final, previous...)
	r.Receipt = kind
	return r
}

// A job whose final step was refused, with nothing after it, is open: the
// refused step's receipt closes nothing, even though its block is final.
func TestJobMapARefusedFinalStepLeavesTheJobOpen(t *testing.T) {
	records := branching()
	records[3] = receiptStep("deny_receipt", hashOf("d"), "decide", true, hashOf("b"), hashOf("c"))
	if report := checkJobMap(records); report.Verdict != "OPEN" || len(report.Problems) != 0 {
		t.Fatalf("report = %+v", report)
	}
}

// After a refused final step the job goes on: a later final step that
// names the receipt closes it, and the receipt counts as a step.
func TestJobMapAFinalStepAfterARefusedOneCompletesTheJob(t *testing.T) {
	records := branching()
	records[3] = receiptStep("macc_halt_receipt", hashOf("d"), "decide", true, hashOf("b"), hashOf("c"))
	records = append(records, step(hashOf("e"), "decide-again", true, hashOf("d")))
	if report := checkJobMap(records); report.Verdict != "COMPLETE" || len(report.Problems) != 0 {
		t.Fatalf("report = %+v", report)
	}
}

// A refused final step is a branch like any other: the step that closes the
// job must lead back to it.
func TestJobMapARefusedFinalStepMustBeFollowed(t *testing.T) {
	records := branching()
	records = append(records, receiptStep("deny_receipt", hashOf("e"), "side", true, hashOf("a")))
	report := checkJobMap(records)
	if report.Verdict != "FAILED" || !strings.Contains(strings.Join(report.Problems, " "), `step "side" has no step after it`) {
		t.Fatalf("report = %+v", report)
	}
}

// A step that failed was given back and run again under its step id: its
// failure receipt is set apart, so the step counts once, by its later run.
func TestJobMapAFailedThenRetriedStepCountsOnce(t *testing.T) {
	records := branching()
	records = append(records, receiptStep("failure_receipt", hashOf("f"), "credit", false, hashOf("a")))
	if report := checkJobMap(records); report.Verdict != "COMPLETE" || len(report.Problems) != 0 {
		t.Fatalf("report = %+v", report)
	}
}

// A failure receipt that does not verify is still reported.
func TestJobMapAFailureReceiptThatFailsIsReported(t *testing.T) {
	bad := receiptStep("failure_receipt", hashOf("f"), "credit", false, hashOf("a"))
	bad.Reason = "the receipt fails verification"
	records := append(branching(), bad)
	if report := checkJobMap(records); report.Verdict != "FAILED" {
		t.Fatalf("report = %+v", report)
	}
}
