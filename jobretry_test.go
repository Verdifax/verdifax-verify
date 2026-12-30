package main

import (
	"strings"
	"testing"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

func blockedStep(hash, id string, previous ...string) jobRecord {
	r := receiptStep("deny_receipt", hash, id, false, previous...)
	r.File, r.ProgramRefusal = id+"-blocked-"+hash[:1]+".json", artifacts.ProgramNotRegistered
	return r
}

// Round 70, N69: a run the program check refused, and the later run of the
// same step, are one step with a blocked attempt beside it.
func TestABlockedAttemptIsListedBesideItsRun(t *testing.T) {
	a, b, c, d := hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d")
	records := []jobRecord{step(a, "start", false), blockedStep(b, "read", a), blockedStep(c, "read", b), step(d, "read", true, c)}
	report := checkJobMap(records)
	if report.Verdict != "COMPLETE" || len(report.Problems) != 0 || len(report.Blocked) != 2 {
		t.Fatalf("report = %+v", report)
	}
	if got := report.Blocked[0]; got.Step != "read" || got.RecordHash != b || got.ReasonCode != artifacts.ProgramNotRegistered {
		t.Errorf("blocked attempt = %+v", got)
	}
	// The same job before the step was sent again: the last refusal is the step.
	report = checkJobMap(records[:3])
	if report.Verdict != "OPEN" || len(report.Problems) != 0 || len(report.Blocked) != 1 || report.Blocked[0].RecordHash != b {
		t.Fatalf("two refusals and no run = %+v", report)
	}
}

func TestWhatABlockedAttemptMayNotDo(t *testing.T) {
	a, b, c, d, e := hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d"), hashOf("e")
	other := receiptStep("deny_receipt", b, "read", false, a)
	failing := blockedStep(b, "read", a)
	failing.Reason = "the receipt fails verification"
	for name, c := range map[string]struct {
		records []jobRecord
		want    string
	}{
		"a policy refusal beside a run of its name": {[]jobRecord{step(a, "start", false), other, step(d, "read", true, b)}, "appears twice"},
		"a refusal another step followed": {[]jobRecord{step(a, "start", false), blockedStep(b, "read", a), step(c, "next", false, b),
			step(d, "read", true, c)}, "appears twice"},
		"a branch only the refusal followed":   {[]jobRecord{step(a, "start", false), blockedStep(b, "read", a), step(d, "read", true)}, `step "start" has no step after it`},
		"a refusal that fails verification":    {[]jobRecord{step(a, "start", false), failing, step(d, "read", true, a)}, "fails verification"},
		"a refusal of a record not here":       {[]jobRecord{blockedStep(b, "read", e), step(d, "read", true, b)}, "not here"},
		"one refusal given twice beside a run": {[]jobRecord{step(a, "start", false), blockedStep(b, "read", a), blockedStep(b, "read", a), step(d, "read", true, b)}, "appears twice"},
		"two runs beside a refusal":            {[]jobRecord{blockedStep(b, "read"), step(c, "read", false, b), step(d, "read", true, b)}, "appears twice"},
	} {
		report := checkJobMap(c.records)
		if report.Verdict != "FAILED" || !strings.Contains(strings.Join(report.Problems, " "), c.want) {
			t.Errorf("%s: %s %v, want a problem with %q", name, report.Verdict, report.Problems, c.want)
		}
	}
}

// A blocked attempt whose record was deleted is a deleted step beside its
// later run: the job is complete except for it. A deleted completed run
// beside a second run of its name is still a repeated step.
func TestADeletedBlockedAttemptIsADeletedStep(t *testing.T) {
	a, b, d := hashOf("a"), hashOf("b"), hashOf("d")
	deleted := func(ends string) jobRecord {
		return jobRecord{File: "read.deleted.json", Hash: b, Tombstone: &artifacts.RunDeletion{Format: artifacts.RunDeletionFormatV2, JobID: "job", StepID: "read",
			RecordHash: b, JobLinks: &artifacts.DeletedJobLinks{PreviousRecordHashes: []string{a}, Ends: ends}}}
	}
	records := []jobRecord{step(a, "start", false), deleted(artifacts.RunEndsStopped), step(d, "read", true, b)}
	if report := checkJobMap(records); report.Verdict != "COMPLETE_EXCEPT_DELETED" || len(report.Deleted) != 1 || len(report.Blocked) != 0 {
		t.Fatalf("report = %+v", report)
	}
	records[1] = deleted(artifacts.RunEndsRecord)
	if report := checkJobMap(records); report.Verdict != "FAILED" {
		t.Fatalf("a deleted record beside a second run of its step = %+v", report)
	}
}

// sentAgainAfter gives a step the refusal the server stated it was sent
// again after.
func sentAgainAfter(r jobRecord, refusal string) jobRecord {
	link := *r.Job
	link.BlockedAttemptHash = refusal
	r.Job = &link
	return r
}

// Round 71, N77: a step sent again seals the refusal it was sent again
// after, so the refusal cannot be left out of the job, whatever the later
// run named as its previous records.
func TestARefusalALaterRunNamesCannotBeLeftOut(t *testing.T) {
	a, b, c, d, e := hashOf("a"), hashOf("b"), hashOf("c"), hashOf("d"), hashOf("e")
	start := step(a, "start", false)
	first := blockedStep(b, "read", a)
	second := sentAgainAfter(blockedStep(c, "read", a), b)
	// The run skips both refusals: it follows only the start.
	run := sentAgainAfter(step(d, "read", true, a), c)
	whole := []jobRecord{start, first, second, run}
	if report := checkJobMap(whole); report.Verdict != "COMPLETE" || len(report.Problems) != 0 || len(report.Blocked) != 2 {
		t.Fatalf("the whole job = %+v", report)
	}
	for name, c := range map[string]struct {
		records []jobRecord
		want    string
	}{
		"the last refusal left out":  {[]jobRecord{start, first, run}, "a blocked attempt was left out"},
		"the first refusal left out": {[]jobRecord{start, second, run}, "a blocked attempt was left out"},
		"both refusals left out":     {[]jobRecord{start, run}, "a blocked attempt was left out"},
		"a refusal of another step named": {[]jobRecord{start, blockedStep(e, "other", a), step(hashOf("f"), "other", false, e),
			sentAgainAfter(step(d, "read", true, hashOf("f")), e)}, "not a verified program refusal of this step"},
		"a completed step named": {[]jobRecord{start, sentAgainAfter(step(d, "read", true, a), a)}, "not a verified program refusal of this step"},
	} {
		report := checkJobMap(c.records)
		if report.Verdict != "FAILED" || !strings.Contains(strings.Join(report.Problems, " "), c.want) {
			t.Errorf("%s: %s %v, want a problem with %q", name, report.Verdict, report.Problems, c.want)
		}
	}
	// A record sealed before the server stated the refusal names none: the
	// job reads as it did.
	old := []jobRecord{start, step(d, "read", true, a)}
	if report := checkJobMap(old); report.Verdict != "COMPLETE" {
		t.Fatalf("a job with no refusal named = %+v", report)
	}

	// A deleted run keeps the statement in its tombstone, and a deleted
	// refusal still stands for itself.
	deletedRun := jobRecord{File: "read.deleted.json", Hash: d, Tombstone: &artifacts.RunDeletion{Format: artifacts.RunDeletionFormatV2, JobID: "job", StepID: "read",
		RecordHash: d, JobLinks: &artifacts.DeletedJobLinks{PreviousRecordHashes: []string{a}, Final: true, Ends: artifacts.RunEndsRecord, BlockedAttemptHash: c}}}
	if report := checkJobMap([]jobRecord{start, first, deletedRun}); report.Verdict != "FAILED" ||
		!strings.Contains(strings.Join(report.Problems, " "), `deleted step "read"`) {
		t.Fatalf("a deleted run whose refusal was left out = %+v", report)
	}
	if report := checkJobMap([]jobRecord{start, first, second, deletedRun}); report.Verdict != "COMPLETE_EXCEPT_DELETED" || len(report.Problems) != 0 {
		t.Fatalf("a deleted run with its refusals = %+v", report)
	}
	deletedRefusal := jobRecord{File: "read-blocked.deleted.json", Hash: c, Tombstone: &artifacts.RunDeletion{Format: artifacts.RunDeletionFormatV2, JobID: "job", StepID: "read",
		RecordHash: c, JobLinks: &artifacts.DeletedJobLinks{PreviousRecordHashes: []string{a}, Ends: artifacts.RunEndsStopped, BlockedAttemptHash: b}}}
	if report := checkJobMap([]jobRecord{start, first, deletedRefusal, run}); report.Verdict != "COMPLETE_EXCEPT_DELETED" || len(report.Problems) != 0 {
		t.Fatalf("a deleted refusal beside its run = %+v", report)
	}
	if report := checkJobMap([]jobRecord{start, deletedRefusal, run}); report.Verdict != "FAILED" {
		t.Fatalf("a deleted refusal whose own earlier refusal was left out = %+v", report)
	}
}
