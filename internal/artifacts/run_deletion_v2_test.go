package artifacts

import (
	"strings"
	"testing"
)

// Cause 7 (BUILD-BRIEF.md, December 7, 2026): a v2 tombstone hashes as v1
// with the value of ends right after the job links, before the feed link;
// ends is required in v2, refused in v1, and only one of record, stopped or
// failed. The orchestrator's copy must give the same hash for the same
// values.
func TestCaseC_Jobv18_RunDeletionV2SealsHowTheRunEnded(t *testing.T) {
	link := testLink()
	d := &RunDeletion{Format: RunDeletionFormatV2, DecidedBy: DecidedByVerdifax, RunID: 3468, RecordHash: strings.Repeat("c", 64),
		JobID: "job-1", StepID: "decide", LogEntries: []string{"3541949910"}, ChangedAt: "2026-12-07T18:00:00Z", Signal: link,
		JobLinks: &DeletedJobLinks{PreviousRecordHashes: []string{strings.Repeat("a", 64)}, Final: true, Ends: RunEndsStopped}}
	d.DeletionHash = d.ComputeHash()
	want := lengthPrefixedHash(append([]string{RunDeletionFormatV2, DecidedByVerdifax, "3468", strings.Repeat("c", 64), "job-1", "decide", "1",
		"3541949910", "2026-12-07T18:00:00Z", "job_links", "1", strings.Repeat("a", 64), "0", "true", "stopped"}, link.fields()...))
	if d.DeletionHash != want {
		t.Fatal("the v2 recipe: v1 with ends right after the job links, before the feed link")
	}
	if err := d.Validate(); err != nil {
		t.Fatalf("a v2 tombstone with ends verifies: %v", err)
	}
	for _, ends := range []string{RunEndsRecord, RunEndsFailed} {
		x := *d
		l := *d.JobLinks
		l.Ends = ends
		x.JobLinks = &l
		if x.ComputeHash() == d.DeletionHash || x.Validate() != nil {
			t.Errorf("ends %q is covered by the hash and valid", ends)
		}
	}
	for name, mutate := range map[string]func(x *RunDeletion){
		"v2 without ends":    func(x *RunDeletion) { l := *x.JobLinks; l.Ends = ""; x.JobLinks = &l },
		"v1 with ends":       func(x *RunDeletion) { x.Format = RunDeletionFormat },
		"an unknown ends":    func(x *RunDeletion) { l := *x.JobLinks; l.Ends = "halted"; x.JobLinks = &l },
		"v2 with no links":   func(x *RunDeletion) { x.JobLinks = nil },
		"links with no step": func(x *RunDeletion) { x.JobID, x.StepID = "", "" },
	} {
		x := *d
		mutate(&x)
		x.DeletionHash = x.ComputeHash()
		if x.Validate() == nil {
			t.Errorf("%s must be refused", name)
		}
	}
	// A v1 tombstone hashes exactly as before.
	v1 := *d
	v1.Format = RunDeletionFormat
	l := *d.JobLinks
	l.Ends = ""
	v1.JobLinks = &l
	wantV1 := lengthPrefixedHash(append([]string{RunDeletionFormat, DecidedByVerdifax, "3468", strings.Repeat("c", 64), "job-1", "decide", "1",
		"3541949910", "2026-12-07T18:00:00Z", "job_links", "1", strings.Repeat("a", 64), "0", "true"}, link.fields()...))
	if v1.ComputeHash() != wantV1 {
		t.Fatal("a v1 tombstone keeps its recipe")
	}
}
