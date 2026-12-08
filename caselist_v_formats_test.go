package main

// Case list of December 7, 2026: regression tests that need the shared
// formats Robert decided for the batch (BUILD-BRIEF.md): cause 7, the
// verdifax.run-deletion.v2 tombstone that says how the deleted run ended,
// and cause 1, the payload_text_hash a signed request seals.

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// caseVTombstoneV2 is a job step's v2 tombstone, sealed and logged as the
// server writes it for a deleted job step: the step's links copied from its
// job, Final included, and ends naming how the run ended.
func caseVTombstoneV2(t *testing.T, f *feedBuilder, stepID, recordHash, ends string, final bool, previous ...string) jobRecord {
	t.Helper()
	link, at := f.next()
	d := &artifacts.RunDeletion{Format: artifacts.RunDeletionFormatV2, DecidedBy: artifacts.DecidedByVerdifax, RunID: 950, RecordHash: recordHash,
		JobID: "job", StepID: stepID, JobLinks: &artifacts.DeletedJobLinks{PreviousRecordHashes: previous, Final: final, Ends: ends},
		ChangedAt: at.Format(time.RFC3339), Signal: link}
	d.DeletionHash = d.ComputeHash()
	d.Anchor = f.anchor(artifacts.RunDeletionKind, d.DeletionHash, d.LeafHash(), at)
	f.add(artifacts.SignalRunDeleted, link, d.DeletionHash, d.RunID, *d)
	raw, err := json.Marshal(d)
	if err != nil {
		t.Fatal(err)
	}
	if !isRunDeletion(raw) {
		t.Fatal("a v2 tombstone is read as a tombstone")
	}
	rec := recordFromTombstone(stepID+".deleted.json", raw)
	if rec.Reason != "" {
		t.Fatalf("the v2 tombstone verifies on its own: %s", rec.Reason)
	}
	return rec
}

// The job of the proving test: read, then two branches, then the deciding
// step (verify-V.md, TestCaseV_JobTombstonesOfReceipts).
func caseVJobSteps() (read, credit, income jobRecord) {
	return step(hashOf("a"), "read", false), step(hashOf("b"), "credit", false, hashOf("a")), step(hashOf("c"), "income", false, hashOf("a"))
}

// C-jobv-18: a deleted refused final step, then a genuine final step. Live,
// the job is COMPLETE; deleted, it failed "more than one step closes this
// job", since a tombstone with Final always closed it (jobmap.go:287-289).
func TestCaseC_Jobv18_DeletedRefusedFinalThenAFinalStep(t *testing.T) {
	f := newFeedBuilder(t)
	read, credit, income := caseVJobSteps()
	live := checkJobMap([]jobRecord{read, credit, income,
		receiptStep("deny_receipt", hashOf("d"), "decide", true, hashOf("b"), hashOf("c")),
		step(hashOf("e"), "decide-again", true, hashOf("d"))})
	refused := caseVTombstoneV2(t, f, "decide", hashOf("d"), artifacts.RunEndsStopped, true, hashOf("b"), hashOf("c"))
	got := checkJobMap([]jobRecord{read, credit, income, refused, step(hashOf("e"), "decide-again", true, hashOf("d"))})
	t.Logf("live: %s %v; deleted (v2, ends stopped): %s %v", live.Verdict, live.Problems, got.Verdict, got.Problems)
	if live.Verdict != "COMPLETE" || got.Verdict != "COMPLETE_EXCEPT_DELETED" || len(got.Problems) != 0 {
		t.Fatalf("a deleted refused final step closes nothing, as the live one: %s %v", got.Verdict, got.Problems)
	}
}

// C-jobv-19 and D-deletion-38: a deleted refused final step alone. Live, the
// job is OPEN; deleted, it read COMPLETE_EXCEPT_DELETED though nothing
// closed it.
func caseVDeletedRefusedFinalAlone(t *testing.T) {
	t.Helper()
	f := newFeedBuilder(t)
	read, credit, income := caseVJobSteps()
	live := checkJobMap([]jobRecord{read, credit, income, receiptStep("deny_receipt", hashOf("d"), "decide", true, hashOf("b"), hashOf("c"))})
	refused := caseVTombstoneV2(t, f, "decide", hashOf("d"), artifacts.RunEndsStopped, true, hashOf("b"), hashOf("c"))
	got := checkJobMap([]jobRecord{read, credit, income, refused})
	t.Logf("live: %s %v; deleted (v2, ends stopped): %s %v", live.Verdict, live.Problems, got.Verdict, got.Problems)
	if live.Verdict != "OPEN" || got.Verdict != "OPEN" || len(got.Problems) != 0 {
		t.Fatalf("a job whose only final step was refused stays open, deleted or not: %s %v", got.Verdict, got.Problems)
	}
}

func TestCaseC_Jobv19_DeletedRefusedFinalAloneLeavesTheJobOpen(t *testing.T) {
	caseVDeletedRefusedFinalAlone(t)
}

func TestCaseD_Deletion38_DeletedRefusedFinalAloneLeavesTheJobOpen(t *testing.T) {
	caseVDeletedRefusedFinalAlone(t)
}

// C-jobv-20 and D-deletion-39: a deleted failure receipt beside its retried
// step. Live, the failure receipt is set apart and the job is COMPLETE;
// deleted, the step "appeared twice" and its branch read as dropped
// (jobmap.go:276-292 had no failure-receipt skip like :308-313).
func caseVDeletedFailureBesideRetry(t *testing.T) {
	t.Helper()
	f := newFeedBuilder(t)
	read, credit, income := caseVJobSteps()
	decide := step(hashOf("d"), "decide", true, hashOf("b"), hashOf("c"))
	live := checkJobMap([]jobRecord{read, credit, income, receiptStep("failure_receipt", hashOf("f"), "credit", false, hashOf("a")), decide})
	failed := caseVTombstoneV2(t, f, "credit", hashOf("f"), artifacts.RunEndsFailed, false, hashOf("a"))
	got := checkJobMap([]jobRecord{read, failed, credit, income, decide})
	t.Logf("live: %s %v; deleted (v2, ends failed): %s %v", live.Verdict, live.Problems, got.Verdict, got.Problems)
	if live.Verdict != "COMPLETE" || got.Verdict != "COMPLETE" || len(got.Problems) != 0 {
		t.Fatalf("a deleted failure receipt is set apart, as the live one: %s %v", got.Verdict, got.Problems)
	}
}

func TestCaseC_Jobv20_DeletedFailureReceiptBesideItsRetry(t *testing.T) {
	caseVDeletedFailureBesideRetry(t)
}

// D-deletion-39 also names the closing half: a failed final step's tombstone
// carrying Final closed the job. With v2 (ends failed) it is set apart, so
// the retried final step alone closes the job.
func TestCaseD_Deletion39_DeletedFailedStepsTombstoneClosesNothing(t *testing.T) {
	caseVDeletedFailureBesideRetry(t)
	f := newFeedBuilder(t)
	read, credit, income := caseVJobSteps()
	failedFinal := caseVTombstoneV2(t, f, "decide", hashOf("f"), artifacts.RunEndsFailed, true, hashOf("b"), hashOf("c"))
	retried := step(hashOf("d"), "decide", true, hashOf("b"), hashOf("c"))
	got := checkJobMap([]jobRecord{read, credit, income, failedFinal, retried})
	t.Logf("deleted failed final step beside its retry: %s %v", got.Verdict, got.Problems)
	if got.Verdict != "COMPLETE" || len(got.Problems) != 0 {
		t.Fatalf("a deleted failed final step closes nothing and is set apart: %s %v", got.Verdict, got.Problems)
	}
	alone := checkJobMap([]jobRecord{read, credit, income, failedFinal})
	if alone.Verdict != "OPEN" {
		t.Fatalf("with no retry the job is open: %s %v", alone.Verdict, alone.Problems)
	}
}

// caseVNonCanonical is a version 2 signed request whose JSON payload is not
// in canonical form (spaces, keys out of order), as the connectors and SDKs
// send it, and the record the server seals for it: the envelope's
// payload_hash is the canonical hash, and the signature covers the hash of
// the exact text, which the record now seals as payload_text_hash.
func caseVNonCanonical(t *testing.T, sealTextHash bool) (record, signedRequest []byte) {
	t.Helper()
	const payloadText = `{"b": 2, "a": 1}`
	textSum := sha256.Sum256([]byte(payloadText))
	textHash := hex.EncodeToString(textSum[:])
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var sig *artifacts.RequestSignature
	record = caseVReseal(t, func(b *artifacts.AuditBundle) {
		if b.Envelope.PayloadHash == textHash {
			t.Fatal("the envelope's payload hash must be the canonical one, not the text's")
		}
		if sig == nil {
			e := b.Envelope
			request, _ := json.Marshal(map[string]any{"payload_text": payloadText, "program_id": e.ProgramID, "route_id": e.RouteID,
				"registry_record_hash": e.RegistryRecordHash})
			signedRequest = request
			bodySum := sha256.Sum256(request)
			fields := artifacts.SealedRequestFields{PayloadHash: textHash, ProgramID: e.ProgramID, RouteID: e.RouteID,
				RegistryRecordHash: e.RegistryRecordHash, AiOutputHash: b.AivpT4.AiOutputHash}
			signedAt, nonce := "2026-12-07T12:00:00Z", strings.Repeat("ab", 16)
			preimage := artifacts.RequestSignaturePreimageV2(hex.EncodeToString(bodySum[:]), fields, b.Nrep.Job, signedAt, nonce)
			sig = &artifacts.RequestSignature{PublicKey: base64.StdEncoding.EncodeToString(pub),
				Signature: base64.StdEncoding.EncodeToString(ed25519.Sign(priv, preimage)), SignedAt: signedAt, Nonce: nonce,
				Version: artifacts.RequestSignatureVersion2, BodyHash: hex.EncodeToString(bodySum[:]), AiOutputHash: fields.AiOutputHash}
			if sealTextHash {
				sig.PayloadTextHash = textHash
			}
		}
		copied := *sig
		b.Nrep.RequestSignature = &copied
	})
	return record, signedRequest
}

// C-reqkey-23 (and D-connector-20, 21, 22, E-mcp-seal-30, E-int-23, the same
// cause): a signed request with a JSON payload not in canonical form was
// accepted by the server and its genuine record then failed "the signature
// does not match this run's request", because the verifier rebuilt the
// signed bytes from the envelope's canonical payload_hash (requestsig.go:52).
func TestCaseC_Reqkey23_NonCanonicalJSONPayloadVerifies(t *testing.T) {
	record, signedRequest := caseVNonCanonical(t, true)
	b, err := decodeBundle(record)
	if err != nil {
		t.Fatal(err)
	}
	r := verify(b)
	t.Logf("non-canonical JSON payload, payload_text_hash sealed: signature match=%v reason=%q AllPassed=%v tier=%s",
		r.RequestSignature.Match, r.RequestSignature.Reason, r.AllPassed, r.VerdictTier)
	if !r.RequestSignature.Performed || !r.RequestSignature.Match || !r.AllPassed {
		t.Fatalf("the genuine record verifies: %s", r.RequestSignature.Reason)
	}
	applyRequestFile(&r.RequestSignature, signedRequest)
	if !r.RequestSignature.RequestMatched {
		t.Fatalf("--request with the exact signed request passes: %s", r.RequestSignature.Reason)
	}
	// End to end: the record passes verdifax-verify (the mock record is
	// unanchored, so --allow-unanchored, as the proving runs used).
	got := caseVRun(t, nil, "--allow-unanchored", caseVWrite(t, "noncanonical.json", record))
	t.Logf("verdifax-verify --allow-unanchored: exit %d", got.code)
	if got.code != 0 || !strings.Contains(got.stdout, "Request signature: CONSISTENT") {
		t.Fatalf("verdifax-verify passes the record: exit %d\n%s", got.code, got.stdout)
	}
	withRequest := caseVRun(t, nil, "--allow-unanchored", "--request", caseVWrite(t, "request.json", signedRequest), caseVWrite(t, "noncanonical.json", record))
	if withRequest.code != 0 || !strings.Contains(withRequest.stdout, "covers the exact request file you supplied") {
		t.Fatalf("--request passes with the exact signed request: exit %d\n%s", withRequest.code, withRequest.stdout)
	}
}

// Cause 7, the cutover: once the Verdifax API writes v2 for every deleted job
// step, a v1 job-step tombstone written at or after that time cannot say how
// the run ended, so the job fails, naming the step, unless
// --self-hosted-receipt says it came from a deployment that writes only v1.
// runDeletionV2Since is 0 (off) until release; this runs with a test value.
func TestCaseC_Jobv18_V1TombstoneAfterTheCutoverFailsTheJob(t *testing.T) {
	if runDeletionV2Since != 0 {
		t.Logf("the cutover is set: %d", runDeletionV2Since)
	}
	f := newFeedBuilder(t)
	read, credit, income := caseVJobSteps()
	v1 := linkedTombstone(t, f, "job", "decide", hashOf("d"), &artifacts.DeletedJobLinks{PreviousRecordHashes: []string{hashOf("b"), hashOf("c")}, Final: true})
	dir := t.TempDir()
	raw, err := json.Marshal(v1)
	if err != nil {
		t.Fatal(err)
	}
	caseVWriteIn(t, dir, "decide.deleted.json", raw)
	changed, err := time.Parse(time.RFC3339, v1.ChangedAt)
	if err != nil {
		t.Fatal(err)
	}
	job := func(opts jobOptions) JobReport {
		loaded, loadErr := loadJobRecords(dir, opts)
		if loadErr != nil {
			t.Fatal(loadErr)
		}
		return checkJobMap(append([]jobRecord{read, credit, income}, loaded...))
	}
	if got := job(jobOptions{}); got.Verdict != "COMPLETE_EXCEPT_DELETED" {
		t.Fatalf("with the cutover off, a v1 tombstone keeps today's handling: %s %v", got.Verdict, got.Problems)
	}
	if got := job(jobOptions{tombstoneV2Since: changed.Add(24 * time.Hour).Unix()}); got.Verdict != "COMPLETE_EXCEPT_DELETED" {
		t.Fatalf("a v1 tombstone written before the cutover keeps today's handling: %s %v", got.Verdict, got.Problems)
	}
	at := job(jobOptions{tombstoneV2Since: changed.Unix()})
	t.Logf("v1 tombstone at the cutover: %s %v", at.Verdict, at.Problems)
	if at.Verdict != "FAILED" || len(at.Problems) != 1 || !strings.Contains(at.Problems[0], `deleted step "decide"`) ||
		!strings.Contains(at.Problems[0], artifacts.RunDeletionFormat) {
		t.Fatalf("a v1 job-step tombstone written at the cutover fails the job, naming the step: %s %v", at.Verdict, at.Problems)
	}
	if got := job(jobOptions{tombstoneV2Since: changed.Unix(), selfHosted: true}); got.Verdict != "COMPLETE_EXCEPT_DELETED" {
		t.Fatalf("--self-hosted-receipt exempts it: %s %v", got.Verdict, got.Problems)
	}
	// The public-log entry counts too: a tombstone dated before the
	// cutover whose entry was integrated at or after it is held to it.
	backdated := *v1
	backdated.ChangedAt = changed.Add(-time.Hour).Format(time.RFC3339)
	if p := tombstoneCutoverProblem(&backdated, changed.Unix(), false); p == "" {
		t.Fatal("a v1 tombstone whose entry was integrated at the cutover is held to it")
	}
	backdated.Anchor = &artifacts.ReceiptAnchor{IntegratedTime: changed.Add(-time.Hour).Unix()}
	if p := tombstoneCutoverProblem(&backdated, changed.Unix(), false); p != "" {
		t.Fatalf("dated and logged before the cutover: %s", p)
	}
	// A v2 tombstone, and a v1 one that names no job step, are not held.
	v2 := caseVTombstoneV2(t, f, "decide", hashOf("d"), artifacts.RunEndsRecord, true, hashOf("b"), hashOf("c"))
	if p := tombstoneCutoverProblem(v2.Tombstone, changed.Unix(), false); p != "" {
		t.Fatalf("a v2 tombstone passes the cutover: %s", p)
	}
	noJob := *v1
	noJob.JobID = ""
	if p := tombstoneCutoverProblem(&noJob, changed.Unix(), false); p != "" {
		t.Fatalf("a tombstone that names no job step is not a job step's: %s", p)
	}
}
