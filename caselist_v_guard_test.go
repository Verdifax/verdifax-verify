package main

// Case list of December 7, 2026: checks of the new code itself, beside the
// regression tests. Old records, tombstones and receipts keep their
// verdicts; each new rule still refuses what it must.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// Cause 7: a v1 job-step tombstone keeps today's handling, so an old job
// keeps its verdict; a v2 tombstone of a completed final step still closes
// the job.
func TestCaseV_Guard_OldTombstonesKeepTheirJobVerdicts(t *testing.T) {
	f := newFeedBuilder(t)
	read, credit, income := caseVJobSteps()
	v1 := linkedTombstoneRecord(t, f, "decide", hashOf("d"), &artifacts.DeletedJobLinks{PreviousRecordHashes: []string{hashOf("b"), hashOf("c")}, Final: true})
	if got := checkJobMap([]jobRecord{read, credit, income, v1}); got.Verdict != "COMPLETE_EXCEPT_DELETED" {
		t.Fatalf("a v1 final tombstone closes the job as before: %s %v", got.Verdict, got.Problems)
	}
	if got := checkJobMap([]jobRecord{read, credit, income, v1, step(hashOf("e"), "decide-again", true, hashOf("d"))}); got.Verdict != "FAILED" {
		t.Fatalf("a v1 job keeps its earlier verdict: %s %v", got.Verdict, got.Problems)
	}
	record := caseVTombstoneV2(t, f, "decide", hashOf("d"), artifacts.RunEndsRecord, true, hashOf("b"), hashOf("c"))
	if got := checkJobMap([]jobRecord{read, credit, income, record}); got.Verdict != "COMPLETE_EXCEPT_DELETED" || len(got.Problems) != 0 {
		t.Fatalf("a deleted completed final step closes the job: %s %v", got.Verdict, got.Problems)
	}
	middle := caseVTombstoneV2(t, f, "credit", hashOf("b"), artifacts.RunEndsStopped, false, hashOf("a"))
	if got := checkJobMap([]jobRecord{read, middle, income, step(hashOf("d"), "decide", true, hashOf("b"), hashOf("c"))}); got.Verdict != "COMPLETE_EXCEPT_DELETED" {
		t.Fatalf("a deleted stopped middle step counts as a step: %s %v", got.Verdict, got.Problems)
	}
}

// Cause 7, the feed: a v2 tombstone served for a deleted failed run verifies
// through its event; one saying the run ended another way than the event
// fails.
func TestCaseV_Guard_FeedTombstoneAgreesWithItsEvent(t *testing.T) {
	build := func(ends string) SignalFeedCheck {
		f := newFeedBuilder(t)
		f.failedRun()
		var doc artifacts.ReceiptDocument
		if err := json.Unmarshal(f.events[0].Data.Entry, &doc); err != nil {
			t.Fatal(err)
		}
		link, at := f.next()
		d := artifacts.RunDeletion{Format: artifacts.RunDeletionFormatV2, DecidedBy: artifacts.DecidedByOwner, RunID: f.runID,
			RecordHash: doc.FailureReceipt.Hash, JobID: "job", StepID: "credit",
			JobLinks:   &artifacts.DeletedJobLinks{PreviousRecordHashes: []string{hashOf("a")}, Ends: ends},
			LogEntries: []string{"123456789001"}, ChangedAt: at.Format(time.RFC3339Nano), Signal: link}
		d.OwnerSignature = ownerSignature(artifacts.SignalRunDeleted, d.DeletionSubject())
		d.DeletionHash = d.ComputeHash()
		d.Anchor = f.anchor(artifacts.RunDeletionKind, d.DeletionHash, d.LeafHash(), at)
		f.add(artifacts.SignalRunDeleted, link, d.DeletionHash, f.runID, d)
		e := &f.events[0].Data
		e.Entry, e.Deleted = json.RawMessage("null"), &d
		return checkSignalFeed(feedBody(t, f.events), nil)
	}
	if c := build(artifacts.RunEndsFailed); !c.OK {
		t.Fatalf("a v2 tombstone of a failed run verifies in the feed: %s", c.Reason)
	}
	if c := build(artifacts.RunEndsStopped); c.OK || !strings.Contains(c.Reason, "ended as stopped") {
		t.Fatalf("a tombstone that disagrees with its run's event fails: %+v", c.Reason)
	}
}

// C-pol-15, both directions: with --account-policy the halt stands when the
// account's rule requires the review and fails when it does not; a key's
// built-in decision alone, with no account decision, still fails.
func TestCaseV_Guard_ReviewRequiredHaltIsJudgedAcrossBothDecisions(t *testing.T) {
	f := newFeedBuilder(t)
	requiring := caseVReviewRequiredHalt(t, f, caseVRequiringPolicy, true)
	rr := verifyReceiptDocumentWith(&requiring, receiptOptions{})
	applyReceiptAccountFlags(rr, caseVWrite(t, "account.json", []byte(caseVRequiringPolicy)), "")
	applyReviewRequiredHalt(rr)
	if !rr.AllPassed || !rr.AccountPolicyGate.RulesChecked {
		t.Fatalf("with the account policy that requires the review, the halt stands: %s", rr.Reason)
	}
	plain := caseVReviewRequiredHalt(t, f, rerunPolicy, true)
	rr = verifyReceiptDocumentWith(&plain, receiptOptions{})
	if !rr.AllPassed {
		t.Fatalf("an account decision whose rules were not run again leaves the halt unjudged: %s", rr.Reason)
	}
	applyReceiptAccountFlags(rr, caseVWrite(t, "account.json", []byte(rerunPolicy)), "")
	applyReviewRequiredHalt(rr)
	if rr.AllPassed || !strings.Contains(rr.Reason, "requires none") {
		t.Fatalf("when neither rule requires a review the halt fails: %+v", rr.Reason)
	}
	keyOnly := caseVReviewRequiredHalt(t, f, "", false)
	if rr := verifyReceiptDocumentWith(&keyOnly, receiptOptions{}); rr.AllPassed || !strings.Contains(rr.Reason, "requires none") {
		t.Fatalf("a halt on the built-in policy with no account decision fails: %+v", rr.Reason)
	}
}

// Cause 1: payload_text_hash joins the request signature's hash form under
// its own label, only when present, so the nrep section and a receipt's
// context of a record sealed without it hash exactly as before.
func TestCaseV_Guard_PayloadTextHashLeavesOldHashesAlone(t *testing.T) {
	sig := &artifacts.RequestSignature{PublicKey: "k", Signature: "s", SignedAt: "t", Nonce: "n", Version: "2", BodyHash: hashOf("b")}
	n := artifacts.NrepSection{ActorID: "a", PublicKey: "p", Signature: "s", SignedAt: "t", RequestSignature: sig}
	ctx := artifacts.ReceiptContext{RequestSignature: sig}
	before, beforeCtx := n.SectionHash(), ctx.Hash()
	withText := *sig
	withText.PayloadTextHash = hashOf("c")
	n.RequestSignature, ctx.RequestSignature = &withText, &withText
	if n.SectionHash() == before || ctx.Hash() == beforeCtx {
		t.Fatal("payload_text_hash must be covered by the section and context hashes")
	}
	again := *sig
	n.RequestSignature, ctx.RequestSignature = &again, &again
	if n.SectionHash() != before || ctx.Hash() != beforeCtx {
		t.Fatal("a signature with no payload_text_hash must hash as before")
	}
}

// Cause 1: without payload_text_hash a record keeps today's check (the
// envelope's payload_hash), a forged payload_text_hash fails the signature,
// and --request whose payload text does not hash to it fails.
func TestCaseV_Guard_PayloadTextHashIsBound(t *testing.T) {
	unsealed, _ := caseVNonCanonical(t, false)
	b, _ := decodeBundle(unsealed)
	if r := verify(b); r.RequestSignature.Match {
		t.Fatal("with no payload_text_hash the signature is rebuilt from the envelope's payload_hash, as before")
	}
	record, signedRequest := caseVNonCanonical(t, true)
	b, _ = decodeBundle(record)
	r := verify(b)
	if !r.RequestSignature.Match {
		t.Fatalf("control: %s", r.RequestSignature.Reason)
	}
	forged := *b.Nrep.RequestSignature
	forged.PayloadTextHash = hashOf("d")
	if c := checkRequestSignature(&forged, artifacts.SealedRequestFields{PayloadHash: b.Envelope.PayloadHash, ProgramID: b.Envelope.ProgramID,
		RouteID: b.Envelope.RouteID, RegistryRecordHash: b.Envelope.RegistryRecordHash, AiOutputHash: b.AivpT4.AiOutputHash}, b.Nrep.Job); c.Match {
		t.Fatal("a payload_text_hash the signer did not sign fails")
	}
	upper := forged
	upper.PayloadTextHash = strings.ToUpper(b.Nrep.RequestSignature.PayloadTextHash)
	if c := checkRequestSignature(&upper, artifacts.SealedRequestFields{}, nil); c.Match || !strings.Contains(c.Reason, "lowercase hex") {
		t.Fatalf("a payload_text_hash not in lowercase hex fails: %+v", c)
	}
	check := r.RequestSignature
	check.BodyHash = func() string {
		other := strings.Replace(string(signedRequest), `\"b\": 2`, `\"b\": 3`, 1)
		sum := sha256.Sum256([]byte(other))
		signedRequest = []byte(other)
		return hex.EncodeToString(sum[:])
	}()
	applyRequestFile(&check, signedRequest)
	if check.RequestMatched || !strings.Contains(check.Reason, "payload_text_hash") {
		t.Fatalf("a request file whose payload text does not hash to payload_text_hash fails: %+v", check)
	}
}

// The modes that run alone still run: a history alone with --json, and a
// piped history-mode run with nothing on stdin.
func TestCaseV_Guard_AloneModesStillRun(t *testing.T) {
	history := filepath.Join("testdata", "round59", "account-500-signoff-history.json")
	if got := caseVRun(t, nil, "--json", "--signoff-head-max-age", "876000h", "--signoff-history", history); got.code != 0 {
		t.Fatalf("a history alone with --json runs: exit %d %s", got.code, got.stderr)
	}
	if got := caseVRun(t, []byte{}, "--signoff-head-max-age", "876000h", "--signoff-history", history); got.code != 0 {
		t.Fatalf("an empty stdin is no record: exit %d %s", got.code, got.stderr)
	}
	if got := caseVRun(t, nil, "--signoff-history", history, "--policy-history", history); got.code != 2 {
		t.Fatalf("two histories with no record are refused, not one ignored: exit %d", got.code)
	}
	feed := filepath.Join("testdata", "round63", "hosted-signals-2026-11-14.json")
	alone := caseVRun(t, nil, "--signals", feed)
	withPartial := caseVRun(t, nil, "--signals", feed, "--allow-partial", "--json")
	if alone.code == 2 || withPartial.code == 2 {
		t.Fatalf("--signals with its own flags runs: exit %d, %d %s", alone.code, withPartial.code, withPartial.stderr)
	}
	if got := caseVRun(t, nil, "--tamper-test", "--json", filepath.Join("testdata", "round6", "run-237-intact.json")); got.code == 2 {
		t.Fatalf("--tamper-test with --json runs: exit %d %s", got.code, got.stderr)
	}
	if _, err := os.Stat(caseVBinary(t)); err != nil {
		t.Fatal(err)
	}
}
