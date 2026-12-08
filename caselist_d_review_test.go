package main

// Case list group d (business-records/case-list/D-accounts-reports.md): the
// verifier's side of the AI review record, the declared data use and the
// tool allowlist. Each test names its case ID and checks the case list's
// right answer against the code as it stands.

import (
	"crypto/sha256"
	"encoding/hex"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
	"github.com/Verdifax/verdifax-verify/internal/pslbuiltin"
)

// dV1Trace writes a trace file and returns its path.
func dV1Trace(t *testing.T, name, text string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, []byte(text), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

// dV1ReviewOf is a review block over the given trace, sealed as the server
// seals one: the trace's SHA-256, keyword-v1 and the outcome its finding and
// mode make.
func dV1ReviewOf(trace, mode string, finding *artifacts.AivpFinding) *artifacts.AivpReview {
	sum := sha256.Sum256([]byte(trace))
	outcome := "clean"
	if finding != nil {
		outcome = map[string]string{"halt": "halted", "record": "recorded"}[mode]
	}
	return &artifacts.AivpReview{Formula: artifacts.AivpReviewFormulaV1, PromptID: "statements-v1", Model: "claude-opus-5-5",
		TraceHash: hex.EncodeToString(sum[:]), CheckerID: "keyword-v1", ContradictionMode: mode, ContradictionOutcome: outcome, Finding: finding}
}

// D-aireview-11: without --account-policy no mode check runs (main.go reads
// the mode only when the flag is given, and applyAIReviewMode needs the
// document), while the block's own consistency checks still run.
func TestCaseD_AiReview11_NoAccountPolicyNoModeCheck(t *testing.T) {
	gate := &PolicyGateCheck{Present: true, Outcome: "allow", FiredRuleID: "texts"}
	// A mode no policy chose: without the document it is not judged.
	c := applyAIReviewMode(aiReviewOf(reviewBlock("record", "recorded", true), true), nil, gate)
	if c.ModeChecked || aiReviewFailed(c) {
		t.Fatalf("with no account policy the mode is not checked: %+v", c)
	}
	// The consistency checks still run: a halted outcome on a released step.
	bad := applyAIReviewMode(aiReviewOf(reviewBlock("halt", "halted", true), true), nil, gate)
	if bad.ModeChecked || bad.Consistent || !aiReviewFailed(bad) || !strings.Contains(bad.Reason, "released") {
		t.Fatalf("the consistency check must still fail an inconsistent block: %+v", bad)
	}
}

// D-aireview-12: the mode check is skipped, with no failure, on a record
// with no review block and on a gate whose outcome is not allow.
func TestCaseD_AiReview12_ModeCheckSkippedWithoutReviewOrAllow(t *testing.T) {
	doc := []byte(`{"not":"read"}`)
	allow := &PolicyGateCheck{Present: true, Outcome: "allow", FiredRuleID: "texts"}
	if c := applyAIReviewMode(nil, doc, allow); c != nil {
		t.Fatalf("a record with no review block has no mode check: %+v", c)
	}
	absent := &AIReviewCheck{Present: false}
	if c := applyAIReviewMode(absent, doc, allow); c.ModeChecked {
		t.Fatalf("a review that is not present is not mode checked: %+v", c)
	}
	for _, outcome := range []string{"deny", "not_evaluated", ""} {
		gate := &PolicyGateCheck{Present: true, Outcome: outcome, FiredRuleID: "texts"}
		c := applyAIReviewMode(aiReviewOf(reviewBlock("record", "recorded", true), true), doc, gate)
		if c.ModeChecked || aiReviewFailed(c) {
			t.Errorf("gate outcome %q: the mode check must be skipped with no failure: %+v", outcome, c)
		}
	}
	if c := applyAIReviewMode(aiReviewOf(reviewBlock("record", "recorded", true), true), doc, &PolicyGateCheck{}); c.ModeChecked || aiReviewFailed(c) {
		t.Fatalf("a record with no gate decision is not mode checked: %+v", c)
	}
}

// D-aireview-18 (lengths): a trace_hash that is not 64 characters fails.
// The case also covers 64 characters that are not lowercase hex; that half
// is in caselist_d_review_open_test.go (a new finding).
func TestCaseD_AiReview18_TraceHashLengthFails(t *testing.T) {
	for _, h := range []string{strings.Repeat("a", 63), strings.Repeat("a", 65), ""} {
		r := reviewBlock("halt", "clean", false)
		r.TraceHash = h
		if c := aiReviewOf(r, true); c.Consistent || !aiReviewFailed(c) || !strings.Contains(c.Reason, "SHA-256") {
			t.Errorf("trace hash %q (%d characters) must fail: %+v", h, len(h), c)
		}
	}
}

// D-aireview-23: a clean review re-run from its trace with no contradiction
// passes.
func TestCaseD_AiReview23_CleanReviewReRunPasses(t *testing.T) {
	trace := "The vault is locked.\n\nThe door is open."
	c := applyAIReviewTrace(aiReviewOf(dV1ReviewOf(trace, "halt", nil), true), dV1Trace(t, "clean.txt", trace))
	if !c.Consistent || !c.TraceChecked || !c.TraceMatch || aiReviewFailed(c) {
		t.Fatalf("a clean review re-run on its own trace must pass: %+v", c)
	}
}

// D-aireview-24: a review sealed clean whose matching trace holds a
// contradiction fails.
func TestCaseD_AiReview24_SealedCleanButTraceContradicts(t *testing.T) {
	trace := "The vault is always locked.\n\nThe vault is never locked."
	c := applyAIReviewTrace(aiReviewOf(dV1ReviewOf(trace, "record", nil), true), dV1Trace(t, "contradiction.txt", trace))
	if c.TraceMatch || !aiReviewFailed(c) || !strings.Contains(c.Reason, "does not reach the finding") {
		t.Fatalf("a clean seal over a contradicting trace must fail: %+v", c)
	}
}

// D-aireview-26: a trace file that cannot be read is exit code 2, a usage or
// input error, and no verdict. The read runs in a child process, since it
// ends the process.
func TestCaseD_AiReview26_UnreadableTraceIsExit2(t *testing.T) {
	if os.Getenv("DV1_CHILD") == "aireview26" {
		applyAIReviewTrace(aiReviewOf(reviewBlock("record", "recorded", true), true), filepath.Join(os.TempDir(), "dv1-no-such-trace-"+strconv.Itoa(os.Getpid())+".txt"))
		os.Exit(0)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCaseD_AiReview26_UnreadableTraceIsExit2$")
	cmd.Env = append(os.Environ(), "DV1_CHILD=aireview26")
	out, err := cmd.CombinedOutput()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if code != 2 || !strings.Contains(string(out), "read --aivp-trace") || strings.Contains(string(out), "FAILED") {
		t.Fatalf("an unreadable trace must exit 2 with the read error and no verdict: exit %d\n%s", code, out)
	}
}

// dV1HaltReceipt is an AI review halt receipt document as the server seals
// one (governor.go): the key's built-in policy allowed the step, the engine
// decided kind with code, and review is the block it carries.
func dV1HaltReceipt(t *testing.T, f *feedBuilder, version, kind, code string, review *artifacts.AivpReview) artifacts.ReceiptDocument {
	t.Helper()
	builtin, err := pslbuiltin.Current()
	if err != nil {
		t.Fatal(err)
	}
	key := &artifacts.PolicyBinding{Source: artifacts.PolicySourceVerdifax, PolicyHash: builtin.PolicyHash,
		DocumentHash: builtin.DocumentHash, Outcome: "allow", FiredRuleID: "baseline-permit", Inputs: rerunInputs()}
	link, at := f.next()
	f.runID++
	aiOutput := hashOf("7")
	h := &artifacts.AivpT4HaltReceipt{AdapterID: "aivp-t4-subprocess", AiOutputHash: aiOutput, AllowTokenHash: hashOf("8"), AnchorRequired: true,
		DecisionKind: kind, DecisionReason: "the review found a contradiction", EnvelopeID: "env-" + strconv.FormatInt(f.runID, 10),
		EvaluatorVersion: "aivp-1.0.0", HaltClock: at.Format(time.RFC3339Nano), HaltReasonCode: code, PiaHash: hashOf("9"),
		Version: version, Review: review}
	if _, err := artifacts.BuildAivpT4HaltReceiptHash(h); err != nil {
		t.Fatal(err)
	}
	ctx := &artifacts.ReceiptContext{Request: artifacts.SealedRequestFields{PayloadHash: hashOf("1"), ProgramID: hashOf("2"),
		RouteID: "route-a", RegistryRecordHash: hashOf("3"), AiOutputHash: aiOutput}, Policy: key, AccountID: feedAccount, Signal: &link}
	leaf := artifacts.ComputeReceiptLeafHashV3("aivp_t4_halt_receipt", h.EnvelopeID, h.Hash, f.runID, ctx.Hash())
	return artifacts.ReceiptDocument{OK: true, RunID: f.runID, AivpT4HaltReceipt: h, ReceiptContext: ctx,
		ReceiptAnchor: f.anchor("aivp_t4_halt_receipt", h.Hash, leaf, at)}
}

// D-aireview-27: --aivp-trace on a v2 halt receipt (the receipt path, not a
// bundle) is checked the same way as on a bundle: the receipt's review is
// read, and the trace check main.go runs on it passes the run's own trace and
// fails another.
func TestCaseD_AiReview27_TraceOnAV2HaltReceipt(t *testing.T) {
	f := newFeedBuilder(t)
	finding := &artifacts.AivpFinding{NodeA: "node-0001", NodeB: "node-0002", Term: "always", Opposite: "never"}
	doc := dV1HaltReceipt(t, f, "vfa.aivp_t4_halt.v2", "halt", "AIVP_T4_HALT", dV1ReviewOf(reviewTrace, "halt", finding))
	rr := verifyReceiptDocumentWith(&doc, receiptOptions{})
	if !rr.AllPassed || rr.AIReview == nil || !rr.AIReview.Present {
		t.Fatalf("a genuine v2 halt receipt verifies and carries its review: %s %+v", rr.Reason, rr.AIReview)
	}
	// main.go:525, the receipt path.
	own := applyAIReviewTrace(rr.AIReview, dV1Trace(t, "own.txt", reviewTrace))
	if !own.TraceChecked || !own.TraceMatch || aiReviewFailed(own) {
		t.Fatalf("the run's own trace must re-check on the receipt: %+v", own)
	}
	rr = verifyReceiptDocumentWith(&doc, receiptOptions{})
	other := applyAIReviewTrace(rr.AIReview, dV1Trace(t, "other.txt", reviewTrace+" "))
	if other.TraceMatch || !aiReviewFailed(other) || !strings.Contains(other.Reason, "SHA-256") {
		t.Fatalf("another trace must fail on the receipt as on a bundle: %+v", other)
	}
}

// D-aireview-31: with --job and --aivp-traces, a stray trace file beside a
// step that sealed no review is ignored.
func TestCaseD_AiReview31_StrayTraceIsIgnored(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "verdict.txt"), []byte("The vault is always locked.\n\nThe vault is never locked."), 0o600); err != nil {
		t.Fatal(err)
	}
	if reason := jobStepTrace("verdict.json", nil, jobOptions{traceDir: dir}); reason != "" {
		t.Fatalf("a stray trace for a step with no review must be ignored: %q", reason)
	}
}

// D-aireview-52: a halt receipt carries a review block exactly when it is v2;
// a v1 receipt carrying one, or a v2 receipt without one, fails.
func TestCaseD_AiReview52_ReviewBlockExactlyWhenV2(t *testing.T) {
	finding := &artifacts.AivpFinding{NodeA: "node-0001", NodeB: "node-0002", Term: "always", Opposite: "never"}
	for name, c := range map[string]struct {
		version string
		review  *artifacts.AivpReview
		ok      bool
	}{
		"v2 with a review":    {"vfa.aivp_t4_halt.v2", dV1ReviewOf(reviewTrace, "halt", finding), true},
		"v1 with no review":   {"vfa.aivp_t4_halt.v1", nil, true},
		"v1 carrying review":  {"vfa.aivp_t4_halt.v1", dV1ReviewOf(reviewTrace, "halt", finding), false},
		"v2 without a review": {"vfa.aivp_t4_halt.v2", nil, false},
	} {
		f := newFeedBuilder(t)
		doc := dV1HaltReceipt(t, f, c.version, "halt", "AIVP_T4_HALT", c.review)
		rr := verifyReceiptDocumentWith(&doc, receiptOptions{})
		if rr.AllPassed != c.ok {
			t.Errorf("%s: passed %v (%s), want %v", name, rr.AllPassed, rr.Reason, c.ok)
		}
		if !c.ok && !strings.Contains(rr.Reason, "exactly when it is version vfa.aivp_t4_halt.v2") {
			t.Errorf("%s: the failure must name the version rule: %s", name, rr.Reason)
		}
	}
}

// D-aireview-56 (verifier half): for an engine decision word it does not
// know, the server halts and seals a receipt with an empty decision_kind and
// halt_reason_code (aivp/types.go DecisionKindLowercase and
// HaltReasonForDecision give ""). Such a genuine receipt verifies, as the
// known HALT, DENY and DEFER ones do.
func TestCaseD_AiReview56_UnknownDecisionReceiptVerifies(t *testing.T) {
	for _, c := range []struct{ kind, code string }{{"", ""}, {"halt", "AIVP_T4_HALT"}, {"deny", "AIVP_T4_DENY"}, {"defer", "AIVP_T4_DEFER"}} {
		f := newFeedBuilder(t)
		doc := dV1HaltReceipt(t, f, "vfa.aivp_t4_halt.v1", c.kind, c.code, nil)
		if rr := verifyReceiptDocumentWith(&doc, receiptOptions{}); !rr.AllPassed {
			t.Errorf("decision_kind %q, halt_reason_code %q: a genuine halt receipt must verify: %s", c.kind, c.code, rr.Reason)
		}
	}
}

// D-datause-34: a sealed data use with an explicit empty categories list
// fails, since the server never seals one; a list left out passes.
func TestCaseD_DataUse34_EmptyCategoriesListFails(t *testing.T) {
	du := &artifacts.DataUse{Purpose: "claims_review", Basis: "contract"}
	if err := checkDataUseForm(du); err != nil {
		t.Fatalf("a data use with no categories passes: %v", err)
	}
	du.Categories = []string{}
	err := checkDataUseForm(du)
	if err == nil || !strings.Contains(err.Error(), "names an empty list of categories, which the server never seals") {
		t.Fatalf("an empty categories list must fail with the case's words: %v", err)
	}
}

// D-tools-23: only a v2 member key's key.created record carries a tool
// allowlist; one on a version 1 record fails, alone and in a feed.
func TestCaseD_Tools23_AllowlistOnAV1KeyCreatedFails(t *testing.T) {
	link := artifacts.SignalLink{Account: feedAccount, Sequence: 1, PreviousSignalHash: artifacts.NoPreviousSignal}
	k := artifacts.KeyChange{Format: artifacts.KeyChangeFormatV1, Action: artifacts.SignalKeyCreated, KeyID: 12, KeyScope: artifacts.KeyScopeRun,
		Name: "an agent", ChangedAt: feedStart.Format(time.RFC3339), Signal: link, AllowedTools: []string{"read_feed"}}
	k.KeyChangeHash = k.ComputeHash()
	err := k.Validate()
	if err == nil || !strings.Contains(err.Error(), "only a v2 member key's key.created record carries a tool allowlist") {
		t.Fatalf("a v1 key.created with an allowlist must fail: %v", err)
	}
	f := newFeedBuilder(t)
	at := feedStart.Add(time.Minute)
	k.ChangedAt = at.Format(time.RFC3339Nano)
	k.KeyChangeHash = k.ComputeHash()
	k.Anchor = f.anchor(artifacts.KeyChangeKind, k.KeyChangeHash, k.LeafHash(), at)
	f.add(artifacts.SignalKeyCreated, link, k.KeyChangeHash, 0, k)
	if c := checkSignalFeed(feedBody(t, f.events), nil); c.OK || !strings.Contains(c.Reason, "tool allowlist") {
		t.Fatalf("the feed must fail on it: %+v", c.Reason)
	}
}
