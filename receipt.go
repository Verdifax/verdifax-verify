package main

// Receipt verification (v0.13.0), the answer to round nine of the
// external review.
//
// A refused or halted run produces a sealed receipt instead of an audit
// bundle. Its hash recomputes from its own fields, which shows the
// receipt is self-consistent, not who issued it or when; anyone can
// rewrite a receipt and recompute its hash. Earlier releases could not
// check receipts at all: the only checker lived in the private
// orchestrator. This tool now reads the receipt document the Verdifax
// API serves and checks:
//
//   - the receipt's hash, recomputed from its own fields;
//   - its receipt_anchor: the leaf rebuilt from the receipt's kind,
//     envelope_id and hash, the Rekor inclusion proof, signed
//     checkpoint, entry body and signed entry timestamp, the pinned
//     Verdifax log-signing key within its period, and the v1 window
//     (the entry logged within 600 seconds after the receipt's own
//     clock), so a receipt cannot be rewritten later and keep its date.
//
// A receipt without an anchor, or whose anchor is not on the public
// log, is SELF-CONSISTENT ONLY, NOT ANCHORED: it fails unless
// --allow-unanchored is passed, exactly as an unanchored bundle does.
//
// Receipt anchor v2 (v0.14.0, round ten of the external review). A v1
// leaf does not bind the document's run_id, so the run number of a v1
// receipt is printed as taken from the document, not checked. A v2
// leaf also binds run_id, and a receipt anchored under v2 seals
// anchor_required in its own hash: such a receipt with its anchor
// deleted, replaced by a v1 or off-log anchor, FAILS. The document's
// "ok" field is the API's response flag; it is not checked and is not
// reported.
//
// The anchor_required cutover (v0.14.1, round eleven of the external
// review). Every receipt the Verdifax API has issued since run 242
// (receiptAnchorRequiredSince) seals anchor_required. A receipt dated at
// or after that instant without the field was rewritten, or came from a
// deployment that does not anchor receipts on the public log, so it
// FAILS unless the person checking it passes --self-hosted-receipt. The
// clock is inside the receipt's hash, so evading the rule means
// backdating the receipt, which changes its sealed date.
//
// The anchor cutover (v0.14.2, round twelve). Run 241
// (receiptAnchorExpectedSince) is the first receipt the Verdifax API
// anchored on the public log, and the only receipt it issued before run
// 242; every receipt from run 242 on seals anchor_required. A receipt
// dated at or after run 241 with no public-log anchor FAILS under the
// same --self-hosted-receipt exemption, so a stripped or invented
// receipt must claim a date before receipt anchoring began to read as
// self-consistent only.

import (
	"encoding/json"
	"fmt"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
	"github.com/Verdifax/verdifax-verify/internal/rekorverify"
)

// validateContextJob checks the shape of a job carried by a receipt.
func validateContextJob(c *artifacts.ReceiptContext) error {
	if c.Job == nil {
		return nil
	}
	return c.Job.Validate()
}

// ReceiptReport is the --json output for a receipt document.
type ReceiptReport struct {
	RequestSignature RequestSignatureCheck `json:"request_signature,omitempty"`
	PolicyGate       PolicyGateCheck       `json:"policy_gate"`
	PolicyHistory    *PolicyHistoryCheck   `json:"policy_history,omitempty"`
	// The account fields (v0.21.0), as on an allowed run's report.
	AccountID            string              `json:"account_id,omitempty"`
	AccountPolicyGate    *PolicyGateCheck    `json:"account_policy_gate,omitempty"`
	AccountPolicyHistory *PolicyHistoryCheck `json:"account_policy_history,omitempty"`
	// BlockedAttemptHash (v0.53.0), as on an allowed run's report: the
	// refusal this receipt's job step was sent again after.
	BlockedAttemptHash string `json:"blocked_attempt_hash,omitempty"`
	// AIReview is what this tool found about an AI review halt receipt's
	// review block (v0.27.0), or nil when it carries none.
	AIReview *AIReviewCheck `json:"ai_review,omitempty"`
	// The sign-off checks (v0.22.0), as on an allowed run's report.
	SignOffs *SignOffCheck `json:"signoffs,omitempty"`
	// CopyStatement is the --copy-statement check (round 65, N40).
	CopyStatement  *CopyStatementCheck `json:"copy_statement,omitempty"`
	SignOffHistory *SignOffCheck       `json:"signoff_history,omitempty"`
	// SignalSequence is the receipt's sealed place in its account's signal
	// feed (v0.23.0), or 0 when it seals none.
	SignalSequence int64 `json:"signal_sequence,omitempty"`
	// Declared (v0.38.0) is what the receipt's context seals as declared:
	// the customer's data-use declaration and the run's setup fingerprint.
	Declared *DeclaredReport `json:"declared,omitempty"`
	// ReviewSetupHalt (v0.38.0) is what running the rules again showed about
	// an AI review halt for the review's own setup (AIVP_T4_REVIEW_SETUP).
	ReviewSetupHalt string `json:"review_setup_halt,omitempty"`
	// ActivationHash (v0.38.0) is the policy change an attestation-gap
	// receipt seals as the rule in force, when it seals one.
	ActivationHash string `json:"activation_hash,omitempty"`

	Tool         string `json:"tool"`
	ToolVersion  string `json:"tool_version"`
	ReceiptKind  string `json:"receipt_kind"`
	RunID        int64  `json:"run_id"`
	EnvelopeID   string `json:"envelope_id"`
	ReceiptClock string `json:"receipt_clock"`
	ReceiptHash  string `json:"receipt_hash"`
	HashOK       bool   `json:"receipt_hash_ok"`
	// RunIDBound is true only when a verified v2 anchor binds run_id;
	// otherwise run_id is the document's claim, not checked.
	RunIDBound bool `json:"run_id_bound"`
	// AnchorRequired is the receipt's sealed anchor_required value.
	AnchorRequired bool `json:"anchor_required"`
	// Summary is the receipt's decision-bearing fields as checked.
	Summary          map[string]string `json:"record_values"`
	AnchorPresent    bool              `json:"anchor_present"`
	Anchored         bool              `json:"anchored"`
	AnchorLogEntry   string            `json:"anchor_log_entry_id,omitempty"`
	SignerName       string            `json:"signer_name,omitempty"`
	SignerFP         string            `json:"signer_fingerprint,omitempty"`
	AnchoredAt       string            `json:"anchored_at,omitempty"`
	GapSeconds       *int64            `json:"anchor_gap_seconds,omitempty"`
	WindowSeconds    int64             `json:"anchoring_window_seconds,omitempty"`
	AllPassed        bool              `json:"all_passed"`
	VerdictTier      string            `json:"verdict_tier"`
	Reason           string            `json:"reason,omitempty"`
	StaleEntryNumber bool              `json:"stale_entry_number,omitempty"`
	// caught names the check group that failed, for the tamper test:
	// the receipt's hash, its public-log entry, the entry's signer or
	// timestamps, or a consistency rule. Not part of the JSON report.
	caught string
	// gap is the receipt of a refusal for missing fields, which a policy
	// document given with --policy or --account-policy is checked against
	// (round 62).
	gap *artifacts.AttestationGapReceipt
	// reviewSetupHalt is an AI review halt receipt for the review's setup,
	// held to the rules once they are run again (round 64).
	reviewSetupHalt *artifacts.AivpT4HaltReceipt
	// gapActivation is the policy change a refusal for missing fields was
	// made under (gapActivationOf), matched to the change in force at its
	// clock when a history of that change's chain is given (round 64).
	gapActivation string
}

// receiptFacts is the kind-independent view of one receipt.
type receiptFacts struct {
	kind, envelopeID, clock, hash string
	hashErr                       error
	summary                       map[string]string
}

func factsOf(d *artifacts.ReceiptDocument) ([]receiptFacts, error) {
	var out []receiptFacts
	if r := d.DenyReceipt; r != nil {
		out = append(out, receiptFacts{"deny_receipt", r.EnvelopeID, r.DenyClock, r.Hash,
			artifacts.VerifyDenyReceiptHash(r), map[string]string{
				"fired_rule_id": r.FiredRuleID, "decision_reason_code": r.DecisionReasonCode,
				"policy_hash": r.PolicyHash}})
	}
	if r := d.CCVHaltReceipt; r != nil {
		out = append(out, receiptFacts{"ccv_halt_receipt", r.EnvelopeID, r.HaltClock, r.Hash,
			artifacts.VerifyCCVHaltReceiptHash(r), map[string]string{
				"halt_reason_code": r.HaltReasonCode, "budget_hash": r.BudgetHash}})
	}
	if r := d.MACCHaltReceipt; r != nil {
		out = append(out, receiptFacts{"macc_halt_receipt", r.EnvelopeID, r.HaltClock, r.Hash,
			artifacts.VerifyMACCHaltReceiptHash(r), map[string]string{
				"halt_reason_code": r.HaltReasonCode, "budget_hash": r.BudgetHash}})
	}
	if r := d.AivpT4HaltReceipt; r != nil {
		out = append(out, receiptFacts{"aivp_t4_halt_receipt", r.EnvelopeID, r.HaltClock, r.Hash,
			artifacts.VerifyAivpT4HaltReceiptHash(r), map[string]string{
				"halt_reason_code": r.HaltReasonCode, "pia_hash": r.PiaHash, "ai_output_hash": r.AiOutputHash}})
	}
	if r := d.AttestationGapReceipt; r != nil {
		out = append(out, receiptFacts{"attestation_gap_receipt", r.EnvelopeID, r.GapClock, r.Hash,
			artifacts.VerifyAttestationGapReceiptHash(r), map[string]string{
				"decision_reason_code": r.DecisionReasonCode, "policy_hash": r.PolicyHash}})
	}
	if r := d.FailureReceipt; r != nil {
		out = append(out, receiptFacts{"failure_receipt", r.EnvelopeID, r.FailClock, r.Hash,
			artifacts.VerifyFailureReceiptHash(r), map[string]string{
				"failed_stage": r.FailedStage, "error_class": r.ErrorClass}})
	}
	if len(out) != 1 {
		return nil, fmt.Errorf("a receipt document must carry exactly one receipt, this one carries %d", len(out))
	}
	return out, nil
}

// receiptAnchorRequiredSince is the deny_clock of run 242, the first
// receipt the Verdifax API issued under receipt anchor v2; every
// receipt it has issued since seals anchor_required.
// receiptHashes returns the receipt's recorded hash and the hash rebuilt
// from its own fields, for the tamper test's forger mode.
func receiptHashes(d *artifacts.ReceiptDocument) (recorded, computed string, err error) {
	// Each builder hashes the receipt with its hash field blank, as the
	// Verify functions do.
	switch {
	case d.DenyReceipt != nil:
		r := *d.DenyReceipt
		r.Hash = ""
		computed, err = artifacts.BuildDenyReceiptHash(&r)
		return d.DenyReceipt.Hash, computed, err
	case d.CCVHaltReceipt != nil:
		r := *d.CCVHaltReceipt
		r.Hash = ""
		computed, err = artifacts.BuildCCVHaltReceiptHash(&r)
		return d.CCVHaltReceipt.Hash, computed, err
	case d.MACCHaltReceipt != nil:
		r := *d.MACCHaltReceipt
		r.Hash = ""
		computed, err = artifacts.BuildMACCHaltReceiptHash(&r)
		return d.MACCHaltReceipt.Hash, computed, err
	case d.AivpT4HaltReceipt != nil:
		r := *d.AivpT4HaltReceipt
		r.Hash = ""
		computed, err = artifacts.BuildAivpT4HaltReceiptHash(&r)
		return d.AivpT4HaltReceipt.Hash, computed, err
	case d.AttestationGapReceipt != nil:
		r := *d.AttestationGapReceipt
		r.Hash = ""
		computed, err = artifacts.BuildAttestationGapReceiptHash(&r)
		return d.AttestationGapReceipt.Hash, computed, err
	case d.FailureReceipt != nil:
		r := *d.FailureReceipt
		r.Hash = ""
		computed, err = artifacts.BuildFailureReceiptHash(&r)
		return d.FailureReceipt.Hash, computed, err
	}
	return "", "", fmt.Errorf("a receipt document must carry one receipt")
}

const receiptAnchorRequiredSince = "2026-10-16T23:48:35.104252967Z"

// receiptAnchorExpectedSince is the deny_clock of run 241, the first
// receipt the Verdifax API anchored on the public log.
const receiptAnchorExpectedSince = "2026-10-16T23:11:17.94873898Z"

// receiptOptions are the receipt checks the person verifying chooses.
type receiptOptions struct {
	// selfHosted exempts a receipt from both cutovers (anchor expected
	// since run 241, anchor_required since run 242): it was issued by a
	// test or self-hosted deployment that does not anchor receipts on
	// the public log, not by the Verdifax API.
	selfHosted bool
}

// verifyReceiptDocument checks one served receipt document as issued by
// the Verdifax API.
func verifyReceiptDocument(d *artifacts.ReceiptDocument) *ReceiptReport {
	return verifyReceiptDocumentWith(d, receiptOptions{})
}

// verifyReceiptDocumentWith checks one receipt document under opts.
func verifyReceiptDocumentWith(d *artifacts.ReceiptDocument, opts receiptOptions) *ReceiptReport {
	rep := &ReceiptReport{Tool: "verdifax-verify", ToolVersion: Version, RunID: d.RunID, VerdictTier: "FAILED"}
	fail := func(format string, args ...any) *ReceiptReport {
		rep.AllPassed = false
		rep.VerdictTier = "FAILED"
		rep.Reason = fmt.Sprintf(format, args...)
		if rep.caught == "" {
			rep.caught = catchConsistency
		}
		return rep
	}
	failBy := func(group string) func(format string, args ...any) *ReceiptReport {
		return func(format string, args ...any) *ReceiptReport {
			rep.caught = group
			return fail(format, args...)
		}
	}
	failInternal, failEntry, failSigner := failBy(catchInternal), failBy(catchReceiptEntry), failBy(catchEntrySigner)
	all, shapeErr := factsOf(d)
	if shapeErr != nil {
		// A document with no receipt, or more than one, is not a receipt
		// document: refused by strict reading.
		rep.caught = catchDecode
		return fail("%v", shapeErr)
	}
	f := all[0]
	rep.ReceiptKind, rep.EnvelopeID, rep.ReceiptClock, rep.ReceiptHash, rep.Summary =
		f.kind, f.envelopeID, f.clock, f.hash, f.summary
	rep.gap = d.AttestationGapReceipt
	if g := d.AttestationGapReceipt; g != nil && g.ActivationHash != "" {
		if !setupHashForm.MatchString(g.ActivationHash) {
			return fail("the attestation-gap receipt's activation_hash is not 64 lowercase hex characters")
		}
		rep.ActivationHash = g.ActivationHash
	}
	// An AI review halt receipt's review block (v0.27.0) must be
	// consistent with itself and with the step having been halted.
	if d.AivpT4HaltReceipt != nil {
		r := d.AivpT4HaltReceipt
		if (r.Review != nil) != (r.Version == "vfa.aivp_t4_halt.v2") {
			return fail("an AI review halt receipt carries a review block exactly when it is version vfa.aivp_t4_halt.v2; this one is %q", r.Version)
		}
		rep.AIReview = aiReviewOf(r.Review, false)
		if aiReviewFailed(rep.AIReview) {
			return fail("%s", rep.AIReview.Reason)
		}
	}
	// The API serves every receipt document with ok true (its response
	// flag); a document that says otherwise is not one it served, and is
	// refused as strict reading refuses a malformed one (round 45: the
	// flag was the one value of a receipt document a change left
	// verifying).
	if !d.OK {
		rep.caught = catchDecode
		return fail("the document's ok flag is false; the Verdifax API serves a receipt document only with ok true, so this is not a document it served")
	}
	if f.hashErr != nil {
		return failInternal("the hash of the receipt does not recompute from its own fields: %v", f.hashErr)
	}
	rep.HashOK = true
	required := anchorRequiredOf(d)
	rep.AnchorRequired = required
	anchorExpected := false
	if !opts.selfHosted {
		expected, expectedErr := issuedAtOrAfter(f.clock, receiptAnchorExpectedSince)
		if expectedErr != nil {
			return fail("the clock of the receipt, %q, is not an RFC 3339 time", safePrefix(f.clock))
		}
		anchorExpected = expected
	}
	if !required && !opts.selfHosted {
		if afterCutover, cutoverErr := issuedAtOrAfter(f.clock, receiptAnchorRequiredSince); cutoverErr != nil {
			return fail("the clock of the receipt, %q, is not an RFC 3339 time", safePrefix(f.clock))
		} else if afterCutover {
			return fail("this receipt is dated %s, at or after %s, since when the Verdifax API seals "+
				"anchor_required into every receipt it issues, and it lacks the field: it was rewritten or "+
				"invented, or it came from a deployment that does not anchor receipts "+
				"(pass --self-hosted-receipt only if you know it did)",
				datedUTC(f.clock), receiptAnchorRequiredSince)
		}
	}

	a := d.ReceiptAnchor
	if a == nil {
		if required {
			return failEntry("this receipt seals anchor_required, so it must carry a public-log receipt_anchor, " +
				"and it carries none: the entry was removed, or anchoring failed when the receipt was issued")
		}
		if anchorExpected {
			return failEntry("this receipt is dated %s, at or after %s, when the Verdifax API began anchoring "+
				"receipts on the public log, and it carries no anchor: it was stripped or invented, its anchoring "+
				"failed when it was issued, or it came from a deployment that does not anchor receipts "+
				"(pass --self-hosted-receipt only if you know it did)",
				datedUTC(f.clock), receiptAnchorExpectedSince)
		}
		rep.AllPassed, rep.VerdictTier, rep.caught = true, "SELF_CONSISTENT_NOT_ANCHORED", catchReceiptEntry
		rep.Reason = "the receipt carries no receipt_anchor, so nothing shows who issued it or when"
		return rep
	}
	rep.AnchorPresent = true
	rep.AnchorLogEntry = a.LogEntryID
	v3 := a.Kind == artifacts.ReceiptAnchorKindV3
	v2 := a.Kind == artifacts.ReceiptAnchorKindV2 || v3
	switch {
	case a.Kind != artifacts.ReceiptAnchorKind && !v2:
		return failEntry("receipt_anchor is kind %q; this verifier knows %q, %q and %q", a.Kind,
			artifacts.ReceiptAnchorKind, artifacts.ReceiptAnchorKindV2, artifacts.ReceiptAnchorKindV3)
	case required && !v2:
		return failEntry("this receipt seals anchor_required, which only a %s or %s anchor satisfies; it carries %q",
			artifacts.ReceiptAnchorKindV2, artifacts.ReceiptAnchorKindV3, a.Kind)
	case v3 && d.ReceiptContext == nil:
		return failEntry("this receipt's anchor binds a receipt_context, and the document carries none")
	case !v3 && d.ReceiptContext != nil:
		return failEntry("this document carries a receipt_context, and its anchor does not bind one")
	case a.ReceiptKind != f.kind:
		return failEntry("receipt_anchor names a %s, but this document carries a %s", a.ReceiptKind, f.kind)
	case a.ReceiptHash != f.hash:
		return failEntry("receipt_anchor names receipt hash %s, not the hash of this receipt, %s",
			truncate(a.ReceiptHash, 16), truncate(f.hash, 16))
	}
	leafErr := artifacts.ValidateReceiptLeafFields(f.kind, f.envelopeID, f.hash)
	want := artifacts.ComputeReceiptLeafHash(f.kind, f.envelopeID, f.hash)
	bound := "kind, envelope_id and hash"
	if v2 {
		leafErr = artifacts.ValidateReceiptLeafFieldsV2(f.kind, f.envelopeID, f.hash, d.RunID)
		want = artifacts.ComputeReceiptLeafHashV2(f.kind, f.envelopeID, f.hash, d.RunID)
		bound = "kind, envelope_id, hash and run_id"
	}
	if v3 {
		contextHash := d.ReceiptContext.Hash()
		leafErr = artifacts.ValidateReceiptLeafFieldsV3(f.kind, f.envelopeID, f.hash, d.RunID, contextHash)
		want = artifacts.ComputeReceiptLeafHashV3(f.kind, f.envelopeID, f.hash, d.RunID, contextHash)
		bound = "kind, envelope_id, hash, run_id and context"
		if jobErr := validateContextJob(d.ReceiptContext); jobErr != nil {
			return failEntry("%v", jobErr)
		}
		// Round 64: the data-use copies are one value, and every new
		// sealed fact has the form the server seals.
		if round64Err := round64ReceiptProblem(d.ReceiptContext); round64Err != nil {
			return failEntry("%v", round64Err)
		}
		if gapErr := gapActivationProblem(d.AttestationGapReceipt, d.ReceiptContext); gapErr != nil {
			return failEntry("%v", gapErr)
		}
		rep.Declared = declaredOfReceipt(d.ReceiptContext)
		if d.AttestationGapReceipt != nil {
			rep.gapActivation = gapActivationOf(d.AttestationGapReceipt, d.ReceiptContext)
		}
		keyGate := policyBindingOf(d.ReceiptContext.Policy)
		keyGate.aiOutputDeclared = d.ReceiptContext.Request.AiOutputHash != ""
		reviewCheck := ""
		var haltReview *artifacts.AivpReview
		if h := d.AivpT4HaltReceipt; h != nil {
			haltReview = h.Review
			switch h.HaltReasonCode {
			case haltReasonReviewRequired:
				reviewCheck = "review-required-halt"
			case haltReasonReviewSetup:
				reviewCheck = "review-setup-halt"
				rep.reviewSetupHalt = h
			}
		}
		keyGate.reviewCheck, keyGate.review = reviewCheck, haltReview
		// The server halts for a missing required review when the key's rule
		// or the account's requires one, so beside an account decision the
		// halt is judged across both, never by the key's rule alone.
		keyGate.jointReview = reviewCheck == "review-required-halt" && d.ReceiptContext.AccountPolicy != nil
		rep.PolicyGate = checkBuiltIn(keyGate)
		if policyFailed(rep.PolicyGate) {
			return failEntry("the policy decision of the receipt fails: %s", rep.PolicyGate.Reason)
		}
		rep.AccountID = d.ReceiptContext.AccountID
		if d.ReceiptContext.Job != nil {
			rep.BlockedAttemptHash = d.ReceiptContext.Job.BlockedAttemptHash
		}
		if idErr := checkAccountID(rep.AccountID); idErr != nil {
			return failEntry("%v", idErr)
		}
		if sig := d.ReceiptContext.Signal; sig != nil {
			if linkErr := sig.Validate(); linkErr != nil {
				return failEntry("the place of the receipt in the signal feed: %v", linkErr)
			}
			if sig.Account != rep.AccountID {
				return failEntry("the place of the receipt in the signal feed names %s, and the receipt seals account %q", sig.Account, rep.AccountID)
			}
			rep.SignalSequence = sig.Sequence
		}
		rep.AccountPolicyGate = accountGateOfReceipt(d.ReceiptContext, reviewCheck, haltReview)
		if accountFailed(rep.AccountPolicyGate, nil) {
			return failEntry("the account policy decision of the receipt fails: %s", rep.AccountPolicyGate.Reason)
		}
		if problem := reviewRequiredHaltProblem(rep.PolicyGate, rep.AccountPolicyGate); problem != "" {
			return failEntry("the policy decision of the receipt fails: %s", problem)
		}
		if admitErr := admittedDecisionError(f.kind, "policy", rep.PolicyGate); admitErr != nil {
			return failEntry("%v", admitErr)
		}
		if rep.AccountPolicyGate != nil {
			if admitErr := admittedDecisionError(f.kind, "account policy", *rep.AccountPolicyGate); admitErr != nil {
				return failEntry("%v", admitErr)
			}
		}
		if c := d.ReceiptContext; c.RequestSignature != nil {
			rep.RequestSignature = checkRequestSignature(c.RequestSignature, c.Request, c.Job)
			if !rep.RequestSignature.Match {
				return failEntry("the request signature of the receipt fails: %s", rep.RequestSignature.Reason)
			}
		}
	}
	if leafErr != nil {
		return failEntry("%v", leafErr)
	}
	if !strings.EqualFold(a.LeafHashHex, want) {
		return failEntry("the receipt leaf rebuilt from the %s of this document is %s, not the anchored %s",
			bound, truncate(want, 16), truncate(a.LeafHashHex, 16))
	}
	if a.Backend != "rekor" {
		if required {
			return failEntry("this receipt seals anchor_required, but its receipt_anchor backend is %q, "+
				"not the public log", a.Backend)
		}
		if anchorExpected {
			return failEntry("this receipt is dated %s, at or after %s, when the Verdifax API began anchoring "+
				"receipts on the public log, but its receipt_anchor backend is %q: the anchor was altered, "+
				"or it came from a deployment that does not anchor receipts "+
				"(pass --self-hosted-receipt only if you know it did)",
				datedUTC(f.clock), receiptAnchorExpectedSince, a.Backend)
		}
		rep.AllPassed, rep.VerdictTier, rep.caught = true, "SELF_CONSISTENT_NOT_ANCHORED", catchReceiptEntry
		rep.Reason = fmt.Sprintf("receipt_anchor backend is %q: consistent, but not on a public log", a.Backend)
		return rep
	}
	// Error model of this binary: failures are the report itself.
	anchorErr := rekorAnchorVerifier(rekorverify.AnchorInput{
		LeafHashHex: a.LeafHashHex, EntryBody: a.EntryBody, LogIndex: a.LogIndex,
		TreeSize: a.TreeSize, RootHashHex: a.RootHashHex, InclusionPath: a.InclusionPath,
		Checkpoint: a.Checkpoint, LogID: a.LogID, LogEntryID: a.LogEntryID,
		IntegratedTime: a.IntegratedTime, SignedEntryTimestamp: a.SignedEntryTimestamp,
	})
	if anchorErr != nil {
		if stale, isStale := staleIndexReason(anchorErr, a.LogEntryID, a.LogIndex); isStale {
			rep.StaleEntryNumber = true
			return failEntry("the public-log entry of the receipt: %s", stale)
		}
		return failEntry("the public-log entry of the receipt does not verify: %v", anchorErr)
	}
	signer, signerErr := entrySignerOf(a.EntryBody)
	if signerErr != nil {
		return failSigner("the public-log entry of the receipt has no valid signer: %v", signerErr)
	}
	rep.SignerFP = signer
	key, pinned := pinnedEntrySigners[signer]
	if !pinned {
		return failSigner("the public-log entry of the receipt was logged by key %s, which is not a published "+
			"Verdifax log-signing key: anyone can add entries to the public log", truncate(signer, 16))
	}
	rep.SignerName = key.Name
	rep.AnchoredAt = utc(a.IntegratedTime)
	if !signerAcceptsAt(key, a.IntegratedTime) {
		return failSigner("the entry of the receipt was logged at %s, outside the period in which %s is accepted",
			rep.AnchoredAt, key.Name)
	}
	clock, clockErr := time.Parse(time.RFC3339Nano, f.clock)
	if clockErr != nil {
		return fail("the clock of the receipt, %q, is not an RFC 3339 time", safePrefix(f.clock))
	}
	gap := int64(float64(a.IntegratedTime) - float64(clock.UnixNano())/1e9)
	rep.GapSeconds = &gap
	rep.WindowSeconds = artifacts.ReceiptAnchoringWindowSeconds
	if float64(gap) < -anchoringClockSkew.Seconds() || gap > artifacts.ReceiptAnchoringWindowSeconds {
		return failSigner("the entry of the receipt was logged at %s, outside the %d-second window after the "+
			"clock of the receipt (%s): the entry was made later than the receipt claims",
			rep.AnchoredAt, artifacts.ReceiptAnchoringWindowSeconds, f.clock)
	}
	rep.Anchored, rep.AllPassed, rep.VerdictTier = true, true, "VERIFIED_ANCHORED"
	rep.RunIDBound = v2
	return rep
}

// issuedAtOrAfter reports whether a receipt clock is at or after the
// instant since; both are compared as parsed instants, not as text.
// Error model: an unparseable clock is returned to the caller, which
// reports it as a failure.
func issuedAtOrAfter(clock, sinceText string) (bool, error) {
	t, parseErr := time.Parse(time.RFC3339Nano, clock)
	if parseErr != nil {
		return false, parseErr
	}
	since, sinceErr := time.Parse(time.RFC3339Nano, sinceText)
	if sinceErr != nil {
		return false, sinceErr
	}
	return !t.Before(since), nil
}

// datedUTC returns a receipt clock as written and, when that text is
// not already the UTC form, the same instant in UTC, so a clock written
// with an offset does not read as contradicting a UTC cutover.
func datedUTC(clock string) string {
	t, parseErr := time.Parse(time.RFC3339Nano, clock)
	if parseErr != nil {
		return clock
	}
	utc := t.UTC().Format(time.RFC3339Nano)
	if utc == clock {
		return clock
	}
	return clock + " (" + utc + ")"
}

// anchorRequiredOf returns the sealed anchor_required of the document's
// one receipt (factsOf has already required exactly one).
func anchorRequiredOf(d *artifacts.ReceiptDocument) bool {
	switch {
	case d.DenyReceipt != nil:
		return d.DenyReceipt.AnchorRequired
	case d.CCVHaltReceipt != nil:
		return d.CCVHaltReceipt.AnchorRequired
	case d.MACCHaltReceipt != nil:
		return d.MACCHaltReceipt.AnchorRequired
	case d.AivpT4HaltReceipt != nil:
		return d.AivpT4HaltReceipt.AnchorRequired
	case d.AttestationGapReceipt != nil:
		return d.AttestationGapReceipt.AnchorRequired
	case d.FailureReceipt != nil:
		return d.FailureReceipt.AnchorRequired
	}
	return false
}

func receiptExitShouldFail(r *ReceiptReport, allowUnanchored bool) bool {
	switch r.VerdictTier {
	case "VERIFIED_ANCHORED":
		return false
	case "SELF_CONSISTENT_NOT_ANCHORED":
		return !allowUnanchored
	}
	return true
}

func printReceiptReport(r *ReceiptReport) {
	fmt.Println("Verdifax receipt verification")
	runNote := "from the document, not checked"
	if r.RunIDBound {
		runNote = "bound by the public-log entry"
	}
	fmt.Printf("  Receipt:          %s, envelope %s\n", r.ReceiptKind, r.EnvelopeID)
	fmt.Printf("  Run:              %d (%s)\n", r.RunID, runNote)
	fmt.Printf("  Receipt clock:    %s\n", r.ReceiptClock)
	if r.HashOK {
		fmt.Printf("  Receipt hash:     ✓ recomputes from the fields of the receipt itself (%s)\n", truncate(r.ReceiptHash, 16))
	}
	if len(r.Summary) > 0 {
		fmt.Println("  Receipt says (the values checked; any viewer must show the same):")
		for _, k := range sortedKeys(r.Summary) {
			fmt.Printf("    %-22s %s\n", k+":", orNone(r.Summary[k]))
		}
	}
	if r.Anchored {
		fmt.Printf("  Public-log entry: ✓ %s, verified offline\n", r.AnchorLogEntry)
		fmt.Printf("  Logged by:        %s (%s)\n", r.SignerName, truncate(r.SignerFP, 16))
		fmt.Printf("  Logged at:        %s, %ds after the clock of the receipt\n", r.AnchoredAt, *r.GapSeconds)
		fmt.Printf("  Anchoring window: %ds and met; a later re-log would fail\n", r.WindowSeconds)
		fmt.Printf("     View on https://search.sigstore.dev/?logIndex=%s\n", r.AnchorLogEntry)
	}
	if r.PolicyGate.Present || r.PolicyGate.DocumentChecked {
		printPolicyGate(r.PolicyGate)
	}
	if r.PolicyHistory != nil {
		printPolicyHistory(*r.PolicyHistory)
	}
	printAccount(r.AccountID, r.AccountPolicyGate, r.AccountPolicyHistory)
	printBlockedAttempt(r.BlockedAttemptHash)
	printDeclared(r.Declared)
	if r.ActivationHash != "" {
		fmt.Printf("  %-18s%s, the policy change this receipt seals as the one in force\n", "Rule in force:", truncate(r.ActivationHash, 16))
	}
	if r.ReviewSetupHalt != "" {
		fmt.Printf("  %-18s%s\n", "AI review setup:", r.ReviewSetupHalt)
	}
	printAIReview(r.AIReview)
	printSignOffs(r.SignOffs, r.SignOffHistory)
	printCopyStatement(r.CopyStatement)
	switch r.VerdictTier {
	case "VERIFIED_ANCHORED":
		fmt.Println("VERDICT: ✓ RECEIPT VERIFIED AND ANCHORED")
	case "SELF_CONSISTENT_NOT_ANCHORED":
		fmt.Println("VERDICT: ⚠ RECEIPT SELF-CONSISTENT ONLY, NOT ANCHORED.")
		fmt.Printf("  %s. Its hash recomputing shows only that its fields agree with each other.\n",
			strings.TrimSuffix(r.Reason, "."))
	default:
		fmt.Printf("  Receipt:          ✗ FAILED · %s\n", r.Reason)
		fmt.Println("VERDICT: ✗ FAILED, at least one check did not pass (the ✗ line above says which).")
	}
}

func emitReceiptJSON(r *ReceiptReport) {
	enc := json.NewEncoder(os.Stdout)
	enc.SetIndent("", "  ")
	_ = enc.Encode(r)
}

func sortedKeys(m map[string]string) []string {
	keys := make([]string, 0, len(m))
	for k := range m {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	return keys
}

// receiptEntryBinds reports whether the document's public-log anchor
// still binds the receipt as it stands: the anchor names the public
// log, its leaf is the one rebuilt from the receipt's kind, envelope,
// hash (and run number under v2), and the entry verifies. The receipt
// check stops at its first failure, so the tamper test asks this
// separately: a change that a consistency rule catches first is also
// caught by the entry when the entry no longer binds the rewritten
// receipt.
func receiptEntryBinds(d *artifacts.ReceiptDocument) bool {
	a := d.ReceiptAnchor
	if a == nil || a.Backend != "rekor" {
		return false
	}
	all, shapeErr := factsOf(d)
	if shapeErr != nil {
		return false
	}
	f := all[0]
	want := artifacts.ComputeReceiptLeafHash(f.kind, f.envelopeID, f.hash)
	if a.Kind == artifacts.ReceiptAnchorKindV2 {
		want = artifacts.ComputeReceiptLeafHashV2(f.kind, f.envelopeID, f.hash, d.RunID)
	}
	if a.Kind == artifacts.ReceiptAnchorKindV3 {
		if d.ReceiptContext == nil {
			return false
		}
		want = artifacts.ComputeReceiptLeafHashV3(f.kind, f.envelopeID, f.hash, d.RunID, d.ReceiptContext.Hash())
	}
	if a.ReceiptKind != f.kind || a.ReceiptHash != f.hash || !strings.EqualFold(a.LeafHashHex, want) {
		return false
	}
	return rekorAnchorVerifier(rekorverify.AnchorInput{
		LeafHashHex: a.LeafHashHex, EntryBody: a.EntryBody, LogIndex: a.LogIndex,
		TreeSize: a.TreeSize, RootHashHex: a.RootHashHex, InclusionPath: a.InclusionPath,
		Checkpoint: a.Checkpoint, LogID: a.LogID, LogEntryID: a.LogEntryID,
		IntegratedTime: a.IntegratedTime, SignedEntryTimestamp: a.SignedEntryTimestamp,
	}) == nil
}
