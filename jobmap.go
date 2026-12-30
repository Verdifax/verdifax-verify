package main

// Job map verification. A job is a set of sealed records that name each other
// by hash, so work can split into branches and join again. --job takes a
// folder, checks every record in full, then checks the map: every link lands
// on a record in the folder, no step is repeated, nothing is left hanging, and
// the job is closed by one final step that leads back to every record.
//
// A map shows the links and completeness of what was sent. It cannot show a
// step that was never sent, and a closed job shows the customer said it was
// finished, not that nothing else happened.
//
// Round 61: a step whose record was deleted is given as its tombstone, the
// sealed run deletion that names the job, the step, the record's hash and
// the step's own job links. It stands for that hash, so later steps' links
// still land, and its sealed links are checked as a present step's are, so a
// dropped branch is still caught. A tombstone written before links were
// sealed cannot vouch for them: a job that would need it to fails. A job with
// a deleted step is never COMPLETE: it reads COMPLETE_EXCEPT_DELETED, exit 3
// unless --allow-partial.
//
// Rounds 70 and 71: a refusal of the account's program check whose step was
// sent again is a blocked attempt of that step, listed beside the run that
// followed, and a folder that lacks a refusal one of its records names in
// blocked_attempt_hash fails (jobretry.go).

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// jobRecord is one file of the folder, reduced to what the map needs.
type jobRecord struct {
	File   string
	Hash   string
	Job    *artifacts.JobLink
	Signer string
	Reason string // why the record itself failed, if it did
	// SignOffRule, for a record that passes every check with its complete
	// record anchored, names the rule that requires a person's sign-off on
	// its result when none was shown: the step reads as a record alone
	// does, ANCHORED, SIGN-OFF NOT SHOWN, which is not a failure.
	SignOffRule string
	// Receipt is the kind of receipt this step is, empty for a record:
	// a refused or halted run's receipt is a step that closes nothing, and
	// a failure receipt is set apart from the job's steps.
	Receipt string
	// ProgramRefusal is the reason code of a run its program check refused
	// (round 70, N69), empty for any other step: its step may be sent again.
	ProgramRefusal string
	// Tombstone, for a file that is a deleted step's tombstone (round 61),
	// is the sealed deletion that stands for the step's record.
	Tombstone *artifacts.RunDeletion
}

// DeletedStep is a step of the job whose record was deleted, shown by its
// sealed tombstone (round 61).
type DeletedStep struct {
	Step       string `json:"step"`
	RunID      int64  `json:"run_id"`
	RecordHash string `json:"record_hash"`
	DeletedBy  string `json:"deleted_by"`
	// TombstoneSequence is the tombstone's event in the account's feed.
	TombstoneSequence int64  `json:"tombstone_sequence"`
	Account           string `json:"account"`
	File              string `json:"file"`
	// LinksSealed says the tombstone seals the step's own job links, so the
	// job is checked through it as through the record; a tombstone written
	// before the server release that came with v0.34.0 carries none.
	LinksSealed bool `json:"links_sealed"`
}

// ExternalLink reports a link to a record from another account.
type ExternalLink struct {
	Step     string `json:"step"`
	Record   string `json:"record"`
	Supplied bool   `json:"supplied"`
}

// JobReport is the --job verdict.
type JobReport struct {
	Tool        string         `json:"tool"`
	ToolVersion string         `json:"tool_version"`
	JobID       string         `json:"job_id"`
	Records     int            `json:"records"`
	Verdict     string         `json:"verdict"` // COMPLETE, COMPLETE_EXCEPT_DELETED, OPEN, SIGNOFF_NOT_SHOWN or FAILED
	Problems    []string       `json:"problems,omitempty"`
	Signers     []string       `json:"signers,omitempty"`
	External    []ExternalLink `json:"external,omitempty"`
	// Deleted lists the job's steps whose records were deleted, each shown
	// by its tombstone (round 61). A job with one is never COMPLETE.
	Deleted []DeletedStep `json:"deleted_steps,omitempty"`
	// Blocked lists the refusals of the program check whose step was sent
	// again (round 70, N69). Each is verified, and none closes the job.
	Blocked []BlockedAttempt `json:"blocked_attempts,omitempty"`
	// SignOffNotShown lists the steps that pass every check, each with its
	// complete record anchored, whose rule requires a person's sign-off
	// when none was shown. With no problem in the job, the verdict is then
	// SIGNOFF_NOT_SHOWN (exit 4), as a record alone reads ANCHORED,
	// SIGN-OFF NOT SHOWN, and MapVerdict says what the map alone shows.
	SignOffNotShown []SignOffNotShownStep `json:"signoff_not_shown_steps,omitempty"`
	MapVerdict      string                `json:"map_verdict,omitempty"`
}

// SignOffNotShownStep is a step whose required sign-off was not shown.
type SignOffNotShownStep struct {
	Step string `json:"step"`
	File string `json:"file"`
	Rule string `json:"rule"`
}

// jobOptions carries the record-level choices into each record's check.
type jobOptions struct {
	allowUnanchored bool
	selfHosted      bool
	signerKey       string
	// traceDir, from --aivp-traces, holds the trace of every step whose AI
	// review ran, as <step>.txt beside the step's <step>.json.
	traceDir string
	// tombstoneV2Since is the cutover after which a job-step tombstone
	// must be v2 (runDeletionV2Since; 0 for none).
	tombstoneV2Since int64
	// signOffHistory, from --signoff-history, is the account's whole chain
	// of sign-offs, read once; each step whose rule requires a sign-off is
	// checked against the sign-offs on its own result it holds.
	signOffHistory *SignOffCheck
}

// jobStepTrace re-checks a step's AI review against its trace file when
// --aivp-traces is given: a step that seals a review must have its trace,
// and the trace must re-check. It returns "" when the step passes.
func jobStepTrace(file string, c *AIReviewCheck, opts jobOptions) string {
	if opts.traceDir == "" || c == nil {
		return ""
	}
	path := filepath.Join(opts.traceDir, strings.TrimSuffix(file, ".json")+".txt")
	if _, statErr := os.Stat(path); statErr != nil {
		return "the step's AI review sealed a trace, and --aivp-traces holds no " + filepath.Base(path)
	}
	if checked := applyAIReviewTrace(c, path); !checked.TraceMatch {
		return checked.Reason
	}
	return ""
}

func recordFromBundle(file string, data []byte, opts jobOptions) jobRecord {
	rec := jobRecord{File: file}
	bundle, decodeErr := decodeBundle(data)
	if decodeErr != nil {
		rec.Reason = decodeErr.Error()
		return rec
	}
	report := verify(bundle)
	if opts.signerKey != "" {
		applySignerKey(report, opts.signerKey)
	}
	// A step whose rule requires a person's sign-off is held to it as a
	// record checked alone is. With --signoff-history the step is given
	// the sign-offs on its own result the account's history holds;
	// without it, no sign-offs are given, and a step that passes every
	// other check with its complete record anchored reads as a record
	// alone does: its sign-off is not shown, which is not a failure.
	passedBeforeSignOff := report.AllPassed
	if opts.signOffHistory != nil && signOffRequirement(report, bundle) != nil {
		applyJobSignOffs(report, bundle, opts.signOffHistory)
	}
	applySignOffFlags(report, bundle, "", "", "")
	notShown := finishSignOffNotShown(report, false)
	rec.Hash, rec.Job, rec.Signer = bundle.ManifestHash, bundle.Nrep.Job, report.RequestSignature.PublicKey
	switch {
	case notShown:
		rec.SignOffRule = report.SignOffRequirement.Rule
	case exitShouldFail(report, false, opts.allowUnanchored):
		rec.Reason = "the record fails verification"
		if c := report.RequestSignature; c.Performed && !c.Match {
			rec.Reason = c.Reason
		}
		if c := report.AIReview; aiReviewFailed(c) {
			rec.Reason = c.Reason
		}
		if c := report.SignOffRequirement; c != nil && !c.OK && passedBeforeSignOff {
			rec.Reason = c.Reason
		}
	}
	if rec.Reason == "" {
		rec.Reason = jobStepTrace(file, report.AIReview, opts)
	}
	return rec
}

func recordFromReceipt(file string, data []byte, opts jobOptions) jobRecord {
	rec := jobRecord{File: file}
	doc, decodeErr := artifacts.DecodeReceiptStrict(data)
	if decodeErr != nil {
		rec.Reason = decodeErr.Error()
		return rec
	}
	report := verifyReceiptDocumentWith(doc, receiptOptions{selfHosted: opts.selfHosted})
	if opts.signerKey != "" {
		applyReceiptSignerKey(report, opts.signerKey)
	}
	if facts, factsErr := factsOf(doc); factsErr == nil && len(facts) == 1 {
		rec.Hash, rec.Receipt = facts[0].hash, facts[0].kind
	}
	if doc.ReceiptContext != nil {
		rec.Job = doc.ReceiptContext.Job
	}
	if artifacts.IsProgramRefusal(doc.DenyReceipt, doc.ReceiptContext) {
		rec.ProgramRefusal = doc.DenyReceipt.DecisionReasonCode
	}
	rec.Signer = report.RequestSignature.PublicKey
	if receiptExitShouldFail(report, opts.allowUnanchored) {
		rec.Reason = "the receipt fails verification"
		if report.Reason != "" {
			rec.Reason = report.Reason
		}
	}
	if rec.Reason == "" {
		rec.Reason = jobStepTrace(file, report.AIReview, opts)
	}
	return rec
}

var reflectRunDeletion = reflect.TypeOf(artifacts.RunDeletion{})

// isRunDeletion reports a file whose format names a run deletion: a deleted
// step's tombstone, as the account feed's run.deleted event carries it or as
// an export writes it beside the job's records.
func isRunDeletion(data []byte) bool {
	var head struct {
		Format string `json:"format"`
	}
	return json.Unmarshal(data, &head) == nil && artifacts.IsRunDeletionFormat(head.Format)
}

// recordFromTombstone reads a deleted step's tombstone: it must verify on its
// own (its shape, hash, owner signature and public-log entry) and name its
// job and step, and it stands for the record hash it seals.
func recordFromTombstone(file string, data []byte) jobRecord {
	rec := jobRecord{File: file}
	if strictErr := artifacts.CheckStrict(data, reflectRunDeletion); strictErr != nil {
		rec.Reason = "the tombstone is not plain JSON: " + strictErr.Error()
		return rec
	}
	var d artifacts.RunDeletion
	if err := json.Unmarshal(data, &d); err != nil {
		rec.Reason = "the tombstone could not be read: " + err.Error()
		return rec
	}
	if err := checkSealedEntry(d.Validate(), d.ComputeHash(), d.DeletionHash, d.ChangedAt, "changed_at",
		d.Anchor, artifacts.RunDeletionKind, d.LeafHash()); err != nil {
		rec.Reason = "the tombstone does not verify: " + err.Error()
		if errors.Is(err, errNoLogEntry) {
			rec.Reason += "; check it in the account's feed, where a later event's entry commits it"
		}
		return rec
	}
	if d.JobID == "" {
		rec.Reason = "the tombstone names no job step, so it stands for no step of this job"
		return rec
	}
	rec.Hash, rec.Tombstone = d.RecordHash, &d
	return rec
}

// tombstoneCloses reports a deleted step that closed its job. A v2 tombstone
// says how the run ended, so only a completed run's record closes it, as a
// live step's record does; a deleted refused or halted run is a step that
// closes nothing, even when its links are marked final. A v1 tombstone does
// not say, so its final flag is read as before and old jobs keep their
// verdicts.
func tombstoneCloses(d *artifacts.RunDeletion) bool {
	if d.JobLinks == nil || !d.JobLinks.Final {
		return false
	}
	return d.Ends() == "" || d.Ends() == artifacts.RunEndsRecord
}

// runDeletionV2Since is the cutover of the tombstone that says how a deleted
// run ended (verdifax.run-deletion.v2), in Unix seconds: from then on the
// Verdifax API writes v2 for every deleted job step. A v1 job-step tombstone
// written at or after it (by its changed_at, or by its public-log entry's
// integration time) cannot say how the run ended, and the old reading of
// its final flag would let a refused or failed run close the job, so the
// job fails unless --self-hosted-receipt says it came from a deployment that
// writes only v1. 0 would mean no cutover, as in v0.46.0. Since v0.46.1 it
// is 2026-12-08T16:40:00Z: the server that writes v2 was serving by
// 16:32:59Z (its deploy check), and the margin covers a public-log entry
// of a v1 tombstone the earlier server wrote just before it stopped. A v1
// tombstone from before it keeps today's handling.
const runDeletionV2Since int64 = 1796748000 // 2026-12-08T16:40:00Z

// tombstoneCutoverProblem reports a v1 job-step tombstone written at or
// after the cutover since (Unix seconds, 0 for none), unless selfHosted.
func tombstoneCutoverProblem(d *artifacts.RunDeletion, since int64, selfHosted bool) string {
	if since == 0 || selfHosted || d.Format != artifacts.RunDeletionFormat || d.JobID == "" {
		return ""
	}
	cutover := time.Unix(since, 0).UTC()
	changed, clockErr := time.Parse(time.RFC3339Nano, d.ChangedAt)
	if clockErr != nil {
		return fmt.Sprintf("the tombstone of deleted step %q has a changed_at that is not an RFC 3339 time", d.StepID)
	}
	logged := d.Anchor != nil && d.Anchor.IntegratedTime >= since
	if changed.Before(cutover) && !logged {
		return ""
	}
	return fmt.Sprintf("the tombstone of deleted step %q is %s and was written at or after %s, by its changed_at or its public-log entry, "+
		"since when the Verdifax API writes %s for every deleted job step, saying how the run ended; this one does not say, so it was "+
		"rewritten or came from a deployment that writes only %s (pass --self-hosted-receipt only if you know it did)",
		d.StepID, artifacts.RunDeletionFormat, cutover.Format(time.RFC3339), artifacts.RunDeletionFormatV2, artifacts.RunDeletionFormat)
}

// loadJobRecords reads every .json file of the folder, sorted by name.
func loadJobRecords(dir string, opts jobOptions) ([]jobRecord, error) {
	paths, globErr := filepath.Glob(filepath.Join(dir, "*.json"))
	if globErr != nil {
		return nil, globErr
	}
	if len(paths) == 0 {
		return nil, fmt.Errorf("no .json records in %s", dir)
	}
	sort.Strings(paths)
	records := make([]jobRecord, 0, len(paths))
	for _, path := range paths {
		data, readErr := os.ReadFile(path)
		if readErr != nil {
			return nil, readErr
		}
		if isRunDeletion(data) {
			rec := recordFromTombstone(filepath.Base(path), data)
			if rec.Tombstone != nil {
				if problem := tombstoneCutoverProblem(rec.Tombstone, opts.tombstoneV2Since, opts.selfHosted); problem != "" {
					rec.Reason, rec.Tombstone = problem, nil
				}
			}
			records = append(records, rec)
		} else if isReceiptDocument(data) {
			records = append(records, recordFromReceipt(filepath.Base(path), data, opts))
		} else {
			records = append(records, recordFromBundle(filepath.Base(path), data, opts))
		}
	}
	return records, nil
}

// mainJobID picks the job being checked. Records from other jobs are allowed
// only as the targets of an external link.
func mainJobID(records []jobRecord) string {
	external := map[string]bool{}
	for _, r := range records {
		if r.Job != nil {
			for _, hash := range r.Job.ExternalPrevious {
				external[hash] = true
			}
		}
	}
	for _, r := range records {
		if r.Job != nil && !external[r.Hash] {
			return r.Job.JobID
		}
	}
	return ""
}

type jobIndex struct {
	byHash   map[string]jobRecord
	byStep   map[string]string
	followed map[string]bool
	final    []string
	// deleted holds the tombstones of the job's deleted steps, by the
	// record hash each stands for.
	deleted map[string]jobRecord
}

// indexJob checks each record's own place in the job.
func indexJob(records []jobRecord, jobID string, external map[string]bool, add func(string, ...any)) jobIndex {
	idx := jobIndex{byHash: map[string]jobRecord{}, byStep: map[string]string{}, followed: map[string]bool{}, deleted: map[string]jobRecord{}}
	for _, r := range records {
		if r.Tombstone != nil {
			d := r.Tombstone
			switch {
			case d.JobID != jobID:
				add("%s: the tombstone is of job %q, not %q", r.File, d.JobID, jobID)
			case d.Ends() == artifacts.RunEndsFailed:
				// A v2 tombstone of a run that ended in a failure receipt
				// is set apart as the live failure receipt is: the run gave
				// its step back for a retry, so the step counts once, by
				// the record of its later run.
			case idx.byStep[d.StepID] != "":
				add("step %q appears twice: %s and %s", d.StepID, idx.byStep[d.StepID], r.File)
			case idx.byHash[r.Hash].File != "":
				add("step %q is both here (%s) and deleted (%s)", idx.byHash[r.Hash].Job.StepID, idx.byHash[r.Hash].File, r.File)
			default:
				idx.byStep[d.StepID], idx.deleted[r.Hash] = r.File, r
				if tombstoneCloses(d) {
					idx.final = append(idx.final, r.File)
				}
			}
			continue
		}
		switch {
		case r.Reason != "":
			add("%s: %s", r.File, r.Reason)
		case r.Job == nil:
			add("%s: the record carries no job", r.File)
		case r.Job.JobID != jobID:
			if !external[r.Hash] {
				add("%s: the record belongs to job %q, not %q", r.File, r.Job.JobID, jobID)
			}
			continue
		}
		if r.Job == nil || r.Job.JobID != jobID {
			continue
		}
		if r.Receipt == "failure_receipt" {
			// A run that failed gave its step back for a retry, so its
			// failure receipt is set apart from the job's steps: the step
			// counts once, by the record of its later run.
			continue
		}
		if validErr := r.Job.Validate(); validErr != nil {
			add("%s: %v", r.File, validErr)
		}
		if other, seen := idx.byStep[r.Job.StepID]; seen {
			add("step %q appears twice: %s and %s", r.Job.StepID, other, r.File)
		}
		if other, seen := idx.byHash[r.Hash]; seen {
			add("one record appears twice: %s and %s", other.File, r.File)
		}
		if tomb, deleted := idx.deleted[r.Hash]; deleted {
			add("step %q is both here (%s) and deleted (%s)", r.Job.StepID, r.File, tomb.File)
		}
		idx.byStep[r.Job.StepID] = r.File
		idx.byHash[r.Hash] = r
		// Only a record closes the job. The receipt of a refused or halted
		// run is a step, but it closes nothing, even when its block is
		// marked final.
		if r.Job.Final && r.Receipt == "" {
			idx.final = append(idx.final, r.File)
		}
	}
	return idx
}

// checkJobMap applies the map rules to verified records.
func checkJobMap(records []jobRecord) JobReport {
	report := JobReport{Tool: "verdifax-verify", ToolVersion: toolVersion(), Records: len(records), JobID: mainJobID(records)}
	add := func(format string, args ...any) {
		report.Problems = append(report.Problems, fmt.Sprintf(format, args...))
	}
	supplied, external := map[string]bool{}, map[string]bool{}
	for _, r := range records {
		supplied[r.Hash] = r.Reason == "" && r.Tombstone == nil
		if r.Job != nil {
			for _, hash := range r.Job.ExternalPrevious {
				external[hash] = true
			}
		}
		if r.Tombstone != nil && r.Tombstone.JobLinks != nil {
			for _, hash := range r.Tombstone.JobLinks.ExternalPrevious {
				external[hash] = true
			}
		}
	}
	steps, aside := setAsideBlocked(records, report.JobID)
	checkNamedAttempts(records, report.JobID, add)
	idx := indexJob(steps, report.JobID, external, add)
	signers := map[string]bool{}
	attempts := map[string]bool{}
	for _, r := range aside {
		attempts[r.Hash] = true
	}
	for _, r := range aside {
		_, stepID, previous := placeOf(r)
		for _, hash := range previous {
			_, found := idx.byHash[hash]
			_, deleted := idx.deleted[hash]
			if !found && !deleted && !attempts[hash] {
				add("blocked attempt of step %q follows a record that is not here (%s): a step is missing or was swapped", stepID, truncate(hash, 16))
			}
		}
		if r.Tombstone != nil {
			if r.Tombstone.JobLinks != nil {
				for _, hash := range r.Tombstone.JobLinks.ExternalPrevious {
					report.External = append(report.External, ExternalLink{Step: stepID, Record: hash, Supplied: supplied[hash]})
				}
			}
			continue
		}
		if validErr := r.Job.Validate(); validErr != nil {
			add("%s: %v", r.File, validErr)
		}
		if r.Signer != "" {
			signers[r.Signer] = true
		}
		for _, hash := range r.Job.ExternalPrevious {
			report.External = append(report.External, ExternalLink{Step: stepID, Record: hash, Supplied: supplied[hash]})
		}
		report.Blocked = append(report.Blocked, BlockedAttempt{Step: stepID, File: r.File, RecordHash: r.Hash, ReasonCode: r.ProgramRefusal})
	}
	for _, r := range idx.byHash {
		if r.Signer != "" {
			signers[r.Signer] = true
		}
		for _, hash := range r.Job.PreviousRecordHashes {
			idx.followed[hash] = true
			_, found := idx.byHash[hash]
			_, deleted := idx.deleted[hash]
			if !found && !deleted && !attempts[hash] {
				add("step %q follows a record that is not here (%s): a step is missing or was swapped", r.Job.StepID, truncate(hash, 16))
			}
		}
		for _, hash := range r.Job.ExternalPrevious {
			report.External = append(report.External, ExternalLink{Step: r.Job.StepID, Record: hash, Supplied: supplied[hash]})
		}
	}
	// Round 61: a deleted step's tombstone seals the step's own links, so
	// they are checked as a present step's are: each must land on a record
	// or a tombstone here, or be an external link.
	var unlinked []string
	for _, r := range idx.deleted {
		d := r.Tombstone
		if d.JobLinks == nil {
			unlinked = append(unlinked, d.StepID)
			continue
		}
		for _, hash := range d.JobLinks.PreviousRecordHashes {
			idx.followed[hash] = true
			_, found := idx.byHash[hash]
			_, deleted := idx.deleted[hash]
			if !found && !deleted && !attempts[hash] {
				add("deleted step %q follows a record that is not here (%s), by the sealed links of its tombstone: a step is missing or was swapped", d.StepID, truncate(hash, 16))
			}
		}
		for _, hash := range d.JobLinks.ExternalPrevious {
			report.External = append(report.External, ExternalLink{Step: d.StepID, Record: hash, Supplied: supplied[hash]})
		}
	}
	followThroughBlocked(aside, idx.followed)
	sort.Strings(unlinked)
	if len(idx.final) > 1 {
		add("more than one step closes this job: %s", strings.Join(idx.final, ", "))
	}
	if len(idx.final) == 1 {
		for hash, r := range idx.byHash {
			// The step that closes the job needs no step after it; a
			// refused or halted final step closed nothing, so it does.
			if (r.Job.Final && r.Receipt == "") || idx.followed[hash] {
				continue
			}
			if len(unlinked) > 0 {
				// The step after this one may be a deleted step whose
				// tombstone carries no links: it cannot vouch for this one.
				add("step %q has no step after it, unless deleted step %s followed it; that tombstone predates sealed job links (written before the server release that came with v0.34.0), so it cannot show the link, and a branch may have been dropped",
					r.Job.StepID, strings.Join(quoteAll(unlinked), " or "))
				continue
			}
			add("step %q has no step after it, so a branch was dropped", r.Job.StepID)
		}
		for hash, r := range idx.deleted {
			if !tombstoneCloses(r.Tombstone) && !idx.followed[hash] {
				add("deleted step %q has no step after it, so a branch was dropped", r.Tombstone.StepID)
			}
		}
	}
	deletedSteps := make([]jobRecord, 0, len(idx.deleted))
	for _, r := range idx.deleted {
		deletedSteps = append(deletedSteps, r)
	}
	for _, r := range aside {
		if r.Tombstone != nil {
			deletedSteps = append(deletedSteps, r)
		}
	}
	for _, r := range deletedSteps {
		d := r.Tombstone
		report.Deleted = append(report.Deleted, DeletedStep{Step: d.StepID, RunID: d.RunID, RecordHash: d.RecordHash, DeletedBy: d.DecidedBy,
			TombstoneSequence: d.Signal.Sequence, Account: d.Signal.Account, File: r.File, LinksSealed: d.JobLinks != nil})
	}
	sort.Slice(report.Deleted, func(i, j int) bool {
		a, b := report.Deleted[i], report.Deleted[j]
		return a.Step < b.Step || (a.Step == b.Step && a.TombstoneSequence < b.TombstoneSequence)
	})
	sort.Slice(report.Blocked, func(i, j int) bool {
		a, b := report.Blocked[i], report.Blocked[j]
		return a.Step < b.Step || (a.Step == b.Step && a.File < b.File)
	})
	for signer := range signers {
		report.Signers = append(report.Signers, signer)
	}
	sort.Strings(report.Signers)
	sort.Strings(report.Problems)
	sort.Slice(report.External, func(i, j int) bool { return report.External[i].Step < report.External[j].Step })
	switch {
	case len(report.Problems) > 0:
		report.Verdict = "FAILED"
	case len(idx.final) == 1 && len(report.Deleted) > 0:
		// Round 61: a deleted step is shown by its tombstone, not its
		// record, so the job is complete except for it, never complete.
		report.Verdict = "COMPLETE_EXCEPT_DELETED"
	case len(idx.final) == 1:
		report.Verdict = "COMPLETE"
	default:
		report.Verdict = "OPEN"
	}
	// A failure anywhere takes precedence. Otherwise a step whose required
	// sign-off was not shown makes the job read as such a record alone
	// does, in the order a record's exit codes apply: sign-off not shown
	// (4) before partial (3).
	for _, r := range records {
		if r.SignOffRule != "" && r.Reason == "" && r.Job != nil {
			report.SignOffNotShown = append(report.SignOffNotShown, SignOffNotShownStep{Step: r.Job.StepID, File: r.File, Rule: r.SignOffRule})
		}
	}
	sort.Slice(report.SignOffNotShown, func(i, j int) bool { return report.SignOffNotShown[i].Step < report.SignOffNotShown[j].Step })
	if report.Verdict != "FAILED" && len(report.SignOffNotShown) > 0 {
		report.MapVerdict, report.Verdict = report.Verdict, "SIGNOFF_NOT_SHOWN"
	}
	return report
}

func printJobReport(r JobReport) {
	fmt.Printf("verdifax-verify %s: job %q, %d records\n", r.ToolVersion, r.JobID, r.Records)
	for _, problem := range r.Problems {
		fmt.Println("  ✗", problem)
	}
	for _, link := range r.External {
		state := "NOT SUPPLIED: this link is the customer's statement"
		if link.Supplied {
			state = "supplied and verified"
		}
		fmt.Printf("  External link from step %q to %s: %s\n", link.Step, truncate(link.Record, 16), state)
	}
	for _, signer := range r.Signers {
		fmt.Println("  Signed by:", signer)
	}
	for _, b := range r.Blocked {
		fmt.Printf("  Blocked attempt of step %q: %s, refused by the program check (%s); the step was sent again\n", b.Step, b.File, b.ReasonCode)
	}
	var deleted []string
	for _, d := range r.Deleted {
		links := "its links checked through the tombstone"
		if !d.LinksSealed {
			links = "its tombstone predates sealed job links"
		}
		fmt.Printf("  Deleted step %q: run %d, record %s, deleted by %s, tombstone at event %d of %s, %s\n", d.Step, d.RunID, truncate(d.RecordHash, 16),
			deciderName(d.DeletedBy), d.TombstoneSequence, d.Account, links)
		deleted = append(deleted, strconv.Quote(d.Step))
	}
	switch r.Verdict {
	case "COMPLETE":
		fmt.Println("VERDICT: ✓ COMPLETE, every record verifies, every link lands on a record here, and one final step leads back to every branch.")
	case "COMPLETE_EXCEPT_DELETED":
		fmt.Printf("VERDICT: ◐ COMPLETE EXCEPT THE DELETED STEPS %s: every record here verifies, every link lands on a record here or on the tombstone of a deleted step, and one final step leads back to every branch. A deleted step is shown by its sealed tombstone, not its record.\n",
			strings.Join(deleted, ", "))
	case "OPEN":
		fmt.Println("VERDICT: OPEN, every record and link verifies, but no final step closes this job, so nothing shows whether more steps were cut off.")
	case "SIGNOFF_NOT_SHOWN":
		var steps []string
		for _, n := range r.SignOffNotShown {
			fmt.Printf("  ⚠ Step %q (%s): ANCHORED, SIGN-OFF NOT SHOWN, rule %q requires a sign-off by a person and no sign-offs were given\n", n.Step, n.File, n.Rule)
			steps = append(steps, strconv.Quote(n.Step))
		}
		fmt.Printf("VERDICT: ⚠ SIGN-OFF NOT SHOWN for %s: every record here verifies and each of these steps has its complete record anchored, but its rule requires a sign-off by a person and no sign-offs were given. Exit code 4.\n",
			strings.Join(steps, ", "))
		fmt.Printf("         The map alone reads %s. Give the sign-off history of the account with --job and --signoff-history, or check each step alone with --signoff and --signoff-history, to show whether an approval is in force.\n",
			mapVerdictWords(r.MapVerdict))
	default:
		fmt.Println("VERDICT: ✗ FAILED, this set of records is not a sound job.")
	}
	fmt.Println("         A job map covers what was sent. It cannot show a step that was never sent.")
}

// mapVerdictWords names a map verdict as the job report prints it.
func mapVerdictWords(verdict string) string {
	switch verdict {
	case "COMPLETE":
		return "COMPLETE"
	case "COMPLETE_EXCEPT_DELETED":
		return "COMPLETE EXCEPT THE DELETED STEPS"
	}
	return "OPEN, with no final step closing the job"
}

// runJobCheck is the --job mode. It returns the process exit code: 0 complete,
// 1 failed, 2 unreadable, 3 open or complete except deleted steps unless
// --allow-partial was passed, 4 a step whose required sign-off was not
// shown, when nothing failed.
func runJobCheck(dir string, opts jobOptions, asJSON, allowOpen bool) int {
	records, loadErr := loadJobRecords(dir, opts)
	if loadErr != nil {
		fmt.Fprintln(os.Stderr, "verdifax-verify:", loadErr)
		return 2
	}
	report := checkJobMap(records)
	if h := opts.signOffHistory; h != nil && !h.OK {
		// A history given that does not verify fails the job, as it fails
		// a record checked alone, whether or not a step needed it.
		report.Problems = append(report.Problems, "the sign-off history given does not verify: "+h.Reason)
		report.MapVerdict, report.SignOffNotShown, report.Verdict = "", nil, "FAILED"
	}
	if asJSON {
		if encodeErr := json.NewEncoder(os.Stdout).Encode(report); encodeErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify:", encodeErr)
			return 2
		}
	} else {
		printJobReport(report)
	}
	switch report.Verdict {
	case "COMPLETE":
		return 0
	case "SIGNOFF_NOT_SHOWN":
		return exitSignOffNotShown
	case "OPEN", "COMPLETE_EXCEPT_DELETED":
		if allowOpen {
			return 0
		}
		return exitPartialCoverage
	}
	return 1
}

// quoteAll quotes each name for a message.
func quoteAll(names []string) []string {
	out := make([]string, len(names))
	for i, n := range names {
		out[i] = strconv.Quote(n)
	}
	return out
}

var errJobFlags = errors.New("--job takes only --json, --allow-partial, --allow-unanchored, --self-hosted-receipt, --signer-key, --aivp-traces, --signoff-history and --signoff-head-max-age")
