package main

import (
	"fmt"
	"sort"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// Blocked attempts (round 70, N69). A run its program check refused is a step
// of its job, sealed as a refusal, and while no step of another name follows
// it the same step may be sent again. A job folder then holds the refusal and
// the later run under one step name. The refusal is listed as a blocked
// attempt of that step beside the run, and never counts as a repeated step.
// What it had followed still has to be followed: by the later run, or through
// the refusal when the later run follows that. So a retry cannot hide a
// dropped branch. The server holds the same rule when it admits a step.
//
// Round 71, N77. A later attempt need not name the refusal as a previous
// record, so a refusal the later run did not follow could be left out of the
// folder and the job still read complete. Since the server release that came
// with v0.53.0, the server states the refusal itself: the job block of a step
// sent again seals the refusal's hash as blocked_attempt_hash, and a deleted
// step's tombstone keeps it. Each refusal names the one before it the same
// way. A folder that lacks a refusal one of its records names is not the
// whole job, and fails. A record sealed before that release names none and
// reads as it did.

// BlockedAttempt is a program refusal whose step was sent again.
type BlockedAttempt struct {
	Step       string `json:"step"`
	File       string `json:"file"`
	RecordHash string `json:"record_hash"`
	ReasonCode string `json:"reason_code"`
}

// placeOf is a record's job, step and previous links, from its own job block
// or its tombstone.
func placeOf(r jobRecord) (jobID, stepID string, previous []string) {
	switch {
	case r.Tombstone != nil:
		if r.Tombstone.JobLinks != nil {
			previous = r.Tombstone.JobLinks.PreviousRecordHashes
		}
		return r.Tombstone.JobID, r.Tombstone.StepID, previous
	case r.Job != nil:
		return r.Job.JobID, r.Job.StepID, r.Job.PreviousRecordHashes
	}
	return "", "", nil
}

// mayBeSentAgain reports a step whose name may appear again: a verified
// program refusal, or the tombstone of a deleted run that ended in a refusal
// or halt. A tombstone does not say which, so the step stays listed as
// deleted and the job is never complete because of it.
func mayBeSentAgain(r jobRecord) bool {
	if r.Tombstone != nil {
		return r.Tombstone.Ends() == artifacts.RunEndsStopped
	}
	return r.Reason == "" && r.Job != nil && r.ProgramRefusal != ""
}

// setAsideBlocked takes out of the records every refusal whose step was sent
// again, and returns both. A refusal a step of another name follows stays: it
// is part of the job's path, so a second step of its name is a repeated one.
// When a step has only refusals, the one no other of them follows stays.
func setAsideBlocked(records []jobRecord, jobID string) (kept, aside []jobRecord) {
	steps := map[string][]int{}
	followedBy := map[string]map[string]bool{}
	seen := map[string]bool{}
	for i, r := range records {
		job, step, previous := placeOf(r)
		if job != jobID || r.Receipt == "failure_receipt" || (r.Tombstone != nil && r.Tombstone.Ends() == artifacts.RunEndsFailed) {
			continue
		}
		steps[step] = append(steps[step], i)
		for _, hash := range previous {
			if followedBy[hash] == nil {
				followedBy[hash] = map[string]bool{}
			}
			followedBy[hash][step] = true
		}
	}
	out := map[int]bool{}
	for step, at := range steps {
		if len(at) < 2 {
			continue
		}
		var open []int
		for _, i := range at {
			r := records[i]
			others := len(followedBy[r.Hash])
			if followedBy[r.Hash][step] {
				others--
			}
			if mayBeSentAgain(r) && others == 0 && !seen[r.Hash] {
				open = append(open, i)
			}
			// A second copy of one file is never set aside, so it is
			// still reported.
			seen[r.Hash] = true
		}
		if len(open) == len(at) {
			sort.SliceStable(open, func(a, b int) bool {
				return followedBy[records[open[a]].Hash][step] && !followedBy[records[open[b]].Hash][step]
			})
			open = open[:len(open)-1]
		}
		for _, i := range open {
			out[i] = true
		}
	}
	for i, r := range records {
		if out[i] {
			aside = append(aside, r)
		} else {
			kept = append(kept, r)
		}
	}
	return kept, aside
}

// followThroughBlocked counts what a blocked attempt followed as followed
// when the attempt itself is, and so on through every attempt of the step.
func followThroughBlocked(aside []jobRecord, followed map[string]bool) {
	done := make([]bool, len(aside))
	for again := true; again; {
		again = false
		for i, r := range aside {
			if done[i] || !followed[r.Hash] {
				continue
			}
			_, _, previous := placeOf(r)
			for _, hash := range previous {
				followed[hash] = true
			}
			done[i], again = true, true
		}
	}
}

// blockedAttemptOf is the refusal a record's step was sent again after, as
// its job block or its tombstone seals it, or "" when it names none.
func blockedAttemptOf(r jobRecord) string {
	switch {
	case r.Tombstone != nil:
		if r.Tombstone.JobLinks != nil {
			return r.Tombstone.JobLinks.BlockedAttemptHash
		}
	case r.Job != nil:
		return r.Job.BlockedAttemptHash
	}
	return ""
}

// checkNamedAttempts holds the folder to every refusal one of its verified
// records names: the refusal must be here, verified (or shown by its
// tombstone), and be a program refusal of the same job and step.
func checkNamedAttempts(records []jobRecord, jobID string, add func(string, ...any)) {
	byHash := map[string]jobRecord{}
	for _, r := range records {
		if r.Hash == "" {
			continue
		}
		// A copy that verifies wins over one that does not.
		if held, seen := byHash[r.Hash]; !seen || (held.Reason != "" && r.Reason == "") {
			byHash[r.Hash] = r
		}
	}
	for _, r := range records {
		named := blockedAttemptOf(r)
		job, step, _ := placeOf(r)
		if named == "" || r.Reason != "" || job != jobID {
			continue
		}
		what := "step"
		if r.Tombstone != nil {
			what = "deleted step"
		}
		attempt, here := byHash[named]
		if !here {
			add("%s %q (%s) was sent again after a refusal of the program check that is not here (%s): a blocked attempt was left out of this job",
				what, step, r.File, truncate(named, 16))
			continue
		}
		attemptJob, attemptStep, _ := placeOf(attempt)
		if !mayBeSentAgain(attempt) || attemptJob != jobID || attemptStep != step {
			add("%s %q (%s) names %s as the refusal it was sent again after, and that file is not a verified program refusal of this step",
				what, step, r.File, attempt.File)
		}
	}
}

// printBlockedAttempt tells the reader of one record or receipt that its job
// step was sent again after a refusal, which the record alone cannot show.
func printBlockedAttempt(hash string) {
	if hash == "" {
		return
	}
	fmt.Printf("  Sent again after: a refusal of the program check of the account, receipt hash %s. That refusal is part of this job; --job fails the folder of the job without it\n", hash)
}
