package main

import (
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
