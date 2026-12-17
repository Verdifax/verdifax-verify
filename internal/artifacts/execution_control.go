package artifacts

// Admission artifact (admission.v1) and execution control artifact
// (exec.control.v2), with the checks a reader runs on a disclosed record.
//
//	admission_hash         = SHA256(lp("verdifax.admission.v1", input_hash, sequence_id, envelope_hash))
//	execution_control_hash = SHA256(lp("exec.control.v2", admission_hash, h1, ..., h9))
//
// lp joins each part as "<byte length>:<value>". h1 to h9 are the dsc.v1
// seals of the nine run state machine transitions from "received" to
// "kernels_complete":
//
//	seal = SHA256("verdifax.dsc.v1" 0x00 from 0x00 event 0x00 to 0x00 clock)
//
// This file depends on nothing else in the package beyond the standard
// library, so the verifiers carry the same file.

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"
)

const (
	// AdmissionFormulaV1 names the admission artifact formula.
	AdmissionFormulaV1 = "verdifax.admission.v1"
	// ControlFormulaV1 is the three-transition control hash of records
	// sealed before exec.control.v2; such records carry no control_formula.
	ControlFormulaV1 = "exec.control.v1"
	// ControlFormulaV2 names the nine-transition control hash.
	ControlFormulaV2 = "exec.control.v2"
)

// ControlTransition is one disclosed run state machine transition.
type ControlTransition struct {
	From  string `json:"from"`
	Event string `json:"event"`
	To    string `json:"to"`
	Clock string `json:"clock"`
	Hash  string `json:"hash"`
}

// Admission is the disclosed admission artifact.
type Admission struct {
	SequenceID    string `json:"sequence_id"`
	EnvelopeHash  string `json:"envelope_hash"`
	AdmissionHash string `json:"admission_hash"`
}

// controlPathV2 is the forward path of the v2 run state machine from
// "received" to "kernels_complete", as (from, event, to).
var controlPathV2 = [9][3]string{
	{"received", "admit", "admitted"},
	{"admitted", "check_policy", "policy_checked"},
	{"policy_checked", "authorize_program", "program_authorized"},
	{"program_authorized", "transport", "transported"},
	{"transported", "execute_kernels", "kernels_executed"},
	{"kernels_executed", "check_constraints", "constraints_checked"},
	{"constraints_checked", "check_coordination", "coordination_checked"},
	{"coordination_checked", "verify_ai", "ai_verified"},
	{"ai_verified", "complete", "kernels_complete"},
}

// ControlKernelSlotV2 is the index of the execute_kernels transition, whose
// seal is the DSC kernel output identifier (kernel slot 2).
const ControlKernelSlotV2 = 4

func lenPrefixedSHA256(parts ...string) string {
	var b strings.Builder
	for _, p := range parts {
		fmt.Fprintf(&b, "%d:%s", len(p), p)
	}
	sum := sha256.Sum256([]byte(b.String()))
	return hex.EncodeToString(sum[:])
}

func controlHex64(s string) bool {
	if len(s) != 64 {
		return false
	}
	for _, c := range s {
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f') {
			return false
		}
	}
	return true
}

// TransitionSeal returns the dsc.v1 seal of one transition.
func TransitionSeal(from, event, to, clock string) string {
	sum := sha256.Sum256([]byte(strings.Join([]string{"verdifax.dsc.v1", from, event, to, clock}, "\x00")))
	return hex.EncodeToString(sum[:])
}

// ComputeAdmissionV1 returns the admission artifact hash.
func ComputeAdmissionV1(inputHash, sequenceID, envelopeHash string) (string, error) {
	if !controlHex64(inputHash) {
		return "", fmt.Errorf("admission.v1: input_hash is not 64 lowercase hex characters")
	}
	if !controlHex64(envelopeHash) {
		return "", fmt.Errorf("admission.v1: envelope_hash is not 64 lowercase hex characters")
	}
	if sequenceID == "" {
		return "", fmt.Errorf("admission.v1: sequence_id is empty")
	}
	return lenPrefixedSHA256(AdmissionFormulaV1, inputHash, sequenceID, envelopeHash), nil
}

// ComputeExecutionControlV2 checks a disclosed transition list and returns
// the exec.control.v2 hash. It fails, naming the first problem, unless the
// list is exactly the nine forward transitions from "received" to
// "kernels_complete", all under one clock, each with its correct seal.
func ComputeExecutionControlV2(admissionHash string, ts []ControlTransition) (string, error) {
	if !controlHex64(admissionHash) {
		return "", fmt.Errorf("exec.control.v2: admission_hash is not 64 lowercase hex characters")
	}
	if len(ts) != len(controlPathV2) {
		return "", fmt.Errorf("exec.control.v2: %d transitions, want %d", len(ts), len(controlPathV2))
	}
	clock := ts[0].Clock
	if clock == "" {
		return "", fmt.Errorf("exec.control.v2: transition 1 has no clock")
	}
	parts := []string{ControlFormulaV2, admissionHash}
	for i, t := range ts {
		want := controlPathV2[i]
		if t.From != want[0] || t.Event != want[1] || t.To != want[2] {
			return "", fmt.Errorf("exec.control.v2: transition %d is %s -%s-> %s, want %s -%s-> %s",
				i+1, t.From, t.Event, t.To, want[0], want[1], want[2])
		}
		if t.Clock != clock {
			return "", fmt.Errorf("exec.control.v2: transition %d clock %q differs from the run clock %q", i+1, t.Clock, clock)
		}
		if seal := TransitionSeal(t.From, t.Event, t.To, t.Clock); t.Hash != seal {
			return "", fmt.Errorf("exec.control.v2: transition %d seal %s does not match its fields (%s)", i+1, t.Hash, seal)
		}
		parts = append(parts, t.Hash)
	}
	return lenPrefixedSHA256(parts...), nil
}

// CheckControlV2 runs every exec.control.v2 check on a disclosed record:
// the admission artifact recomputes from input_hash, sequence_id and
// envelope_hash; the transitions recompute to execution_control_hash; and
// kernel slot 2 is the execute_kernels seal.
func CheckControlV2(inputHash, executionControlHash string, kernelOutputIDs []string, adm Admission, ts []ControlTransition) error {
	admission, admissionErr := ComputeAdmissionV1(inputHash, adm.SequenceID, adm.EnvelopeHash)
	if admissionErr != nil {
		return admissionErr
	}
	if admission != adm.AdmissionHash {
		return fmt.Errorf("admission.v1: disclosed admission_hash %s, recomputed %s", adm.AdmissionHash, admission)
	}
	control, controlErr := ComputeExecutionControlV2(admission, ts)
	if controlErr != nil {
		return controlErr
	}
	if control != executionControlHash {
		return fmt.Errorf("exec.control.v2: record execution_control_hash %s, recomputed %s", executionControlHash, control)
	}
	if len(kernelOutputIDs) <= 2 || kernelOutputIDs[2] != ts[ControlKernelSlotV2].Hash {
		return fmt.Errorf("exec.control.v2: kernel slot 2 is not the execute_kernels transition seal")
	}
	return nil
}
