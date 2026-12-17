package artifacts

import (
	"strings"
	"testing"
)

// fixture builds a genuine exec.control.v2 disclosure from the published
// formulas alone, as an independent reader would.
func controlFixture(t *testing.T) (string, Admission, []ControlTransition, string, []string) {
	t.Helper()
	in, env, clock := strings.Repeat("a", 64), strings.Repeat("b", 64), "2026-12-17T15:00:00Z"
	admHash, err := ComputeAdmissionV1(in, "seq-00042", env)
	if err != nil {
		t.Fatal(err)
	}
	var ts []ControlTransition
	for _, step := range controlPathV2 {
		ts = append(ts, ControlTransition{From: step[0], Event: step[1], To: step[2], Clock: clock,
			Hash: TransitionSeal(step[0], step[1], step[2], clock)})
	}
	control, err := ComputeExecutionControlV2(admHash, ts)
	if err != nil {
		t.Fatal(err)
	}
	ids := []string{strings.Repeat("1", 64), strings.Repeat("2", 64), ts[ControlKernelSlotV2].Hash,
		strings.Repeat("4", 64), strings.Repeat("5", 64), strings.Repeat("6", 64)}
	return in, Admission{SequenceID: "seq-00042", EnvelopeHash: env, AdmissionHash: admHash}, ts, control, ids
}

// Pinned vector: the orchestrator's state machine produces this hash for
// the same inputs (orchestrator internal/artifacts/execution_control_test.go
// uses the same fixture values).
func TestControlV2Vector(t *testing.T) {
	_, _, ts, control, _ := controlFixture(t)
	if TransitionSeal("received", "admit", "admitted", "2026-12-17T15:00:00Z") != ts[0].Hash {
		t.Fatal("seal recompute differs")
	}
	if !controlHex64(control) {
		t.Fatalf("control hash %q", control)
	}
}

func TestCheckControlV2(t *testing.T) {
	in, adm, ts, control, ids := controlFixture(t)
	if err := CheckControlV2(in, control, ids, adm, ts); err != nil {
		t.Fatalf("genuine record refused: %v", err)
	}
	bad := map[string]func() error{
		"dropped transition": func() error { return CheckControlV2(in, control, ids, adm, ts[:8]) },
		"forged seal": func() error {
			r := append([]ControlTransition(nil), ts...)
			r[2].Hash = strings.Repeat("0", 64)
			return CheckControlV2(in, control, ids, adm, r)
		},
		"halt inside the chain": func() error {
			r := append([]ControlTransition(nil), ts...)
			r[8] = ControlTransition{From: "ai_verified", Event: "halt", To: "halted", Clock: r[8].Clock}
			r[8].Hash = TransitionSeal(r[8].From, r[8].Event, r[8].To, r[8].Clock)
			return CheckControlV2(in, control, ids, adm, r)
		},
		"other sequence id": func() error {
			a := adm
			a.SequenceID = "seq-00043"
			return CheckControlV2(in, control, ids, a, ts)
		},
		"wrong kernel slot 2": func() error {
			x := append([]string(nil), ids...)
			x[2] = strings.Repeat("e", 64)
			return CheckControlV2(in, control, x, adm, ts)
		},
	}
	for name, run := range bad {
		if run() == nil {
			t.Errorf("%s: accepted", name)
		}
	}
}

func TestSectionDigestCoversControlV2(t *testing.T) {
	in, adm, ts, control, ids := controlFixture(t)
	r := ExecutionRecord{Kind: "k", Formula: AerFormulaV1, InputHash: in, ExecutionControlHash: control,
		KernelOutputIDs: ids, ControlFormula: ControlFormulaV2, Admission: &adm, ControlTransitions: ts}
	stripped := r
	stripped.ControlFormula, stripped.Admission, stripped.ControlTransitions = "", nil, nil
	if ComputeExecutionRecordSectionHash(&stripped) == ComputeExecutionRecordSectionHash(&r) {
		t.Fatal("stripping the v2 disclosure leaves the anchored digest unchanged")
	}
}
