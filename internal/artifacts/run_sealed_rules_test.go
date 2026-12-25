package artifacts

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Round 69, N58. A run reads its account's hardware and program rules when
// it starts. When the owner changes one while the run is in flight, the run
// is sealed under the rule it started with, and its run-sealed record then
// states the rules in force when it was sealed (rules_at_seal). The field
// joins the record's hash only when present, so every record sealed without
// it hashes as it did.

func plainRunSealed() RunSealed {
	return RunSealed{Format: RunSealedFormat, RunID: 7001, RecordHash: strings.Repeat("7", 64), SealedAt: "2026-12-24T10:00:00.000000001Z",
		Signal: SignalLink{Account: "account-7", Sequence: 1, PreviousSignalHash: NoPreviousSignal}}
}

func fullRunSealed() RunSealed {
	return RunSealed{Format: RunSealedFormat, RunID: 7002, RecordHash: strings.Repeat("8", 64), SealedAt: "2026-12-24T10:01:00.000000002Z",
		Signal:          SignalLink{Account: "account-7", Sequence: 2, PreviousSignalHash: strings.Repeat("a", 64)},
		SignOffRequired: true, SetupHash: strings.Repeat("e", 64),
		SignOffTarget: &SealedTarget{Within: 14400, Compare: TargetCompareFirstSignOff, Notice: TargetNoticeBoth}}
}

func rulesAtSeal(programRecord string) *RulesAtSeal {
	return &RulesAtSeal{Hardware: HardwareRequirement{Value: HardwareRequired, Source: HardwareSourceAccount},
		ProgramCheck:  ProgramRequirement{Value: ProgramCheckRequired, Source: ProgramSourceDefault},
		ProgramRecord: programRecord}
}

// The two hashes below were computed by v0.50.0, before the field existed.
func TestARunSealedRecordWithoutRulesAtSealHashesAsBefore(t *testing.T) {
	plain, full := plainRunSealed(), fullRunSealed()
	for name, c := range map[string]struct{ got, want string }{
		"plain record":                    {plain.ComputeHash(), "0ccf1ad593780805c75ddba4406781e692eea206372db4928be8538e4cdbe817"},
		"record with every earlier field": {full.ComputeHash(), "c20eecbd532b343308108ce67a0e1c7553c4d97c10e27ddba9d5bff75b94fe58"},
	} {
		if c.got != c.want {
			t.Errorf("%s: %s, and v0.50.0 computed %s", name, c.got, c.want)
		}
	}
	raw, marshalErr := json.Marshal(plain)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	if strings.Contains(string(raw), "rules_at_seal") {
		t.Fatalf("a record without the field must not write it: %s", raw)
	}
}

// The field's values join the hash after the sign-off target's, each as one
// labelled string, in the order the server seals them.
func TestRulesAtSealJoinTheHashAfterTheSignOffTarget(t *testing.T) {
	r := fullRunSealed()
	before := []string{r.Format, "7002", r.RecordHash, "", "", r.SealedAt,
		"signal", "account-7", "2", strings.Repeat("a", 64),
		"signoff_required=true", "setup_hash=" + strings.Repeat("e", 64),
		"signoff_target", "14400", TargetCompareFirstSignOff, TargetNoticeBoth}
	if got := lengthPrefixedHash(before); got != r.ComputeHash() {
		t.Fatalf("setup: the fields before the new one hash to %s, not %s", got, r.ComputeHash())
	}
	rules := []string{"rules_at_seal.hardware=required", "rules_at_seal.hardware_source=account",
		"rules_at_seal.program_check=required", "rules_at_seal.program_check_source=default"}
	r.RulesAtSeal = rulesAtSeal("")
	if want := lengthPrefixedHash(append(append([]string{}, before...), rules...)); r.ComputeHash() != want {
		t.Errorf("without program_record: %s, want %s", r.ComputeHash(), want)
	}
	r.RulesAtSeal = rulesAtSeal(RulesProgramRecordRevoked)
	withRecord := append(append(append([]string{}, before...), rules...), "rules_at_seal.program_record=revoked")
	if want := lengthPrefixedHash(withRecord); r.ComputeHash() != want {
		t.Errorf("with program_record: %s, want %s", r.ComputeHash(), want)
	}
}

// Every value of the field is inside the hash: changing any one changes it.
func TestEveryRulesAtSealValueIsInTheHash(t *testing.T) {
	base := plainRunSealed()
	base.RulesAtSeal = rulesAtSeal("")
	seen := map[string]string{"as sealed": base.ComputeHash()}
	plain := plainRunSealed()
	seen["no field"] = plain.ComputeHash()
	for name, edit := range map[string]func(*RulesAtSeal){
		"hardware value":       func(r *RulesAtSeal) { r.Hardware.Value = HardwareNotRequired },
		"hardware source":      func(r *RulesAtSeal) { r.Hardware.Source = HardwareSourceServer },
		"program check value":  func(r *RulesAtSeal) { r.ProgramCheck.Value = ProgramCheckNotRequired },
		"program check source": func(r *RulesAtSeal) { r.ProgramCheck.Source = ProgramSourceAccount },
		"program record":       func(r *RulesAtSeal) { r.ProgramRecord = RulesProgramRecordRevoked },
	} {
		r := plainRunSealed()
		r.RulesAtSeal = rulesAtSeal("")
		edit(r.RulesAtSeal)
		got := r.ComputeHash()
		for other, hash := range seen {
			if hash == got {
				t.Errorf("%s: the hash equals the hash of %q", name, other)
			}
		}
		seen[name] = got
	}
}

func TestRulesAtSealValidate(t *testing.T) {
	sealed := func(rules *RulesAtSeal) *RunSealed {
		r := plainRunSealed()
		r.RulesAtSeal = rules
		r.RunSealedHash = r.ComputeHash()
		return &r
	}
	for name, rules := range map[string]*RulesAtSeal{
		"no field":                        nil,
		"both rules":                      rulesAtSeal(""),
		"both rules and a revoked record": rulesAtSeal(RulesProgramRecordRevoked),
		"named platforms, not required program check": {Hardware: HardwareRequirement{Value: "required:aws-sev-snp", Source: HardwareSourceServer},
			ProgramCheck: ProgramRequirement{Value: ProgramCheckNotRequired, Source: ProgramSourceAccount}},
		"hardware not required": {Hardware: HardwareRequirement{Value: HardwareNotRequired, Source: HardwareSourceDefault},
			ProgramCheck: ProgramRequirement{Value: ProgramCheckRequired, Source: ProgramSourceServer}},
	} {
		if validateErr := sealed(rules).Validate(); validateErr != nil {
			t.Errorf("%s: refused: %v", name, validateErr)
		}
	}
	for name, edit := range map[string]func(*RulesAtSeal){
		"unknown hardware value":       func(r *RulesAtSeal) { r.Hardware.Value = "maybe" },
		"unknown hardware platform":    func(r *RulesAtSeal) { r.Hardware.Value = "required:other-tee" },
		"no hardware rule":             func(r *RulesAtSeal) { r.Hardware = HardwareRequirement{} },
		"unknown hardware source":      func(r *RulesAtSeal) { r.Hardware.Source = "owner" },
		"no hardware source":           func(r *RulesAtSeal) { r.Hardware.Source = "" },
		"unknown program check value":  func(r *RulesAtSeal) { r.ProgramCheck.Value = "optional" },
		"no program check rule":        func(r *RulesAtSeal) { r.ProgramCheck = ProgramRequirement{} },
		"unknown program check source": func(r *RulesAtSeal) { r.ProgramCheck.Source = "owner" },
		"no program check source":      func(r *RulesAtSeal) { r.ProgramCheck.Source = "" },
		"program record not revoked":   func(r *RulesAtSeal) { r.ProgramRecord = "active" },
	} {
		rules := rulesAtSeal("")
		edit(rules)
		validateErr := sealed(rules).Validate()
		if validateErr == nil {
			t.Errorf("%s: accepted", name)
			continue
		}
		if !strings.Contains(validateErr.Error(), "rules_at_seal") {
			t.Errorf("%s: the refusal does not name the field: %v", name, validateErr)
		}
	}
}

// rulesAtSealVector is one record of the file the server and the verifier
// share. A key this reader does not know is ignored, so the file may carry
// notes beside each record.
type rulesAtSealVector struct {
	Name          string          `json:"name"`
	Record        json.RawMessage `json:"record"`
	RunSealedHash string          `json:"run_sealed_hash"`
}

// The shared vector file: the server's artifacts package and this one hash
// the same records to the same values, with and without the field.
func TestRulesAtSealVectorFile(t *testing.T) {
	raw, readErr := os.ReadFile("testdata/run-sealed-rules-at-seal-vector.json")
	if readErr != nil {
		t.Fatal(readErr)
	}
	// The file is the server's own, byte for byte: its records under
	// "records", each with its hash inside the record.
	var file struct {
		Records []rulesAtSealVector `json:"records"`
	}
	if decodeErr := json.Unmarshal(raw, &file); decodeErr != nil {
		t.Fatalf("the vector file does not hold a list of records: %v", decodeErr)
	}
	vectors := file.Records
	var plain, withRules, withRevoked int
	for i, v := range vectors {
		var r RunSealed
		if decodeErr := json.Unmarshal(v.Record, &r); decodeErr != nil {
			t.Fatalf("record %d (%s) is not a run-sealed record: %v", i+1, v.Name, decodeErr)
		}
		// The hash a record seals is the one this verifier must compute.
		if v.RunSealedHash == "" {
			v.RunSealedHash = r.RunSealedHash
		}
		if validateErr := r.Validate(); validateErr != nil {
			t.Errorf("record %d (%s) is refused: %v", i+1, v.Name, validateErr)
		}
		if got := r.ComputeHash(); got != v.RunSealedHash || r.RunSealedHash != v.RunSealedHash {
			t.Errorf("record %d (%s): this verifier computes %s, the file states %s and the record seals %s",
				i+1, v.Name, got, v.RunSealedHash, r.RunSealedHash)
		}
		// The record read back and written again hashes the same: no value
		// of the field is lost between its JSON and its hash.
		again, marshalErr := json.Marshal(r)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		var reread RunSealed
		if decodeErr := json.Unmarshal(again, &reread); decodeErr != nil || reread.ComputeHash() != v.RunSealedHash {
			t.Errorf("record %d (%s): written again it hashes to %s (%v)", i+1, v.Name, reread.ComputeHash(), decodeErr)
		}
		switch {
		case r.RulesAtSeal == nil:
			plain++
		case r.RulesAtSeal.ProgramRecord == "":
			withRules++
		case r.RulesAtSeal.ProgramRecord == RulesProgramRecordRevoked:
			withRevoked++
		}
	}
	if plain == 0 || withRules == 0 || withRevoked == 0 {
		t.Fatalf("the file must hold a record without the field (%d), one with it and no program_record (%d) and one with program_record revoked (%d)",
			plain, withRules, withRevoked)
	}
}
