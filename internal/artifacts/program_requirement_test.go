package artifacts

import "testing"

// December 20, 2026: a record discloses the program requirement its run ran
// under; only a known value and source are accepted, and a server's own
// registry rule always requires a registered program.
func TestProgramRequirementCheck(t *testing.T) {
	good := []ProgramRequirement{
		{ProgramCheckRequired, ProgramSourceAccount},
		{ProgramCheckRequired, ProgramSourceDefault},
		{ProgramCheckRequired, ProgramSourceServer},
		{ProgramCheckNotRequired, ProgramSourceAccount},
		{ProgramCheckNotRequired, ProgramSourceDefault},
	}
	for _, p := range good {
		if err := p.Check(); err != nil {
			t.Errorf("%+v must pass: %v", p, err)
		}
	}
	bad := []ProgramRequirement{
		{"sometimes", ProgramSourceAccount},
		{ProgramCheckRequired, "owner"},
		{ProgramCheckNotRequired, ProgramSourceServer},
		{"", ""},
	}
	for _, p := range bad {
		if err := p.Check(); err == nil {
			t.Errorf("%+v must fail", p)
		}
	}
	var missing *ProgramRequirement
	if missing.Check() == nil {
		t.Error("a missing requirement must fail")
	}
}

// The requirement is inside the record's section digest: removing it or
// changing it changes the digest the complete-record anchor covers.
func TestProgramRequirementIsInTheSectionDigest(t *testing.T) {
	rec := &ExecutionRecord{Kind: ExecutionRecordKind, Formula: AerFormulaV1, ControlFormula: "exec.control.v2",
		HardwareRequirement: &HardwareRequirement{Value: HardwareNotRequired, Source: HardwareSourceDefault},
		ProgramRequirement:  &ProgramRequirement{Value: ProgramCheckRequired, Source: ProgramSourceDefault}}
	withRequired := ComputeExecutionRecordSectionHash(rec)
	rec.ProgramRequirement = &ProgramRequirement{Value: ProgramCheckNotRequired, Source: ProgramSourceDefault}
	withNotRequired := ComputeExecutionRecordSectionHash(rec)
	rec.ProgramRequirement = nil
	without := ComputeExecutionRecordSectionHash(rec)
	if withRequired == withNotRequired || withRequired == without || withNotRequired == without {
		t.Errorf("the section digest must change with the program requirement: %s %s %s", withRequired, withNotRequired, without)
	}
}

func TestCheckProgramSettingAcceptsOnlyTheTwoValues(t *testing.T) {
	for _, value := range []string{ProgramCheckRequired, ProgramCheckNotRequired} {
		if err := CheckProgramSetting(value); err != nil {
			t.Errorf("CheckProgramSetting(%q) = %v, want nil", value, err)
		}
	}
	for _, value := range []string{"", "Required", "required ", "on", "allowed"} {
		if err := CheckProgramSetting(value); err == nil {
			t.Errorf("CheckProgramSetting(%q) accepted a value a server never writes", value)
		}
	}
	if !ProgramSettingRequires(ProgramCheckRequired) || ProgramSettingRequires(ProgramCheckNotRequired) {
		t.Error("ProgramSettingRequires does not tell required from not_required")
	}
}
