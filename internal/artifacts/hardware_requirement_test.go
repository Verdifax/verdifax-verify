package artifacts

import (
	"strings"
	"testing"
)

func TestCheckHardwareSetting(t *testing.T) {
	for _, ok := range []string{"required", "not_required", "required:aws-sev-snp"} {
		if err := CheckHardwareSetting(ok); err != nil {
			t.Errorf("%q refused: %v", ok, err)
		}
	}
	for _, bad := range []string{"", "Required", "off", "required:", "required:gcp", "required:aws-sev-snp,aws-sev-snp",
		"not_required:aws-sev-snp", "required:aws-sev-snp,", " required"} {
		if CheckHardwareSetting(bad) == nil {
			t.Errorf("%q accepted", bad)
		}
	}
}

func TestHardwareSettingRequires(t *testing.T) {
	if !HardwareSettingRequires("required") || !HardwareSettingRequires("required:aws-sev-snp") || HardwareSettingRequires("not_required") {
		t.Error("HardwareSettingRequires does not tell required from not_required")
	}
}

func TestHardwareSettingAccepts(t *testing.T) {
	if !HardwareSettingAccepts("required", "aws-sev-snp-milan") || !HardwareSettingAccepts("required:aws-sev-snp", "aws-sev-snp-genoa") {
		t.Error("an AWS SEV-SNP report is refused")
	}
	if HardwareSettingAccepts("required", "aws-sev-snpx") || HardwareSettingAccepts("required", "") || HardwareSettingAccepts("required", "gcp-tdx") {
		t.Error("a report of no named platform is accepted")
	}
}

func TestHardwareRequirementCheck(t *testing.T) {
	cases := []struct {
		name     string
		req      *HardwareRequirement
		attested bool
		platform string
		wantErr  string
	}{
		{"required and attested", &HardwareRequirement{"required", "account"}, true, "aws-sev-snp-milan", ""},
		{"not required, none", &HardwareRequirement{"not_required", "account"}, false, "", ""},
		{"not required, attested", &HardwareRequirement{"not_required", "default"}, true, "aws-sev-snp-milan", ""},
		{"required, none", &HardwareRequirement{"required", "server"}, false, "", "carries none"},
		{"required, wrong platform", &HardwareRequirement{"required", "default"}, true, "other-tee", "not one the requirement accepts"},
		{"bad source", &HardwareRequirement{"required", "owner"}, true, "aws-sev-snp-milan", "source"},
		{"bad value", &HardwareRequirement{"maybe", "account"}, true, "aws-sev-snp-milan", "hardware setting"},
		{"missing", nil, true, "aws-sev-snp-milan", "missing"},
	}
	for _, c := range cases {
		err := c.req.Check(c.attested, c.platform)
		switch {
		case c.wantErr == "" && err != nil:
			t.Errorf("%s: %v", c.name, err)
		case c.wantErr != "" && (err == nil || !strings.Contains(err.Error(), c.wantErr)):
			t.Errorf("%s: err = %v, want one naming %q", c.name, err, c.wantErr)
		}
	}
}

// The anchored section digest covers the disclosed requirement: a record
// with one digests differently from the same record without it, and
// changing the requirement changes the digest.
func TestSectionDigestCoversHardwareRequirement(t *testing.T) {
	r := &ExecutionRecord{Kind: ExecutionRecordKind, Formula: AerFormulaV1, ControlFormula: ControlFormulaV2}
	without := ComputeExecutionRecordSectionHash(r)
	r.HardwareRequirement = &HardwareRequirement{Value: HardwareRequired, Source: HardwareSourceAccount}
	required := ComputeExecutionRecordSectionHash(r)
	r.HardwareRequirement = &HardwareRequirement{Value: HardwareNotRequired, Source: HardwareSourceAccount}
	notRequired := ComputeExecutionRecordSectionHash(r)
	r.HardwareRequirement = &HardwareRequirement{Value: HardwareRequired, Source: HardwareSourceDefault}
	otherSource := ComputeExecutionRecordSectionHash(r)
	if without == required || required == notRequired || required == otherSource {
		t.Error("the section digest does not cover the hardware requirement")
	}
}
