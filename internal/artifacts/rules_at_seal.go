package artifacts

import "errors"

// Round 69, N58. A run reads its account's hardware requirement and program
// check when it starts, and its record states the rules it ran under. When
// the owner changes a rule, or the program record the run named is revoked,
// while the run is in flight, the run still completes and the change still
// applies at once; the run's feed event, sealed after the change, then
// states the rules in force at the seal, so the feed itself shows the run
// started before the change.

// RulesProgramRecordRevoked is the one value rules_at_seal.program_record
// takes: the program record the run named no longer authorized the run at
// the seal.
const RulesProgramRecordRevoked = "revoked"

// RulesAtSeal states the account's rules in force when a run was sealed,
// present on a run-sealed record only when they differ from the rules the
// run's record states, or when the program record the run named was
// revoked. Hardware and ProgramCheck are always both stated, not only the
// one that changed.
type RulesAtSeal struct {
	Hardware      HardwareRequirement `json:"hardware"`
	ProgramCheck  ProgramRequirement  `json:"program_check"`
	ProgramRecord string              `json:"program_record,omitempty"`
}

// fields are the rules as they join the run-sealed record's hash, each one
// labelled string, the program record only when it is stated.
func (r *RulesAtSeal) fields() []string {
	fields := []string{
		"rules_at_seal.hardware=" + r.Hardware.Value,
		"rules_at_seal.hardware_source=" + r.Hardware.Source,
		"rules_at_seal.program_check=" + r.ProgramCheck.Value,
		"rules_at_seal.program_check_source=" + r.ProgramCheck.Source,
	}
	if r.ProgramRecord != "" {
		fields = append(fields, "rules_at_seal.program_record="+r.ProgramRecord)
	}
	return fields
}

// Validate checks the rules' shape.
func (r *RulesAtSeal) Validate() error {
	if settingErr := CheckHardwareSetting(r.Hardware.Value); settingErr != nil {
		return errors.New("run sealed: rules_at_seal.hardware: " + settingErr.Error())
	}
	switch r.Hardware.Source {
	case HardwareSourceAccount, HardwareSourceDefault, HardwareSourceServer:
	default:
		return errors.New(`run sealed: rules_at_seal.hardware: source must be "account", "default" or "server"`)
	}
	if settingErr := CheckProgramSetting(r.ProgramCheck.Value); settingErr != nil {
		return errors.New("run sealed: rules_at_seal.program_check: " + settingErr.Error())
	}
	switch r.ProgramCheck.Source {
	case ProgramSourceAccount, ProgramSourceDefault, ProgramSourceServer:
	default:
		return errors.New(`run sealed: rules_at_seal.program_check: source must be "account", "default" or "server"`)
	}
	if r.ProgramRecord != "" && r.ProgramRecord != RulesProgramRecordRevoked {
		return errors.New(`run sealed: rules_at_seal.program_record is absent or "revoked"`)
	}
	return nil
}
