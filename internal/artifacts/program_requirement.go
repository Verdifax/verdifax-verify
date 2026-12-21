package artifacts

import "errors"

// The account program check (decided by Robert, December 20, 2026).
//
// Each account's owner keeps the account's own list of approved programs:
// the owner registers a program record (program.registered) and revokes it
// (program.revoked), each signed by the owner's request key and sealed in
// the account's feed, so only the owner adds to or takes from the list. A
// run of an account whose program check is "required" names one of those
// records by its hash, and the run is refused before transport when the
// record is not on the account's list, is revoked, names a different
// program, does not allow the run's route, or needs hardware the run lacks.
// "not_required" takes the declared program identifiers as submitted, as
// every run did before the check existed.
//
// An account whose owner never chose follows the server's default
// (VERDIFAX_PROGRAM_CHECK; production sets "required"). A server that
// enforces its own program registry for every run
// (VERDIFAX_PROGRAM_REGISTRY=enforce) overrides the account and authorizes
// runs against the server-wide list Verdifax keeps. A run of a Verdifax admin
// key, whose account has no owner, is authorized against that same staff list
// when its program check is required. The record discloses the requirement
// the run ran under and where it came from.
const (
	ProgramCheckRequired    = "required"
	ProgramCheckNotRequired = "not_required"

	// ProgramSourceAccount, ProgramSourceDefault and ProgramSourceServer
	// name where a run's program requirement came from: the owner's sealed
	// setting, the server's default for an account that never chose, or the
	// server's staff list (for every run when the server enforces it, and for
	// a Verdifax admin key's run).
	ProgramSourceAccount = "account"
	ProgramSourceDefault = "default"
	ProgramSourceServer  = "server"
)

// ProgramRequirement is the program requirement a run ran under, disclosed in
// its execution record.
type ProgramRequirement struct {
	Value  string `json:"value"`
	Source string `json:"source"`
}

var errProgramSetting = errors.New(`program check setting must be "required" or "not_required"`)

// CheckProgramSetting accepts an owner's program check setting value.
func CheckProgramSetting(value string) error {
	if value == ProgramCheckRequired || value == ProgramCheckNotRequired {
		return nil
	}
	return errProgramSetting
}

// ProgramSettingRequires reports whether a setting value requires a
// registered program.
func ProgramSettingRequires(value string) bool {
	return value == ProgramCheckRequired
}

// Check reports whether a record's program requirement is one a server can
// disclose: a known value and a known source.
func (p *ProgramRequirement) Check() error {
	if p == nil {
		return errors.New("program requirement: missing")
	}
	if err := CheckProgramSetting(p.Value); err != nil {
		return errors.New("program requirement: " + err.Error())
	}
	switch p.Source {
	case ProgramSourceAccount, ProgramSourceDefault, ProgramSourceServer:
	default:
		return errors.New(`program requirement: source must be "account", "default" or "server"`)
	}
	if p.Source == ProgramSourceServer && p.Value != ProgramCheckRequired {
		return errors.New("program requirement: a server's own registry rule always requires a registered program")
	}
	return nil
}
