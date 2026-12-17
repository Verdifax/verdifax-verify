package artifacts

import (
	"errors"
	"strings"
)

// The account hardware setting (decided by Robert, December 17, 2026).
//
// Each account's owner decides whether a run of the account must carry a
// verified hardware report. "required" halts a run that reaches the hardware
// step without one; "not_required" lets the run seal without one when the
// hardware cannot answer, and the record says it is not attested. Either
// way a server with hardware asks for the report. "required:<platforms>"
// names the hardware platforms the owner accepts, comma-separated.
//
// An account that never chose follows the server: required on a server with
// a hardware agent, not required on one without. A server that requires
// hardware for every run (VERDIFAX_REQUIRE_HARDWARE=1) overrides the account.
// The record discloses the requirement the run ran under and where it came
// from, and the verifier checks that a record whose requirement is
// "required" carries a verified hardware report of an accepted platform.
const (
	HardwareRequired    = "required"
	HardwareNotRequired = "not_required"

	// HardwareSourceAccount, HardwareSourceDefault and HardwareSourceServer
	// name where a run's requirement came from: the owner's sealed setting,
	// the server's default for an account that never chose, or the server's
	// own rule for every run.
	HardwareSourceAccount = "account"
	HardwareSourceDefault = "default"
	HardwareSourceServer  = "server"

	// HardwarePlatformAWSSevSnp is AMD SEV-SNP on AWS. A report's platform
	// belongs to it when it starts with this name and a hyphen
	// ("aws-sev-snp-milan").
	HardwarePlatformAWSSevSnp = "aws-sev-snp"
)

// HardwarePlatforms lists every platform an owner may name, in a fixed
// order. A platform joins only when its machines are live and the verifier
// checks its reports.
var HardwarePlatforms = []string{HardwarePlatformAWSSevSnp}

// HardwareRequirement is the requirement a run ran under, disclosed in its
// execution record.
type HardwareRequirement struct {
	Value  string `json:"value"`
	Source string `json:"source"`
}

var errHardwareSetting = errors.New(`hardware setting must be "required", "not_required" or "required:" followed by platforms from ` +
	strings.Join(HardwarePlatforms, ", ") + `, separated by commas, each once`)

// CheckHardwareSetting accepts an owner's hardware setting value.
func CheckHardwareSetting(value string) error {
	switch value {
	case HardwareRequired, HardwareNotRequired:
		return nil
	}
	list, ok := strings.CutPrefix(value, HardwareRequired+":")
	if !ok || list == "" {
		return errHardwareSetting
	}
	seen := map[string]bool{}
	for _, platform := range strings.Split(list, ",") {
		if seen[platform] || !knownHardwarePlatform(platform) {
			return errHardwareSetting
		}
		seen[platform] = true
	}
	return nil
}

func knownHardwarePlatform(platform string) bool {
	for _, p := range HardwarePlatforms {
		if p == platform {
			return true
		}
	}
	return false
}

// HardwareSettingRequires reports whether a setting value requires a
// verified hardware report.
func HardwareSettingRequires(value string) bool {
	return value != HardwareNotRequired
}

// HardwarePlatformOf names the platform a report's platform belongs to, or
// "" when it belongs to none an owner may name.
func HardwarePlatformOf(reportPlatform string) string {
	for _, p := range HardwarePlatforms {
		if strings.HasPrefix(reportPlatform, p+"-") {
			return p
		}
	}
	return ""
}

// HardwareSettingAccepts reports whether a setting value accepts a report
// of the given report platform. "required" and "not_required" accept every
// platform an owner may name.
func HardwareSettingAccepts(value, reportPlatform string) bool {
	platform := HardwarePlatformOf(reportPlatform)
	if platform == "" {
		return false
	}
	list, named := strings.CutPrefix(value, HardwareRequired+":")
	if !named {
		return true
	}
	for _, p := range strings.Split(list, ",") {
		if p == platform {
			return true
		}
	}
	return false
}

// Check reports whether a record's hardware fields meet the requirement it
// discloses: a known value and source, and, when the value requires
// hardware, a verified report of an accepted platform.
func (h *HardwareRequirement) Check(hardwareAttested bool, reportPlatform string) error {
	if h == nil {
		return errors.New("hardware requirement: missing")
	}
	if err := CheckHardwareSetting(h.Value); err != nil {
		return errors.New("hardware requirement: " + err.Error())
	}
	switch h.Source {
	case HardwareSourceAccount, HardwareSourceDefault, HardwareSourceServer:
	default:
		return errors.New(`hardware requirement: source must be "account", "default" or "server"`)
	}
	if !HardwareSettingRequires(h.Value) {
		return nil
	}
	if !hardwareAttested {
		return errors.New("hardware requirement: the run required a verified hardware report and the record carries none")
	}
	if !HardwareSettingAccepts(h.Value, reportPlatform) {
		return errors.New("hardware requirement: the record's hardware platform " + reportPlatform + " is not one the requirement accepts")
	}
	return nil
}
