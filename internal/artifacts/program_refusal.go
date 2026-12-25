package artifacts

// Program refusals (round 70, N69). A run that names an AI program its
// program check does not allow is refused before transport, and the refusal
// is sealed as every refusal is: a deny receipt, run.refused in the
// account's feed. Until then such a run sealed a failure receipt naming stage
// "program" and class internal_error, which told a customer's own control as
// a Verdifax server error.
//
// The receipt's fired_rule_id is ProgramRefusalRuleID and its
// decision_reason_code says why. Neither names a rule of a policy; a
// customer's own policy may use the same words for its own rules, and then
// the receipt's sealed policy decision is the deny (IsProgramRefusal).
const (
	ProgramRefusalRuleID = "program_check"

	// ProgramNotRegistered: the run names no program record its account's
	// owner registered.
	ProgramNotRegistered = "PROGRAM_NOT_REGISTERED"
	// ProgramNotOnServerList: the run is checked against the server's own
	// list (Verdifax's staff list for a Verdifax admin key, or a server that
	// holds every run to one list), and names no record of it.
	ProgramNotOnServerList = "PROGRAM_NOT_ON_SERVER_LIST"
	// ProgramRevoked: the record the run names was revoked.
	ProgramRevoked = "PROGRAM_REVOKED"
	// ProgramMismatch: the record names a different program than the run.
	ProgramMismatch = "PROGRAM_MISMATCH"
	// ProgramRouteNotAllowed: the record does not allow the run's route.
	ProgramRouteNotAllowed = "PROGRAM_ROUTE_NOT_ALLOWED"
	// ProgramHardwareNotMet: the record requires hardware the run lacks.
	ProgramHardwareNotMet = "PROGRAM_HARDWARE_NOT_MET"
)

// ProgramRefusalCodes lists every reason code of a program refusal.
var ProgramRefusalCodes = []string{ProgramNotRegistered, ProgramNotOnServerList, ProgramRevoked, ProgramMismatch, ProgramRouteNotAllowed, ProgramHardwareNotMet}

// IsProgramRefusal reports a deny receipt made by the program check: its rule
// and one of its codes, with no policy decision sealed beside it that is
// itself the deny.
func IsProgramRefusal(d *DenyReceipt, ctx *ReceiptContext) bool {
	if d == nil || d.FiredRuleID != ProgramRefusalRuleID || !oneOf(d.DecisionReasonCode, ProgramRefusalCodes) {
		return false
	}
	if ctx == nil {
		return true
	}
	return (ctx.Policy == nil || ctx.Policy.Outcome != "deny") && (ctx.AccountPolicy == nil || ctx.AccountPolicy.Outcome != "deny")
}
