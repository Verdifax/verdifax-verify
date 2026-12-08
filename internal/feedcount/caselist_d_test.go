package feedcount

// Case list group d (business-records/case-list/D-accounts-reports.md):
// response times and the versioned counting rules. Each test checks the
// row's right answer against the counting rules as they stand. This file is
// kept byte for byte the same in verdifax-verify/internal/feedcount, because
// the directory is a claimed identical copy (R163).

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"
	"time"
)

// dOthFeed builds a feed in order, one event per call.
type dOthFeed struct{ events []Event }

func (f *dOthFeed) add(kind string, runID int64, entry any) int64 {
	seq := int64(len(f.events) + 1)
	raw, _ := json.Marshal(entry)
	f.events = append(f.events, Event{Sequence: seq, Kind: kind, EventHash: hashOf(seq), RunID: runID, Entry: raw})
	return seq
}

func (f *dOthFeed) deleted(kind string, runID int64) int64 {
	seq := int64(len(f.events) + 1)
	f.events = append(f.events, Event{Sequence: seq, Kind: kind, EventHash: hashOf(seq), RunID: runID, Entry: json.RawMessage("null"), Deleted: true})
	return seq
}

func (f *dOthFeed) head(stated string) Head {
	return Head{Sequence: int64(len(f.events)), StatedAt: at(stated)}
}

func dOthAnchor(text string) map[string]any { return map[string]any{"integrated_time": unix(text)} }

func dOthSealed(run int64, sealed string, required bool, tgt map[string]any) map[string]any {
	e := map[string]any{"run_id": run, "sealed_at": sealed, "signoff_required": required, "run_sealed_hash": hashOf(1000 + run)}
	if tgt != nil {
		e["signoff_target"] = tgt
	}
	return e
}

func dOthSignOff(kind string, run int64, decision, recorded string) map[string]any {
	return map[string]any{"format": "verdifax.signoff.v1", "decision": decision, "target": map[string]any{"kind": kind, "run_id": run},
		"recorded_at": recorded}
}

func dOthTarget(within int64, compare string) map[string]any {
	return map[string]any{"within": within, "compare": compare, "notice": "event"}
}

func dOthValues(t *testing.T, rules string, events []Event, from, to time.Time, head Head) map[string]vectorFigure {
	t.Helper()
	figs, err := SummarizeByRules(rules, events, from, to, head)
	if err != nil {
		t.Fatal(err)
	}
	out := map[string]vectorFigure{}
	for _, f := range figuresOf(figs) {
		out[f.Name] = f
	}
	return out
}

func dOthGot(m map[string]vectorFigure, name string) string {
	f, ok := m[name]
	if !ok {
		return "absent"
	}
	return fmt.Sprintf("%d %v", f.Value, f.Sequences)
}

func dOthReport(t *testing.T, events []Event, from, to time.Time, head Head, request *int64) *Report {
	t.Helper()
	rep, err := ResponseTimes(events, from, to, head, request)
	if err != nil {
		t.Fatal(err)
	}
	return rep
}

var (
	dOthFrom = at("2026-11-01T00:00:00Z")
	dOthTo   = at("2026-11-02T00:00:00Z")
)

// D-resptimes-03: a compared wait exactly equal to the target is within it
// ("at or under"); one second more is longer.
func TestCaseD_Resptimes03_WaitEqualToTheTargetIsWithin(t *testing.T) {
	for _, c := range []struct {
		signed, want string
	}{{"2026-11-01T01:05:00Z", StandingWithinTarget}, {"2026-11-01T01:05:01Z", StandingLongerSignedAfter}} {
		var f dOthFeed
		f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, dOthTarget(300, EndFirstSignOff)))
		f.add(kindSignOffRecorded, 1, dOthSignOff("record", 1, "approve", c.signed))
		rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil)
		if len(rep.Results) != 1 || rep.Results[0].Standing != c.want || rep.Results[0].ComparedOn != OnRecordTime {
			t.Errorf("signed at %s: %+v, want %s", c.signed, rep.Results, c.want)
		}
	}
}

// D-resptimes-08: no target of any kind and no sign-off by the head is
// unsigned_no_target_as_of_head, counted in unsigned_as_of_head.
func TestCaseD_Resptimes08_UnsignedNoTargetAsOfHead(t *testing.T) {
	var f dOthFeed
	seq := f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, nil))
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil)
	if len(rep.Results) != 1 || rep.Results[0].Standing != StandingUnsignedNoTargetAsOfHead || rep.Results[0].Target != nil {
		t.Fatalf("results %+v", rep.Results)
	}
	a := rep.Aggregates
	if a.UnsignedAsOfHead != 1 || len(a.lists["unsigned_as_of_head"]) != 1 || a.lists["unsigned_as_of_head"][0].Sequence != seq {
		t.Errorf("unsigned_as_of_head %d %v", a.UnsignedAsOfHead, a.lists["unsigned_as_of_head"])
	}
}

// D-resptimes-11: a target that compares first_approval when the only
// sign-off is a reject: the first sign-off is still reported, the compared
// end is missing, so the result stands unsigned (within or longer) as of the
// head.
func TestCaseD_Resptimes11_OnlyARejectLeavesFirstApprovalUnmet(t *testing.T) {
	for _, c := range []struct {
		head, want string
	}{{"2026-11-01T01:05:00Z", StandingUnsignedWithinAsOfHead}, {"2026-11-01T02:00:00Z", StandingUnsignedLongerAsOfHead}} {
		var f dOthFeed
		f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, dOthTarget(600, EndFirstApproval)))
		f.add(kindSignOffRecorded, 1, dOthSignOff("record", 1, "reject", "2026-11-01T01:01:00Z"))
		rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head(c.head), nil)
		r := rep.Results[0]
		if r.FirstSignOff == nil || r.FirstSignOff.Decision != "reject" || r.FirstApproval != nil || r.Compared != EndFirstApproval || r.Standing != c.want {
			t.Errorf("head %s: %+v, want %s", c.head, r, c.want)
		}
		if rep.Aggregates.UnsignedAsOfHead != 1 {
			t.Errorf("head %s: unsigned_as_of_head %d", c.head, rep.Aggregates.UnsignedAsOfHead)
		}
	}
}

// D-resptimes-12: a target comparing decision_in_force is measured to the
// latest governing sign-off: a first sign-off in time and a later governing
// job sign-off after the target stand longer_than_target_signed_after. (The
// passed-target sweep's separate meaning lives in internal/api.)
func TestCaseD_Resptimes12_DecisionInForceIsTheLatestGoverningSignOff(t *testing.T) {
	var f dOthFeed
	f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, dOthTarget(600, EndDecisionInForce)))
	first := f.add(kindSignOffRecorded, 1, dOthSignOff("record", 1, "approve", "2026-11-01T01:01:00Z"))
	gov := f.add(kindSignOffRecorded, 1, dOthSignOff("job", 1, "approve", "2026-11-01T01:15:00Z"))
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil)
	r := rep.Results[0]
	if r.FirstSignOff == nil || r.FirstSignOff.Sequence != first || r.DecisionInForce == nil || r.DecisionInForce.Sequence != gov ||
		r.ComparedSeconds != 900 || r.Standing != StandingLongerSignedAfter {
		t.Errorf("%+v", r)
	}
}

// D-resptimes-14: when one of the two entries has no log time, log_seconds
// is left out and the comparison uses the record times.
func TestCaseD_Resptimes14_OneEntryWithoutALogTime(t *testing.T) {
	for _, resultLogged := range []bool{true, false} {
		var f dOthFeed
		sealed := dOthSealed(1, "2026-11-01T01:00:00Z", true, dOthTarget(600, EndFirstSignOff))
		so := dOthSignOff("record", 1, "approve", "2026-11-01T01:02:00Z")
		if resultLogged {
			sealed["anchor"] = dOthAnchor("2026-11-01T01:00:05Z")
		} else {
			so["anchor"] = dOthAnchor("2026-11-01T01:02:05Z")
		}
		f.add(kindRunSealed, 1, sealed)
		f.add(kindSignOffRecorded, 1, so)
		r := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil).Results[0]
		if r.FirstSignOff.LogSeconds != nil || r.ComparedOn != OnRecordTime || r.ComparedSeconds != 120 || r.FirstSignOff.RecordSeconds != 120 {
			t.Errorf("result logged %v: %+v %+v", resultLogged, r, r.FirstSignOff)
		}
	}
}

// dOthSignedResults builds n results each signed after waits[i] seconds.
func dOthSignedResults(waits []int64) []Event {
	var f dOthFeed
	base := at("2026-11-01T01:00:00Z")
	for i, w := range waits {
		run := int64(i + 1)
		start := base.Add(time.Duration(i) * time.Hour)
		f.add(kindRunSealed, run, dOthSealed(run, start.Format(time.RFC3339), true, nil))
		f.add(kindSignOffRecorded, run, dOthSignOff("record", run, "approve", start.Add(time.Duration(w)*time.Second).Format(time.RFC3339)))
	}
	return f.events
}

// D-resptimes-20: the 90th percentile of one value is that value.
func TestCaseD_Resptimes20_P90OfOneValue(t *testing.T) {
	events := dOthSignedResults([]int64{42})
	rep := dOthReport(t, events, dOthFrom, dOthTo, Head{Sequence: int64(len(events)), StatedAt: dOthTo}, nil)
	s := rep.Aggregates.FirstSignOff.RecordTime
	if s == nil || s.Count != 1 || s.P90Seconds != 42 || s.MedianSeconds != 42 {
		t.Fatalf("spread %+v", s)
	}
}

// D-resptimes-22: with 11 values the 90th percentile is the 10th smallest
// (ceil(9.9) = 10), sorted[9].
func TestCaseD_Resptimes22_P90OfElevenValues(t *testing.T) {
	waits := []int64{110, 10, 100, 20, 90, 30, 80, 40, 70, 50, 60}
	events := dOthSignedResults(waits)
	rep := dOthReport(t, events, dOthFrom, dOthTo, Head{Sequence: int64(len(events)), StatedAt: dOthTo}, nil)
	s := rep.Aggregates.FirstSignOff.RecordTime
	if s == nil || s.Count != 11 || s.P90Seconds != 100 || s.MedianSeconds != 60 || s.LongestSeconds != 110 {
		t.Fatalf("spread %+v, want p90 100 (the 10th smallest)", s)
	}
}

// D-resptimes-24: no result in the period: an empty results list, every
// count zero, no spreads, and a summary carries no response_times figure.
func TestCaseD_Resptimes24_NoResultInThePeriod(t *testing.T) {
	var f dOthFeed
	f.add(kindKeyCreated, 0, map[string]any{"format": "verdifax.key-change.v2", "decided_by": "owner", "changed_at": "2026-11-01T01:00:00Z"})
	f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T02:00:00Z", false, nil))
	head := f.head("2026-11-02T01:00:00Z")
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, head, nil)
	raw, _ := json.Marshal(rep)
	if !strings.Contains(string(raw), `"results":[]`) || rep.Aggregates.Results != 0 || rep.Aggregates.ResultsDeleted != 0 ||
		rep.Aggregates.WithTarget != 0 || rep.Aggregates.UnsignedAsOfHead != 0 {
		t.Errorf("report %s", raw)
	}
	for _, e := range []EndAggregate{rep.Aggregates.FirstSignOff, rep.Aggregates.FirstApproval, rep.Aggregates.DecisionInForce} {
		if e.Reached != 0 || e.PublicLog != nil || e.RecordTime != nil {
			t.Errorf("an end point with no result has figures: %+v", e)
		}
	}
	for name := range dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, head) {
		if strings.HasPrefix(name, "response_times.") {
			t.Errorf("a summary with no result carries %s", name)
		}
	}
}

// D-resptimes-25: a result whose run has a run.deleted event up to the head
// (its run.sealed entry still served) is not measured and is counted in
// results_deleted with its event listed.
func TestCaseD_Resptimes25_DeletedRunIsCountedApart(t *testing.T) {
	var f dOthFeed
	seq := f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, dOthTarget(60, EndFirstSignOff)))
	f.add(kindRunDeleted, 1, map[string]any{"run_id": 1, "decided_by": "owner", "changed_at": "2026-11-01T01:10:00Z"})
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil)
	a := rep.Aggregates
	if len(rep.Results) != 0 || a.Results != 0 || a.ResultsDeleted != 1 || len(a.lists["results_deleted"]) != 1 || a.lists["results_deleted"][0].Sequence != seq {
		t.Errorf("results %+v deleted %d %v", rep.Results, a.ResultsDeleted, a.lists["results_deleted"])
	}
}

// D-resptimes-26: a result sealed exactly at from is included.
func TestCaseD_Resptimes26_ResultAtFromIsIncluded(t *testing.T) {
	var f dOthFeed
	f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T00:00:00Z", true, nil))
	f.add(kindRunSealed, 2, dOthSealed(2, "2026-11-02T00:00:00Z", true, nil))
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil)
	if len(rep.Results) != 1 || rep.Results[0].RunID != 1 {
		t.Errorf("results %+v, want only run 1 (from included, to excluded)", rep.Results)
	}
}

// D-resptimes-28: a run.sealed record with no sign-off requirement and no
// target becomes a result when a sign-off names it by the head.
func TestCaseD_Resptimes28_ASignedPlainRecordIsAResult(t *testing.T) {
	var f dOthFeed
	f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", false, nil))
	f.add(kindRunSealed, 2, dOthSealed(2, "2026-11-01T01:00:00Z", false, nil))
	f.add(kindSignOffRecorded, 1, dOthSignOff("record", 1, "approve", "2026-11-01T01:03:00Z"))
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"), nil)
	if len(rep.Results) != 1 || rep.Results[0].RunID != 1 || rep.Results[0].Standing != StandingSignedNoTarget || rep.Results[0].ComparedSeconds != 180 {
		t.Errorf("results %+v, want run 1 measured, run 2 not a result", rep.Results)
	}
}

// D-resptimes-30: a record sign-off on the run of a refused receipt does
// not name the receipt; the receipt stays unsigned.
func TestCaseD_Resptimes30_RecordSignOffDoesNotNameAReceipt(t *testing.T) {
	var f dOthFeed
	f.add(kindRunRefused, 5, map[string]any{"run_id": 5, "deny_receipt": map[string]any{"deny_clock": "2026-11-01T01:00:00Z",
		"decision_reason_code": "PEPG_DENY", "hash": hashOf(905)}, "receipt_context": map[string]any{"response_target": dOthTarget(600, EndFirstSignOff)}})
	f.add(kindSignOffRecorded, 5, dOthSignOff("record", 5, "approve", "2026-11-01T01:01:00Z"))
	f.add(kindSignOffRecorded, 5, dOthSignOff("job", 5, "approve", "2026-11-01T01:02:00Z"))
	rep := dOthReport(t, f.events, dOthFrom, dOthTo, f.head("2026-11-01T01:05:00Z"), nil)
	r := rep.Results[0]
	if r.ResultKind != "receipt" || r.FirstSignOff != nil || r.DecisionInForce != nil || r.Standing != StandingUnsignedWithinAsOfHead {
		t.Errorf("%+v", r)
	}
}

// dOthStop is an account.stopped entry.
func dOthStop(by, changed string, signed bool, unsigned string) map[string]any {
	e := map[string]any{"action": "stop", "decided_by": by, "changed_at": changed}
	if signed {
		e["owner_signature"] = map[string]any{"key_id": 7, "signature": "c2ln"}
	}
	if unsigned != "" {
		e["unsigned"] = unsigned
	}
	return e
}

const dOthStopUnsigned = "unsigned: the server's word that this account's key asked for the stop; no request-key signature came with it"

// D-counting-09: the same signed and unsigned owner stops counted under v2
// exactly give the same split as v3.
func TestCaseD_Counting09_V2SplitsOwnerStopsAsV3Does(t *testing.T) {
	var f dOthFeed
	f.add(kindAccountStopped, 0, dOthStop("owner", "2026-11-01T01:00:00Z", true, ""))
	f.add(kindAccountResumed, 0, map[string]any{"action": "resume", "decided_by": "owner", "lifts_sequence": 1, "changed_at": "2026-11-01T02:00:00Z"})
	f.add(kindAccountStopped, 0, dOthStop("owner", "2026-11-01T03:00:00Z", false, dOthStopUnsigned))
	f.add(kindAccountResumed, 0, map[string]any{"action": "resume", "decided_by": "owner", "lifts_sequence": 3, "changed_at": "2026-11-01T03:30:00Z"})
	head := f.head("2026-11-02T01:00:00Z")
	v2 := dOthValues(t, CountingRulesV2, f.events, dOthFrom, dOthTo, head)
	v3 := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, head)
	for _, name := range []string{"account.stops.by:owner.signed", "account.stops.by:owner.unsigned", "account.stopped_seconds.by:owner.signed",
		"account.stopped_seconds.by:owner.unsigned", "account.stops.by:owner", "account.stopped_seconds"} {
		if dOthGot(v2, name) != dOthGot(v3, name) || dOthGot(v2, name) == "absent" {
			t.Errorf("%s: v2 %s, v3 %s", name, dOthGot(v2, name), dOthGot(v3, name))
		}
	}
	if got := dOthGot(v2, "account.stopped_seconds.by:owner.unsigned"); got != "1800 [3 4]" {
		t.Errorf("v2 unsigned seconds %s", got)
	}
}

// D-counting-11: a stop record carrying both an owner signature and
// unsigned text is counted unsigned.
func TestCaseD_Counting11_SignatureWithUnsignedTextCountsUnsigned(t *testing.T) {
	var f dOthFeed
	f.add(kindAccountStopped, 0, dOthStop("owner", "2026-11-01T01:00:00Z", true, dOthStopUnsigned))
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "account.stops.by:owner.unsigned") != "1 [1]" || dOthGot(v, "account.stops.by:owner.signed") != "absent" {
		t.Errorf("unsigned %s signed %s", dOthGot(v, "account.stops.by:owner.unsigned"), dOthGot(v, "account.stops.by:owner.signed"))
	}
}

// D-counting-12: a member key with the account_stop grant places a stop the
// server seals as decided_by owner with the unsigned statement and never a
// signature (internal/api/account_stop.go); it counts under by:owner and
// by:owner.unsigned, as an owner key that sent no signature does.
func TestCaseD_Counting12_MemberKeyStopCountsAsUnsignedOwner(t *testing.T) {
	var f dOthFeed
	member := dOthStop("owner", "2026-11-01T01:00:00Z", false, dOthStopUnsigned)
	member["key_id"] = 41
	f.add(kindAccountStopped, 0, member)
	owner := dOthStop("owner", "2026-11-01T05:00:00Z", false, dOthStopUnsigned)
	owner["key_id"] = 7
	f.add(kindAccountStopped, 0, owner)
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "account.stops.by:owner") != "2 [1 2]" || dOthGot(v, "account.stops.by:owner.unsigned") != "2 [1 2]" {
		t.Errorf("by:owner %s by:owner.unsigned %s", dOthGot(v, "account.stops.by:owner"), dOthGot(v, "account.stops.by:owner.unsigned"))
	}
}

// D-counting-16: an owner's resume is counted under account.resumes.by:owner
// only, never split by signature.
func TestCaseD_Counting16_OwnerResumesAreNotSplit(t *testing.T) {
	var f dOthFeed
	f.add(kindAccountStopped, 0, dOthStop("owner", "2026-11-01T01:00:00Z", true, ""))
	f.add(kindAccountResumed, 0, map[string]any{"action": "resume", "decided_by": "owner", "lifts_sequence": 1, "changed_at": "2026-11-01T02:00:00Z",
		"owner_signature": map[string]any{"key_id": 7, "signature": "c2ln"}})
	f.add(kindAccountStopped, 0, dOthStop("owner", "2026-11-01T03:00:00Z", false, dOthStopUnsigned))
	f.add(kindAccountResumed, 0, map[string]any{"action": "resume", "decided_by": "owner", "lifts_sequence": 3, "changed_at": "2026-11-01T04:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "account.resumes.by:owner") != "2 [2 4]" {
		t.Errorf("account.resumes.by:owner %s", dOthGot(v, "account.resumes.by:owner"))
	}
	for name := range v {
		if strings.HasPrefix(name, "account.resumes.by:owner.") {
			t.Errorf("an owner's resume is split: %s", name)
		}
	}
}

// D-counting-19: an account.change value that is not text (an object or a
// number) gives no .to figure and no at_end figure.
func TestCaseD_Counting19_NonTextValueIsNotNamed(t *testing.T) {
	var f dOthFeed
	f.add(kindAccountChanged, 0, map[string]any{"action": "setting.owner_reads", "value": map[string]any{"allowed": true}, "decided_by": "owner", "changed_at": "2026-11-01T01:00:00Z"})
	f.add(kindAccountChanged, 0, map[string]any{"action": "setting.verdifax_stop", "value": 5, "decided_by": "owner", "changed_at": "2026-11-01T02:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "account.changed") != "2 [1 2]" || dOthGot(v, "account.changed.action:setting.owner_reads") != "1 [1]" {
		t.Errorf("figures %v", v)
	}
	for name := range v {
		if strings.HasPrefix(name, "account.changed.to:") || strings.HasPrefix(name, "account.setting.at_end:") {
			t.Errorf("a value that is not text is named: %s", name)
		}
	}
}

// D-counting-23 (NOT-LIVE: the "at or before" wording is the patent text's;
// the live rule, count.go:273, takes changes strictly before to). This pins
// the live behaviour: a setting change sealed exactly at to is not the one
// in force at the end.
func TestCaseD_Counting23_LiveSettingAtEndTakesChangesStrictlyBefore(t *testing.T) {
	var f dOthFeed
	f.add(kindAccountChanged, 0, map[string]any{"action": "setting.owner_reads", "value": "allowed", "decided_by": "owner", "changed_at": "2026-11-01T01:00:00Z"})
	f.add(kindAccountChanged, 0, map[string]any{"action": "setting.owner_reads", "value": "blocked", "decided_by": "owner", "changed_at": "2026-11-02T00:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "account.setting.at_end:setting.owner_reads:allowed") != "1 [1]" || dOthGot(v, "account.setting.at_end:setting.owner_reads:blocked") != "absent" {
		t.Errorf("figures %v", v)
	}
}

// D-counting-27: a code part with a non-ASCII letter writes each of its
// bytes as an underscore.
func TestCaseD_Counting27_NonASCIICodeBytesBecomeUnderscores(t *testing.T) {
	var f dOthFeed
	f.add(kindRunRefused, 1, map[string]any{"run_id": 1, "deny_receipt": map[string]any{"deny_clock": "2026-11-01T01:00:00Z",
		"decision_reason_code": "CAFÉ", "hash": hashOf(901)}})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "runs.refused.code:caf__") != "1 [1]" {
		t.Errorf("figures %v, want runs.refused.code:caf__", v)
	}
	if got := codePart("café"); got != "caf__" {
		t.Errorf("codePart(café) = %q", got)
	}
}

// D-counting-30: an empty decider is written "unstated".
func TestCaseD_Counting30_EmptyDeciderIsUnstated(t *testing.T) {
	var f dOthFeed
	f.add(kindKeyRevoked, 0, map[string]any{"format": "verdifax.key-change.v2", "decided_by": "", "changed_at": "2026-11-01T01:00:00Z"})
	f.add(kindRunDeleted, 3, map[string]any{"run_id": 3, "changed_at": "2026-11-01T02:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "keys.revoked.by:unstated") != "1 [1]" || dOthGot(v, "runs.deleted.by:unstated") != "1 [2]" {
		t.Errorf("figures %v", v)
	}
}

// D-counting-34: a refusal by an attestation gap receipt is counted under
// runs.refused.receipt:attestation_gap_receipt.
// D-counting-36: a halt by a macc or aivp_t4 halt receipt is counted under
// that receipt kind.
func TestCaseD_Counting34and36_ReceiptKinds(t *testing.T) {
	var f dOthFeed
	f.add(kindRunRefused, 1, map[string]any{"run_id": 1, "attestation_gap_receipt": map[string]any{"gap_clock": "2026-11-01T01:00:00Z",
		"decision_reason_code": "ATTESTATION_GAP", "hash": hashOf(901)}})
	f.add(kindRunHalted, 2, map[string]any{"run_id": 2, "macc_halt_receipt": map[string]any{"halt_clock": "2026-11-01T02:00:00Z",
		"halt_reason_code": "MACC_CUMULATIVE_BUDGET_EXCEEDED", "hash": hashOf(902)}})
	f.add(kindRunHalted, 3, map[string]any{"run_id": 3, "aivp_t4_halt_receipt": map[string]any{"halt_clock": "2026-11-01T03:00:00Z",
		"halt_reason_code": "AIVP_T4_CONTRADICTION", "hash": hashOf(903)}})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	for name, want := range map[string]string{
		"runs.refused.receipt:attestation_gap_receipt": "1 [1]", // D-counting-34
		"runs.halted.receipt:macc_halt_receipt":        "1 [2]", // D-counting-36
		"runs.halted.receipt:aivp_t4_halt_receipt":     "1 [3]", // D-counting-36
		"runs.halted": "2 [2 3]",
	} {
		if got := dOthGot(v, name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

// D-counting-40: an unsigned policy change (null or no signature) on a key
// chain gives no .signed figure and chain:key.
func TestCaseD_Counting40_UnsignedKeyChainPolicyChange(t *testing.T) {
	var f dOthFeed
	f.add(kindPolicyChanged, 0, map[string]any{"chain_id": "key-12", "activated_at": "2026-11-01T01:00:00Z", "signature": nil})
	f.add(kindPolicyChanged, 0, map[string]any{"chain_id": "key-13", "activated_at": "2026-11-01T02:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "policy.changed.chain:key") != "2 [1 2]" || dOthGot(v, "policy.changed.signed") != "absent" || dOthGot(v, "policy.changed.chain:account") != "absent" {
		t.Errorf("figures %v", v)
	}
}

// D-counting-42: keys.revoked.by and approvers.revoked.by count by decider.
// D-counting-44: runs.unpublished.by counts by decider.
// D-counting-48: signoff.target_passed.result:record is counted.
func TestCaseD_Counting42and44and48_ByDeciderAndResultKind(t *testing.T) {
	var f dOthFeed
	f.add(kindKeyRevoked, 0, map[string]any{"format": "verdifax.key-change.v2", "decided_by": "verdifax_admin", "changed_at": "2026-11-01T01:00:00Z"})
	f.add(kindApproverRevoked, 0, map[string]any{"format": "verdifax.key-change.v2", "decided_by": "owner", "changed_at": "2026-11-01T02:00:00Z"})
	f.add(kindRunUnpublished, 4, map[string]any{"format": "verdifax.run-publication.v2", "decided_by": "verdifax_admin", "changed_at": "2026-11-01T03:00:00Z"})
	f.add(kindRunUnpublished, 5, map[string]any{"format": "verdifax.run-publication.v1", "changed_at": "2026-11-01T04:00:00Z"})
	f.add(kindTargetPassed, 6, map[string]any{"result_kind": "record", "stated_at": "2026-11-01T05:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	for name, want := range map[string]string{
		"keys.revoked.by:verdifax_admin":      "1 [1]", // D-counting-42
		"approvers.revoked.by:owner":          "1 [2]", // D-counting-42
		"runs.unpublished.by:verdifax_admin":  "1 [3]", // D-counting-44
		"runs.unpublished.by:owner":           "1 [4]", // D-counting-44
		"runs.unpublished":                    "2 [3 4]",
		"signoff.target_passed.result:record": "1 [5]", // D-counting-48
		"signoff.target_passed":               "1 [5]",
	} {
		if got := dOthGot(v, name); got != want {
			t.Errorf("%s = %s, want %s", name, got, want)
		}
	}
}

// D-counting-50: a deleted event before the first or after the last placed
// event is not counted; one between them is.
func TestCaseD_Counting50_DeletedEventsOutsideThePlacedSpan(t *testing.T) {
	var f dOthFeed
	f.deleted(kindRunRefused, 1)
	f.add(kindRunSealed, 2, dOthSealed(2, "2026-11-01T01:00:00Z", false, nil))
	mid := f.deleted(kindRunHalted, 3)
	f.add(kindRunSealed, 4, dOthSealed(4, "2026-11-01T02:00:00Z", false, nil))
	f.deleted(kindRunFailed, 5)
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if got := dOthGot(v, "events.record_deleted.unplaced"); got != fmt.Sprintf("1 [%d]", mid) {
		t.Errorf("events.record_deleted.unplaced = %s, want only the event between the placed ones", got)
	}
}

// D-counting-52: a result requiring a sign-off with none sealed before to
// is counted under results.signoff_required.none_in_force.
func TestCaseD_Counting52_RequiredResultWithNoSignOffBeforeTheEnd(t *testing.T) {
	var f dOthFeed
	f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, nil))
	f.add(kindRunSealed, 2, dOthSealed(2, "2026-11-01T01:00:00Z", true, nil))
	f.add(kindRunSealed, 3, dOthSealed(3, "2026-11-01T01:00:00Z", false, nil))
	f.add(kindSignOffRecorded, 2, dOthSignOff("record", 2, "approve", "2026-11-01T02:00:00Z"))
	f.add(kindSignOffRecorded, 1, dOthSignOff("record", 1, "approve", "2026-11-02T00:30:00Z"))
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if dOthGot(v, "results.signoff_required.none_in_force") != "1 [1]" || dOthGot(v, "results.decision_in_force.approve") != "1 [2]" {
		t.Errorf("figures %v", v)
	}
}

// D-counting-54: a result whose run was deleted before to is left out of
// the decision figures; one deleted after to stays in.
func TestCaseD_Counting54_DeletedResultLeavesTheDecisionFigures(t *testing.T) {
	var f dOthFeed
	f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, nil))
	f.add(kindRunSealed, 2, dOthSealed(2, "2026-11-01T01:00:00Z", true, nil))
	f.add(kindRunDeleted, 1, map[string]any{"run_id": 1, "decided_by": "owner", "changed_at": "2026-11-01T03:00:00Z"})
	f.add(kindRunDeleted, 2, map[string]any{"run_id": 2, "decided_by": "owner", "changed_at": "2026-11-02T00:30:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if got := dOthGot(v, "results.signoff_required.none_in_force"); got != "1 [2]" {
		t.Errorf("none_in_force = %s, want only run 2 (deleted after the end)", got)
	}
}

// D-counting-56: response_times.results_deleted is a figure of the summary.
func TestCaseD_Counting56_ResultsDeletedIsCounted(t *testing.T) {
	var f dOthFeed
	seq := f.add(kindRunSealed, 1, dOthSealed(1, "2026-11-01T01:00:00Z", true, nil))
	f.add(kindRunDeleted, 1, map[string]any{"run_id": 1, "decided_by": "owner", "changed_at": "2026-11-01T03:00:00Z"})
	v := dOthValues(t, CountingRules, f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if got := dOthGot(v, "response_times.results_deleted"); got != fmt.Sprintf("1 [%d]", seq) {
		t.Errorf("response_times.results_deleted = %s", got)
	}
}

// D-counting-57: the response-time figures are the same under v1, v2 and v3.
func TestCaseD_Counting57_ResponseTimeFiguresAreTheSameUnderEveryRules(t *testing.T) {
	rt := func(rules string) string {
		var parts []string
		for name, f := range dOthValues(t, rules, vectorFeed(), vectorFrom, vectorTo, vectorHead) {
			if strings.HasPrefix(name, "response_times.") {
				parts = append(parts, fmt.Sprintf("%s=%d%v", name, f.Value, f.Sequences))
			}
		}
		sortStrings(parts)
		return strings.Join(parts, "\n")
	}
	v3 := rt(CountingRules)
	if v3 == "" {
		t.Fatal("the vector gives no response-time figure")
	}
	for _, rules := range []string{CountingRulesV1, CountingRulesV2} {
		if got := rt(rules); got != v3 {
			t.Errorf("%s response-time figures differ from v3:\n%s\nvs\n%s", rules, got, v3)
		}
	}
}

func sortStrings(s []string) {
	for i := 1; i < len(s); i++ {
		for j := i; j > 0 && s[j] < s[j-1]; j-- {
			s[j], s[j-1] = s[j-1], s[j]
		}
	}
}

// D-counting-58: a feed holding an event of a kind the rules do not read is
// refused as a whole; each of the 22 live kinds is read today.
func TestCaseD_Counting58_EveryLiveKindIsReadAndAnUnknownOneRefused(t *testing.T) {
	clock := "2026-11-01T01:00:00Z"
	live := map[string]map[string]any{
		"run.refused":           {"run_id": 1, "deny_receipt": map[string]any{"deny_clock": clock, "decision_reason_code": "X", "hash": hashOf(1)}},
		"run.halted":            {"run_id": 1, "ccv_halt_receipt": map[string]any{"halt_clock": clock, "halt_reason_code": "X", "hash": hashOf(1)}},
		"run.failed":            {"run_id": 1, "failure_receipt": map[string]any{"fail_clock": clock, "failed_stage": "SEAL", "error_class": "X", "hash": hashOf(1)}},
		"run.sealed":            {"run_id": 1, "sealed_at": clock},
		"policy.changed":        {"chain_id": "account-1", "activated_at": clock},
		"signoff.recorded":      {"decision": "approve", "target": map[string]any{"kind": "record", "run_id": 1}, "recorded_at": clock},
		"approver.registered":   {"changed_at": clock},
		"approver.revoked":      {"changed_at": clock},
		"key.created":           {"changed_at": clock},
		"key.revoked":           {"changed_at": clock},
		"run.published":         {"changed_at": clock},
		"run.unpublished":       {"changed_at": clock},
		"chain.gap":             {"recorded_at": clock},
		"chain.interrupted":     {"recorded_at": clock},
		"account.changed":       {"action": "setting.owner_reads", "value": "allowed", "changed_at": clock},
		"run.deleted":           {"run_id": 1, "changed_at": clock},
		"account.stopped":       {"action": "stop", "changed_at": clock},
		"account.resumed":       {"action": "resume", "lifts_sequence": 1, "changed_at": clock},
		"setup.changed":         {"changed_at": clock},
		"review.due":            {"stated_at": clock},
		"signoff.target_passed": {"result_kind": "record", "stated_at": clock},
		"signoff.refused":       {"refused_at": clock},
	}
	if len(live) != 22 {
		t.Fatalf("%d live kinds listed, want 22", len(live))
	}
	for kind, entry := range live {
		var f dOthFeed
		f.add(kind, 1, entry)
		if _, err := Summarize(f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z")); err != nil {
			t.Errorf("live kind %s is not read: %v", kind, err)
		}
	}
	var f dOthFeed
	f.add(kindRunSealed, 1, dOthSealed(1, clock, false, nil))
	f.add("run.mystery", 2, map[string]any{"changed_at": clock})
	_, err := Summarize(f.events, dOthFrom, dOthTo, f.head("2026-11-02T01:00:00Z"))
	if err == nil || !strings.Contains(err.Error(), "its kind is not one these counting rules read") {
		t.Errorf("an unknown kind: %v, want the whole count refused", err)
	}
}

// D-counting-62: plain words exist for the figure families the shared
// vector does not hold.
func TestCaseD_Counting62_WordsForFamiliesOutsideTheVector(t *testing.T) {
	for _, name := range []string{"runs.unpublished", "runs.unpublished.by:owner", "keys.revoked", "keys.revoked.by:verdifax_admin",
		"approvers.revoked", "approvers.revoked.by:owner", "policy.changed.chain:key", "results.signoff_required.none_in_force",
		"response_times.results_deleted", "signoff.target_passed.result:record", "account.changed.by:unstated"} {
		w := FigureWords(name)
		if w == name || strings.HasPrefix(w, "response_times.") || strings.Contains(w, name) {
			t.Errorf("figure %s has no plain words: %q", name, w)
		}
	}
	if w := FigureWords("keys.revoked.by:unstated"); !strings.Contains(w, "a decider the record does not state") {
		t.Errorf("by:unstated words %q", w)
	}
}
