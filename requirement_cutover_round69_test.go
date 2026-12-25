package main

import (
	"encoding/json"
	"os"
	"reflect"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// Round 69, N59. A record with no hardware_requirement, or no
// program_requirement, read as "built before the field existed" whatever its
// date. A record the hosted service (log key 3) logged at or after the cutover
// of a field must carry it. The cutovers are zero until they are measured
// from production, which turns the check off; these tests set their own
// through recordOptions, as the tombstone cutover's tests set theirs through
// jobOptions.

const (
	round69HardwareRow = "execution_record_hardware_requirement"
	round69ProgramRow  = "execution_record_program_requirement"
)

// round69Row returns the report's rows of one name.
func round69Rows(r *Report, name string) []HashCheck {
	var out []HashCheck
	for _, c := range r.Categories {
		if c.Name == name {
			out = append(out, c)
		}
	}
	return out
}

// round69FailedRows names every artifact and category row that failed.
func round69FailedRows(r *Report) []string {
	var out []string
	for _, c := range append(append([]HashCheck{}, r.Artifacts...), r.Categories...) {
		if !c.Match {
			out = append(out, c.Name)
		}
	}
	return out
}

// round69MustFailByName requires the row of one requirement to fail because
// the field is absent, naming the field and the two times.
func round69MustFailByName(t *testing.T, what string, r *Report, row, field string, loggedAt, since int64) {
	t.Helper()
	rows := round69Rows(r, row)
	if len(rows) != 1 || rows[0].Match || rows[0].Recorded != "absent" {
		t.Fatalf("%s: want one failed %s row recorded as absent, got %+v", what, row, rows)
	}
	for _, want := range []string{"error: ", field, "logged by the Verdifax API at " + utc(loggedAt), "at or after " + utc(since), "it carries none"} {
		if !strings.Contains(rows[0].Computed, want) {
			t.Fatalf("%s: the %s row does not say %q: %s", what, row, want, rows[0].Computed)
		}
	}
	if r.AllPassed || r.VerdictTier != "FAILED" || !exitShouldFail(r, false, true) || !exitShouldFail(r, false, false) {
		t.Fatalf("%s: the record must FAIL with exit 1: tier=%s all_passed=%v", what, r.VerdictTier, r.AllPassed)
	}
}

// round69CurrentRecord is a record as the hosted service seals one today, on
// a test log whose entry signer stands in for the hosted service's log key:
// the orchestrator's own record of December 17, 2026, which discloses its
// hardware requirement, given the program requirement the server has sealed
// since v0.50.0, then both its entries logged 20 seconds after its clock.
func round69CurrentRecord(t *testing.T) (*artifacts.AuditBundle, *testLog, recordOptions) {
	t.Helper()
	raw, readErr := os.ReadFile("testdata/hardware-requirement/orchestrator-requirement-run.json")
	if readErr != nil {
		t.Fatal(readErr)
	}
	b, decodeErr := decodeBundle(raw)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	if b.ExecutionRecord == nil || b.ExecutionRecord.HardwareRequirement == nil {
		t.Fatal("setup: the fixture discloses no hardware requirement")
	}
	b.ExecutionRecord.ProgramRequirement = &artifacts.ProgramRequirement{Value: artifacts.ProgramCheckRequired, Source: artifacts.ProgramSourceDefault}
	l := fixedTestLog(t)
	l.install(t)
	l.integratedTime = clockOf(t, b).Add(20 * time.Second).Unix()
	b.PoteProof.LedgerBackend = "rekor"
	anchorRun(t, l, b)
	anchorRecord(t, l, b)
	return b, l, recordOptions{hostedLogKey: signerFingerprint(t, l.signer)}
}

// round69Without is b as the hosted service would have sealed and logged it
// without the named fields: the record entry is made again for the record as
// it now stands, so nothing but the missing field is wrong with it.
func round69Without(t *testing.T, l *testLog, b *artifacts.AuditBundle, hardware, program bool) *artifacts.AuditBundle {
	t.Helper()
	c := cloneBundle(t, b)
	if hardware {
		c.ExecutionRecord.HardwareRequirement = nil
	}
	if program {
		c.ExecutionRecord.ProgramRequirement = nil
	}
	l.integratedTime = c.RekorAnchor.IntegratedTime
	anchorRecord(t, l, c)
	return c
}

func round69MustBeComplete(t *testing.T, what string, r *Report) {
	t.Helper()
	if !completeRecordAnchored(r) || r.VerdictTier != "VERIFIED_ANCHORED" || exitShouldFail(r, false, false) {
		t.Fatalf("%s must be COMPLETE RECORD ANCHORED, exit 0: tier=%s coverage=%s failed rows=%v cross=%v entry=%+v",
			what, r.VerdictTier, r.RecordCoverage, round69FailedRows(r), r.CrossChecks, r.EntryAuth)
	}
}

func TestRequirementCutoverProblem(t *testing.T) {
	const since = int64(1797600000)
	for name, c := range map[string]struct {
		present  bool
		since    int64
		hosted   bool
		loggedAt int64
		fails    bool
	}{
		"no cutover":                         {false, 0, true, since + 10, false},
		"field present":                      {true, since, true, since + 10, false},
		"not logged by the hosted service":   {false, since, false, since + 10, false},
		"logged the second before":           {false, since, true, since - 1, false},
		"logged at the cutover":              {false, since, true, since, true},
		"logged after the cutover":           {false, since, true, since + 86400, true},
		"present and not hosted":             {true, since, false, since + 10, false},
		"no cutover and no public-log entry": {false, 0, false, 0, false},
	} {
		got := requirementCutoverProblem("hardware requirement", "hardware_requirement", c.present, c.since, c.hosted, c.loggedAt)
		if (got != "") != c.fails {
			t.Errorf("%s: %q", name, got)
		}
		if c.fails && got != "hardware requirement: this record was logged by the Verdifax API at "+utc(c.loggedAt)+", at or after "+utc(since)+
			", since when the Verdifax API seals hardware_requirement into the execution record of every run, and it carries none: "+
			"it was rewritten, or it was sealed without the requirement it ran under" {
			t.Errorf("%s: the message reads %q", name, got)
		}
	}
}

// The record as sealed today verifies with the cutovers set; with either
// field missing it fails on that field's check by name, and on nothing else.
func TestHostedRecordWithoutARequirementFailsAfterItsCutover(t *testing.T) {
	b, l, opts := round69CurrentRecord(t)
	loggedAt := b.RekorAnchor.IntegratedTime
	opts.hardwareRequirementSince, opts.programRequirementSince = loggedAt, loggedAt
	round69MustBeComplete(t, "the record with both requirements", verifyWith(b, opts))

	for name, c := range map[string]struct {
		hardware, program bool
		rows              []string
	}{
		"no hardware_requirement": {true, false, []string{round69HardwareRow}},
		"no program_requirement":  {false, true, []string{round69ProgramRow}},
		"neither":                 {true, true, []string{round69HardwareRow, round69ProgramRow}},
	} {
		stripped := round69Without(t, l, b, c.hardware, c.program)
		// Today, and with the cutovers at zero, such a record verifies:
		// the gap N59 names.
		round69MustBeComplete(t, name+", no cutover", verifyWith(stripped, recordOptions{hostedLogKey: opts.hostedLogKey}))
		r := verifyWith(stripped, opts)
		if c.hardware {
			round69MustFailByName(t, name, r, round69HardwareRow, "hardware_requirement", loggedAt, loggedAt)
		}
		if c.program {
			round69MustFailByName(t, name, r, round69ProgramRow, "program_requirement", loggedAt, loggedAt)
		}
		if got := round69FailedRows(r); !reflect.DeepEqual(got, c.rows) {
			t.Errorf("%s: failed rows %v, want only %v", name, got, c.rows)
		}
		if len(r.CrossChecks) > 0 || !r.BundleAnchor.Match || !r.LeafBinding.Match || !r.EntryAuth.Match {
			t.Errorf("%s: another check failed: cross=%v record entry=%+v leaf=%+v entry=%+v", name, r.CrossChecks, r.BundleAnchor, r.LeafBinding, r.EntryAuth)
		}
		out := captureHumanReport(t, stripped, r)
		for _, row := range c.rows {
			if !strings.Contains(out, "✗  "+row) || !strings.Contains(out, "computed: error: ") {
				t.Errorf("%s: the report does not show the failed %s check:\n%s", name, row, out)
			}
		}
	}
}

// Each cutover is its own: a field's cutover later than the record's entry
// leaves that field's absence as it reads today.
func TestEachRequirementHasItsOwnCutover(t *testing.T) {
	b, l, opts := round69CurrentRecord(t)
	loggedAt := b.RekorAnchor.IntegratedTime
	stripped := round69Without(t, l, b, true, true)

	hardwareOnly := opts
	hardwareOnly.hardwareRequirementSince, hardwareOnly.programRequirementSince = loggedAt, loggedAt+1
	r := verifyWith(stripped, hardwareOnly)
	round69MustFailByName(t, "hardware cutover reached", r, round69HardwareRow, "hardware_requirement", loggedAt, loggedAt)
	if rows := round69Rows(r, round69ProgramRow); len(rows) != 0 {
		t.Fatalf("the program cutover is later than the entry, so its check must not run: %+v", rows)
	}

	programOnly := opts
	programOnly.hardwareRequirementSince, programOnly.programRequirementSince = 0, loggedAt-3600
	r = verifyWith(stripped, programOnly)
	round69MustFailByName(t, "program cutover reached", r, round69ProgramRow, "program_requirement", loggedAt, loggedAt-3600)
	if rows := round69Rows(r, round69HardwareRow); len(rows) != 0 {
		t.Fatalf("the hardware cutover is off, so its check must not run: %+v", rows)
	}
}

// An earlier record keeps its verdict: one logged the second before the
// cutovers, with neither field, verifies exactly as with no cutover.
func TestRecordLoggedBeforeTheCutoversKeepsVerifying(t *testing.T) {
	b, l, opts := round69CurrentRecord(t)
	stripped := round69Without(t, l, b, true, true)
	want := verifyWith(stripped, recordOptions{hostedLogKey: opts.hostedLogKey})
	opts.hardwareRequirementSince, opts.programRequirementSince = b.RekorAnchor.IntegratedTime+1, b.RekorAnchor.IntegratedTime+1
	got := verifyWith(stripped, opts)
	round69MustBeComplete(t, "a record logged before the cutovers", got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the report differs from the one with no cutover:\n%+v\n%+v", got, want)
	}
}

// A self-hosted record keeps its verdict: one whose entries the hosted
// service's log key did not sign, and one on no public log, are not held to
// the cutovers.
func TestSelfHostedRecordsAreNotHeldToTheCutovers(t *testing.T) {
	b, l, opts := round69CurrentRecord(t)
	stripped := round69Without(t, l, b, true, true)
	want := verifyWith(stripped, recordOptions{hostedLogKey: opts.hostedLogKey})
	// The same entries read with the hosted service's real key pinned as
	// the hosted key: the test signer is then another deployment's key.
	other := recordOptions{hostedLogKey: verdifaxLogSigningKey3Fingerprint, hardwareRequirementSince: 1, programRequirementSince: 1}
	got := verifyWith(stripped, other)
	round69MustBeComplete(t, "a record logged by another deployment's key", got)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("the report differs from the one with no cutover:\n%+v\n%+v", got, want)
	}

	// The orchestrator's own record on its mock ledger, as a test or
	// self-hosted deployment seals one, carries no program_requirement.
	raw, readErr := os.ReadFile("testdata/hardware-requirement/orchestrator-requirement-run.json")
	if readErr != nil {
		t.Fatal(readErr)
	}
	mock, decodeErr := decodeBundle(raw)
	if decodeErr != nil {
		t.Fatal(decodeErr)
	}
	mock.ExecutionRecord.HardwareRequirement = nil
	mock.BundleAnchor.AnchoredDigest = artifacts.ComputeAnchoredRecordDigest(mock)
	mock.BundleAnchor.LeafHashHex = artifacts.ComputeBundleLeafHash(mock.Envelope.EnvelopeID, mock.BundleAnchor.AnchoredDigest)
	wantMock := verifyWith(mock, recordOptions{hostedLogKey: opts.hostedLogKey})
	for _, hosted := range []string{opts.hostedLogKey, verdifaxLogSigningKey3Fingerprint} {
		gotMock := verifyWith(mock, recordOptions{hostedLogKey: hosted, hardwareRequirementSince: 1, programRequirementSince: 1})
		if !reflect.DeepEqual(gotMock, wantMock) || len(round69Rows(gotMock, round69HardwareRow))+len(round69Rows(gotMock, round69ProgramRow)) != 0 {
			t.Fatalf("a record on no public log must read as with no cutover: tier=%s rows=%v", gotMock.VerdictTier, round69FailedRows(gotMock))
		}
	}
	if wantMock.VerdictTier != "SELF_CONSISTENT_NOT_ANCHORED" || !wantMock.AllPassed {
		t.Fatalf("setup: the mock-ledger record reads %s, all_passed=%v, failed rows %v, cross %v", wantMock.VerdictTier, wantMock.AllPassed, round69FailedRows(wantMock), wantMock.CrossChecks)
	}
}

// The forgery N59 asks for: a genuine current record with each field removed
// and every hash the record itself determines recomputed, its signed
// public-log entries left as they are (a forger cannot sign as the hosted
// service). It fails on the field's check by name once the cutover is set.
func TestForgedRecordWithARequirementRemovedFailsByName(t *testing.T) {
	b, _, opts := round69CurrentRecord(t)
	loggedAt := b.RekorAnchor.IntegratedTime
	opts.hardwareRequirementSince, opts.programRequirementSince = loggedAt-60, loggedAt-60
	for name, c := range map[string]struct {
		key, field, row string
	}{
		"hardware_requirement removed": {"hardware_requirement", "hardware_requirement", round69HardwareRow},
		"program_requirement removed":  {"program_requirement", "program_requirement", round69ProgramRow},
	} {
		genuine, marshalErr := json.Marshal(b)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		var doc map[string]json.RawMessage
		if decodeErr := json.Unmarshal(genuine, &doc); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		var record map[string]json.RawMessage
		if decodeErr := json.Unmarshal(doc["execution_record"], &record); decodeErr != nil {
			t.Fatal(decodeErr)
		}
		if _, carried := record[c.key]; !carried {
			t.Fatalf("setup: the genuine record carries no %s", c.key)
		}
		delete(record, c.key)
		doc["execution_record"], marshalErr = json.Marshal(record)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		edited, marshalErr := json.Marshal(doc)
		if marshalErr != nil {
			t.Fatal(marshalErr)
		}
		// Every hash the record determines: the sections and the bundle
		// hash by the tamper test's own forger, then the anchored record
		// digest and the leaf it gives, which the forger also writes.
		forged, decodeErr := decodeBundle(tamperRecompute(edited))
		if decodeErr != nil {
			t.Fatal(decodeErr)
		}
		forged.BundleAnchor.AnchoredDigest = artifacts.ComputeAnchoredRecordDigest(forged)
		forged.BundleAnchor.LeafHashHex = artifacts.ComputeBundleLeafHash(forged.Envelope.EnvelopeID, forged.BundleAnchor.AnchoredDigest)

		// With no cutover the forgery already fails, on the record's
		// public-log entry alone, and no check names the missing field.
		before := verifyWith(forged, recordOptions{hostedLogKey: opts.hostedLogKey})
		if before.AllPassed || len(round69Rows(before, c.row)) != 0 || len(round69FailedRows(before)) != 0 {
			t.Fatalf("%s, no cutover: all_passed=%v failed rows=%v", name, before.AllPassed, round69FailedRows(before))
		}
		r := verifyWith(forged, opts)
		round69MustFailByName(t, name, r, c.row, c.field, loggedAt, loggedAt-60)
		if got := round69FailedRows(r); !reflect.DeepEqual(got, []string{c.row}) {
			t.Errorf("%s: failed rows %v, want only %s", name, got, c.row)
		}
	}
}

// A record with no execution record at all carries neither requirement.
func TestHostedRecordWithNoExecutionRecordFailsBothChecks(t *testing.T) {
	b, _, opts := round69CurrentRecord(t)
	loggedAt := b.RekorAnchor.IntegratedTime
	b.ExecutionRecord = nil
	if rows := round69FailedRows(verifyWith(b, recordOptions{hostedLogKey: opts.hostedLogKey})); len(rows) != 0 {
		t.Fatalf("setup: with no cutover no row fails, got %v", rows)
	}
	opts.hardwareRequirementSince, opts.programRequirementSince = loggedAt, loggedAt
	r := verifyWith(b, opts)
	round69MustFailByName(t, "no execution record", r, round69HardwareRow, "hardware_requirement", loggedAt, loggedAt)
	round69MustFailByName(t, "no execution record", r, round69ProgramRow, "program_requirement", loggedAt, loggedAt)
}

// A genuine production record, logged by the hosted service's own key 3 on
// November 22, 2026, before either field existed: it carries neither. Held
// to a cutover at its entry's time it fails on both checks by name; held to
// one a second later it keeps the verdict it has today.
func TestGenuineKey3RecordAtAndBeforeACutover(t *testing.T) {
	const path = "testdata/round64/run-5208-data-use.json"
	b := cbvLoad(t, path)
	r := verify(b)
	if r.VerdictTier != "VERIFIED_ANCHORED" || r.EntryAuth.SignerFingerprint != verdifaxLogSigningKey3Fingerprint {
		t.Fatalf("setup: %s reads %s, logged by %s", path, r.VerdictTier, r.EntryAuth.SignerName)
	}
	loggedAt := b.RekorAnchor.IntegratedTime
	at := recordOptions{hostedLogKey: verdifaxLogSigningKey3Fingerprint, hardwareRequirementSince: loggedAt, programRequirementSince: loggedAt}
	failed := verifyWith(b, at)
	round69MustFailByName(t, "key 3 record at the cutover", failed, round69HardwareRow, "hardware_requirement", loggedAt, loggedAt)
	round69MustFailByName(t, "key 3 record at the cutover", failed, round69ProgramRow, "program_requirement", loggedAt, loggedAt)

	later := recordOptions{hostedLogKey: verdifaxLogSigningKey3Fingerprint, hardwareRequirementSince: loggedAt + 1, programRequirementSince: loggedAt + 1}
	if got := verifyWith(b, later); !reflect.DeepEqual(got, r) {
		t.Fatalf("a record logged before the cutovers must read as it does today:\n%+v\n%+v", got, r)
	}
}

// With the cutovers this build pins, every record and forgery in the
// repository reads exactly as with no cutover at all: while they are zero
// the check is off, and once they are set no earlier record may change.
func TestPinnedRequirementCutoversChangeNoFixture(t *testing.T) {
	if hardwareRequirementSince == 0 && programRequirementSince == 0 {
		t.Log("both cutovers are zero: the check is off")
	} else {
		t.Logf("the cutovers are set: hardware_requirement %d, program_requirement %d", hardwareRequirementSince, programRequirementSince)
	}
	checked := 0
	for _, f := range fixtureVerdicts {
		raw, readErr := os.ReadFile(f.path)
		if readErr != nil {
			t.Fatal(readErr)
		}
		if isReceiptDocument(raw) {
			continue
		}
		b, decodeErr := decodeBundle(raw)
		if decodeErr != nil {
			continue
		}
		checked++
		pinned, off := verify(b), verifyWith(b, recordOptions{hostedLogKey: verdifaxLogSigningKey3Fingerprint})
		if !reflect.DeepEqual(pinned, off) {
			t.Errorf("%s: the pinned cutovers change its report: tier %s, with no cutover %s", f.path, pinned.VerdictTier, off.VerdictTier)
		}
	}
	if checked < 20 {
		t.Fatalf("only %d record fixtures were read", checked)
	}
}
