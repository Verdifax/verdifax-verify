package main

// Case list group A (business-records/case-list/A-record-core.md): one test
// for each verifier row that had none. Each test checks the "Right answer"
// column against the verifier as it stands in the working tree. A row whose
// test shows another answer is in caselist_a_open_test.go, which runs only
// with -tags caselist_open.

import (
	"bytes"
	"math"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

func caLoadMock(t *testing.T) []byte {
	t.Helper()
	raw, err := os.ReadFile("testdata/round7/orchestrator-e2e-v6-mock.json")
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

// A-aer-11: a record of the pote.v1 proof kind (older, mock ledger) is
// recomputed with the v1 recipe: the genuine record's pote_proof row
// matches, and the v2 recipe over the same fields would not.
func TestCaseA_Aer11_PoteV1RecordUsesTheV1Recipe(t *testing.T) {
	b := loadRound7(t, "orchestrator-e2e-v6-mock.json")
	if b.PoteProof.Kind != "verdifax.artifact.pote.v1" {
		t.Fatalf("setup: the fixture is %q", b.PoteProof.Kind)
	}
	if got := artifacts.RecomputePoteProofHash(b.PoteProof); got != b.PoteProof.Hash {
		t.Fatalf("A-aer-11: the v1 recipe recomputes %s, the record holds %s", got, b.PoteProof.Hash)
	}
	asV2 := b.PoteProof
	asV2.Kind = "verdifax.artifact.pote.v2"
	if artifacts.RecomputePoteProofHash(asV2) == b.PoteProof.Hash {
		t.Fatal("A-aer-11: the v2 recipe must give another hash, or the test proves nothing")
	}
	r := verify(b)
	found := false
	for _, c := range r.Artifacts {
		if c.Name == "pote_proof" {
			found = true
			if !c.Match {
				t.Fatalf("A-aer-11: pote_proof row: %+v", c)
			}
		}
	}
	if !found || exitShouldFail(r, false, true) {
		t.Fatalf("A-aer-11: the genuine pote.v1 record must pass with --allow-unanchored: found=%t tier=%s", found, r.VerdictTier)
	}
	// A changed field under the v1 recipe fails the row.
	b.PoteProof.ExecutionTraceHash = strings.Repeat("0", 64)
	for _, c := range verify(b).Artifacts {
		if c.Name == "pote_proof" && c.Match {
			t.Fatal("A-aer-11: a changed pote.v1 field must fail the row")
		}
	}
}

// A-aer-12: a record that says hardware_attested false but holds a real
// report hash, with aer_hash and proof_hash recomputed to match: the record
// and proof rows pass, and the execution_record_hardware row fails it.
func TestCaseA_Aer12_NotAttestedClaimWithARealReportHash(t *testing.T) {
	b := attestedRecordBundle(t)
	rec := b.ExecutionRecord
	rec.HardwareAttested = false
	var err error
	rec.AerHash, rec.ProofHash, err = artifacts.RecomputeExecutionRecord(*rec)
	if err != nil {
		t.Fatal(err)
	}
	b.FinalVFA.AerHash = rec.AerHash
	rows := map[string]HashCheck{}
	for _, c := range verifyExecutionRecord(b) {
		rows[c.Name] = c
	}
	for _, name := range []string{"execution_record", "execution_record_proof", "execution_record_binding"} {
		if !rows[name].Match {
			t.Fatalf("A-aer-12: %s must match, so only the hardware row can catch it: %+v", name, rows[name])
		}
	}
	if rows["execution_record_hardware"].Match {
		t.Fatalf("A-aer-12: hardware_attested false beside a real report hash must fail: %+v", rows["execution_record_hardware"])
	}
	if r := verify(b); r.AllPassed {
		t.Fatalf("A-aer-12: the record must fail: tier=%s", r.VerdictTier)
	}
}

// A-pre-09: a window row of exactly 1 or exactly 3600 is accepted.
// A-pre-10: a window row of 3601, "0600" or "+600" is refused.
func TestCaseA_Pre09and10_WindowRowBounds(t *testing.T) {
	for _, v := range []string{"1", "600", "3600"} {
		if n, err := parseAnchoringWindow(v); err != nil || n <= 0 {
			t.Errorf("A-pre-09: window %q: %d %v", v, n, err)
		}
	}
	for _, v := range []string{"3601", "0600", "+600", "0", "-1", "600.0", " 600", "1e3"} {
		if _, err := parseAnchoringWindow(v); err == nil {
			t.Errorf("A-pre-10: window %q must be refused", v)
		}
	}
	// End to end on a resealed genuine record.
	t.Run("A-pre-09", func(t *testing.T) {
		for _, w := range []string{"1", "3600"} {
			l := fixedTestLog(t)
			l.install(t)
			mustBeComplete(t, "window "+w, verify(resealAsV7(t, l, w, 0)))
		}
	})
	t.Run("A-pre-10", func(t *testing.T) {
		for _, w := range []string{"3601", "0600", "+600"} {
			l := fixedTestLog(t)
			l.install(t)
			r := verify(resealAsV7(t, l, w, 20*time.Second))
			mustFail(t, "window "+w, r)
		}
	})
}

// A-pre-13: the clock_epoch row of a run with no actor time is not
// compared; it is compared with nrep.signed_at when the table names an
// actor time.
func TestCaseA_Pre13_ClockEpochComparedOnlyWithAnActorTime(t *testing.T) {
	b := loadRound7(t, "run-238-intact.json")
	has := func(table map[string]string) (string, bool) {
		for _, row := range preAnchorDisplayedRows(b, table) {
			if row.name == "clock_epoch" {
				return row.displayed, true
			}
		}
		return "", false
	}
	if _, compared := has(map[string]string{"nrep_signed_at": "", "clock_epoch": "2026-01-01T00:00:00Z"}); compared {
		t.Fatal("A-pre-13: with no actor time the clock_epoch row must not be compared")
	}
	b.Nrep.SignedAt = "2026-12-07T00:00:00Z"
	if shown, compared := has(map[string]string{"nrep_signed_at": "2026-12-07T00:00:00Z"}); !compared || shown != b.Nrep.SignedAt {
		t.Fatalf("A-pre-13: with an actor time the row is compared with nrep.signed_at: %q %t", shown, compared)
	}
	// A genuine record with no actor signature passes the table check
	// whatever its clock_epoch reads, since nothing displays it.
	mock := loadRound7(t, "orchestrator-e2e-v6-mock.json")
	if v, _ := preAnchorValue(mock.PreAnchor, "nrep_signed_at"); v != "" {
		t.Skipf("the mock fixture has an actor time %q", v)
	}
	if r := verify(mock); !r.PreAnchor.Match {
		t.Fatalf("A-pre-13: the genuine record with no actor time: %+v", r.PreAnchor)
	}
}

// A-ba-07: the second entry exactly at the window's edges is accepted, and
// one second past either edge (window after the clock, or 5 minutes of skew
// before it) is refused.
func TestCaseA_Ba07_SecondEntryAtTheWindowEdges(t *testing.T) {
	const window = 600
	clockUnix := func(b *artifacts.AuditBundle) float64 {
		return float64(clockOf(t, b).UnixNano()) / 1e9
	}
	// Upper edge: run entry inside, record entry at the last second the
	// window holds, then one second later.
	for _, c := range []struct {
		name  string
		shift int64
		ok    bool
	}{{"at the window edge", 0, true}, {"one second past the window", 1, false}} {
		l := fixedTestLog(t)
		l.install(t)
		b := resealAsV7(t, l, "600", 20*time.Second)
		l.integratedTime = int64(math.Floor(clockUnix(b)+window)) + c.shift
		anchorRecord(t, l, b)
		r := verify(b)
		if c.ok {
			mustBeComplete(t, "record entry "+c.name, r)
		} else {
			mustFail(t, "record entry "+c.name, r)
			if !strings.Contains(r.EntryAuth.Reason, "entry of the record was logged at") {
				t.Fatalf("A-ba-07: the refusal must name the record entry: %+v", r.EntryAuth)
			}
		}
	}
	// Lower edge: both entries at the earliest second the skew allows, then
	// one second earlier.
	for _, c := range []struct {
		name  string
		shift int64
		ok    bool
	}{{"at the skew edge", 0, true}, {"one second before the skew edge", -1, false}} {
		l := fixedTestLog(t)
		l.install(t)
		b := resealAsV7(t, l, "600", 20*time.Second)
		l.integratedTime = int64(math.Ceil(clockUnix(b)-anchoringClockSkew.Seconds())) + c.shift
		anchorRun(t, l, b)
		anchorRecord(t, l, b)
		r := verify(b)
		if c.ok {
			mustBeComplete(t, "both entries "+c.name, r)
		} else {
			mustFail(t, "both entries "+c.name, r)
		}
	}
}

// A-ba-10: a bundle_anchor of an unknown kind or digest form fails.
func TestCaseA_Ba10_UnknownBundleAnchorKindOrForm(t *testing.T) {
	for name, edit := range map[string]func(a *artifacts.BundleAnchor){
		"kind": func(a *artifacts.BundleAnchor) { a.Kind = "verdifax.bundle_anchor.v9" },
		"form": func(a *artifacts.BundleAnchor) { a.DigestForm = "sha512" },
	} {
		l := fixedTestLog(t)
		l.install(t)
		b := resealAsV6(t, l)
		mustBeComplete(t, "control", verify(b))
		edit(b.BundleAnchor)
		c := verifyBundleAnchor(b)
		if c.Match || !strings.Contains(c.Reason, "this verifier knows") {
			t.Errorf("A-ba-10 unknown %s: %+v", name, c)
		}
		mustFail(t, "A-ba-10 unknown "+name, verify(b))
	}
}

// A-tamper-04: a record that verifies but cannot be decoded and re-encoded
// unchanged gives no result: exit 2, "no result". The judge here accepts
// the record as given and refuses any other bytes, which is what a record
// whose re-encoding changes its meaning would do.
func TestCaseA_Tamper04_RecordThatCannotBeReencoded(t *testing.T) {
	raw := caLoadMock(t)
	onlyTheOriginal := func(data []byte) tamperVerdict {
		return tamperVerdict{accepted: bytes.Equal(data, raw)}
	}
	for _, asJSON := range []bool{false, true} {
		var out bytes.Buffer
		code := runTamperTestOutput(&out, raw, onlyTheOriginal, false, asJSON)
		if code != 2 || !strings.Contains(out.String(), "could not be decoded and re-encoded unchanged") {
			t.Fatalf("A-tamper-04 (json=%t): exit %d\n%s", asJSON, code, out.String())
		}
	}
}

// A-tamper-09: an unanchored (mock) record and the tamper test. The
// documented answer (flag help main.go "takes only --recompute-hashes and
// --json"; README "--tamper-test": exit 1 when "the record itself does not
// verify") is the right one, so the case list's "should run and report"
// was a case-list error: --allow-unanchored is refused with exit 2, and
// without it the mock record "itself does not verify", exit 1.
func TestCaseA_Tamper09_UnanchoredRecordTodayDocumentedAnswer(t *testing.T) {
	path := caseVWrite(t, "mock.json", caLoadMock(t))
	got := caseVRun(t, nil, "--tamper-test", "--allow-unanchored", path)
	if got.code != 2 || !strings.Contains(got.stderr, "--tamper-test takes only") {
		t.Fatalf("A-tamper-09: with --allow-unanchored: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
	got = caseVRun(t, nil, "--tamper-test", path)
	if got.code != 1 || !strings.Contains(got.stdout, "the record itself does not verify") {
		t.Fatalf("A-tamper-09: without it: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
}

// A-sig-19: a request signature of a version the verifier does not know
// fails "does not know request signature version".
func TestCaseA_Sig19_UnknownRequestSignatureVersion(t *testing.T) {
	for _, v := range []string{"1", "3", "v2", "02"} {
		b, _ := requestSignedBundle(t)
		b.Nrep.RequestSignature.Version = v
		c := verifyRequestSignature(b)
		if !c.Performed || c.Match || !strings.Contains(c.Reason, "does not know request signature version "+v) {
			t.Errorf("A-sig-19 version %q: %+v", v, c)
		}
	}
	// Control: the same bundle with no version (version 1) verifies, so
	// only the version refused it above.
	b, _ := requestSignedBundle(t)
	if c := verifyRequestSignature(b); !c.Match {
		t.Fatalf("control: %+v", c)
	}
}
