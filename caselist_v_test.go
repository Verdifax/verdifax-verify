package main

// Case list of December 7, 2026, group V (verdifax-verify): one regression
// test per proven item of business-records/case-list/verify-V.md, plus the
// verifier side of C-sov-09. Each reproduces the proving test's situation
// and failed before its fix. The tests in this file use only what the
// verifier had before the fix; caselist_v_formats_test.go holds the ones that
// need the new shared formats, and caselist_v_guard_test.go the checks of the
// new code itself.

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
	"github.com/Verdifax/verdifax-verify/internal/policyhash"
	"github.com/Verdifax/verdifax-verify/internal/pslbuiltin"
)

// caseVBin is the verifier binary the CLI cases run, built once.
var caseVBin struct {
	once      sync.Once
	dir, path string
	err       error
}

func TestMain(m *testing.M) {
	code := m.Run()
	if caseVBin.dir != "" {
		_ = os.RemoveAll(caseVBin.dir)
	}
	os.Exit(code)
}

func caseVBinary(t *testing.T) string {
	t.Helper()
	if testing.Short() {
		t.Skip("builds the binary")
	}
	caseVBin.once.Do(func() {
		caseVBin.dir, caseVBin.err = os.MkdirTemp("", "casev-bin-")
		if caseVBin.err != nil {
			return
		}
		caseVBin.path = filepath.Join(caseVBin.dir, "verdifax-verify")
		build := exec.Command("go", "build", "-o", caseVBin.path, ".")
		build.Env = append(os.Environ(), "GOWORK=off")
		if out, buildErr := build.CombinedOutput(); buildErr != nil {
			caseVBin.err = fmt.Errorf("build: %v\n%s", buildErr, out)
		}
	})
	if caseVBin.err != nil {
		t.Fatal(caseVBin.err)
	}
	return caseVBin.path
}

type caseVResult struct {
	code           int
	stdout, stderr string
}

// caseVRun runs the binary; stdin, when not nil, is piped to it.
func caseVRun(t *testing.T, stdin []byte, args ...string) caseVResult {
	t.Helper()
	cmd := exec.Command(caseVBinary(t), args...)
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	}
	var out, errOut bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &errOut
	runErr := cmd.Run()
	code := 0
	var exitErr *exec.ExitError
	if errors.As(runErr, &exitErr) {
		code = exitErr.ExitCode()
	} else if runErr != nil {
		t.Fatal(runErr)
	}
	return caseVResult{code: code, stdout: out.String(), stderr: errOut.String()}
}

func caseVWrite(t *testing.T, name string, data []byte) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return path
}

// caseVReseal changes the self-consistent mock record and recomputes every
// value the record itself determines, as its producer would.
func caseVReseal(t *testing.T, mutate func(*artifacts.AuditBundle)) []byte {
	t.Helper()
	data := readTestRecord(t, "testdata/policy-gate/orchestrator-mock-allowed-run.json")
	for round := 0; round < 6; round++ {
		b, err := decodeBundle(data)
		if err != nil {
			t.Fatal(err)
		}
		oldNrep := b.NrepSectionHash
		mutate(b)
		b.NrepSectionHash = b.Nrep.SectionHash()
		raw, _ := json.Marshal(b)
		data = tamperRecompute([]byte(strings.ReplaceAll(string(raw), oldNrep, b.NrepSectionHash)))
		if b, err = decodeBundle(data); err != nil {
			t.Fatal(err)
		}
		if b.BundleAnchor != nil {
			digest := artifacts.ComputeAnchoredRecordDigest(b)
			b.BundleAnchor.AnchoredDigest = digest
			b.BundleAnchor.LeafHashHex = artifacts.ComputeBundleLeafHash(b.Envelope.EnvelopeID, digest)
		}
		data, _ = json.Marshal(b)
	}
	return data
}

func caseVWithJob(t *testing.T, job *artifacts.JobLink) []byte {
	t.Helper()
	return caseVReseal(t, func(b *artifacts.AuditBundle) { b.Nrep.Job = job })
}

// A-verdict-07, B-offline-47, E-cli-rec-01: a record whose sealed job block
// fails its own shape check passed in single-record mode, because the
// roll-up overwrote the failure (main.go:1267, 1317).
func caseVMalformedJobFails(t *testing.T) map[string][]byte {
	t.Helper()
	valid := caseVWithJob(t, &artifacts.JobLink{JobID: "job", StepID: "s1", PreviousRecordHashes: artifacts.SortJobHashes([]string{hashOf("a"), hashOf("b")})})
	b, _ := decodeBundle(valid)
	if r := verify(b); !r.AllPassed || r.VerdictTier != "SELF_CONSISTENT_NOT_ANCHORED" {
		t.Fatalf("control: a valid job block keeps the record self-consistent: %s %v", r.VerdictTier, r.CrossChecks)
	}
	bad := map[string][]byte{
		"unsorted previous hashes": caseVWithJob(t, &artifacts.JobLink{JobID: "job", StepID: "s1", PreviousRecordHashes: []string{hashOf("b"), hashOf("a")}}),
		"repeated previous hash":   caseVWithJob(t, &artifacts.JobLink{JobID: "job", StepID: "s1", PreviousRecordHashes: []string{hashOf("a"), hashOf("a")}}),
		"bad job_id":               caseVWithJob(t, &artifacts.JobLink{JobID: "bad job id!", StepID: "s1"}),
	}
	for name, data := range bad {
		b, _ := decodeBundle(data)
		r := verify(b)
		t.Logf("%s: AllPassed=%v tier=%s exitShouldFail(--allow-unanchored)=%v", name, r.AllPassed, r.VerdictTier, exitShouldFail(r, false, true))
		if r.AllPassed || r.VerdictTier != "FAILED" || !exitShouldFail(r, false, true) {
			t.Errorf("%s: a record whose job block fails its shape check must fail, got AllPassed=%v tier=%s", name, r.AllPassed, r.VerdictTier)
		}
	}
	return bad
}

func TestCaseA_Verdict07_MalformedJobBlockFailsTheRecord(t *testing.T) {
	caseVMalformedJobFails(t)
}

func TestCaseB_Offline47_MalformedJobBlockFailsOffline(t *testing.T) {
	caseVMalformedJobFails(t)
}

func TestCaseE_CliRec01_MalformedJobBlockExitsOne(t *testing.T) {
	bad := caseVMalformedJobFails(t)
	got := caseVRun(t, nil, "--allow-unanchored", caseVWrite(t, "a07.json", bad["unsorted previous hashes"]))
	t.Logf("exit %d", got.code)
	if got.code != 1 || !strings.Contains(got.stdout, "previous_record_hashes must be sorted") {
		t.Fatalf("the CLI must exit 1 and say why: exit %d\n%s", got.code, got.stdout)
	}
}

// caseVReviewRequiredHalt is the receipt of a genuine AIVP_T4_REVIEW_REQUIRED
// halt on a key with the built-in policy in an account whose policy requires
// an AI review: the server reads the requirement from the account policy
// (pipeline.go:357), since a key policy may not carry ai_review.
func caseVReviewRequiredHalt(t *testing.T, f *feedBuilder, accountDoc string, withAccount bool) artifacts.ReceiptDocument {
	t.Helper()
	builtin, err := pslbuiltin.Current()
	if err != nil {
		t.Fatal(err)
	}
	key := &artifacts.PolicyBinding{Source: artifacts.PolicySourceVerdifax, PolicyHash: builtin.PolicyHash,
		DocumentHash: builtin.DocumentHash, Outcome: "allow", FiredRuleID: "baseline-permit", Inputs: rerunInputs()}
	link, at := f.next()
	f.runID++
	aiOutput := hashOf("7")
	h := &artifacts.AivpT4HaltReceipt{AdapterID: "mock-claude", AiOutputHash: aiOutput, AllowTokenHash: hashOf("8"), AnchorRequired: true,
		DecisionKind: "halt", DecisionReason: "the policy requires an AI review of the output, and none was given",
		EnvelopeID: "env-" + strconv.FormatInt(f.runID, 10), EvaluatorVersion: "aivp-1.0.0", HaltClock: at.Format(time.RFC3339Nano),
		HaltReasonCode: haltReasonReviewRequired, PiaHash: hashOf("9"), Version: "vfa.aivp_t4_halt.v1"}
	if _, err := artifacts.BuildAivpT4HaltReceiptHash(h); err != nil {
		t.Fatal(err)
	}
	ctx := &artifacts.ReceiptContext{Request: artifacts.SealedRequestFields{PayloadHash: hashOf("1"), ProgramID: hashOf("2"),
		RouteID: "route-a", RegistryRecordHash: hashOf("3"), AiOutputHash: aiOutput}, Policy: key, AccountID: feedAccount, Signal: &link}
	if withAccount {
		r, hashErr := policyhash.FromDocument([]byte(accountDoc))
		if hashErr != nil {
			t.Fatal(hashErr)
		}
		sum := sha256.Sum256([]byte(accountDoc))
		ctx.AccountPolicy = &artifacts.PolicyBinding{Source: artifacts.PolicySourceCustomer, PolicyHash: r.PolicyHash,
			DocumentHash: hex.EncodeToString(sum[:]), ActivationHash: hashOf("a"), Outcome: "allow", FiredRuleID: "emails", Inputs: rerunInputs()}
	}
	leaf := artifacts.ComputeReceiptLeafHashV3("aivp_t4_halt_receipt", h.EnvelopeID, h.Hash, f.runID, ctx.Hash())
	return artifacts.ReceiptDocument{OK: true, RunID: f.runID, AivpT4HaltReceipt: h, ReceiptContext: ctx,
		ReceiptAnchor: f.anchor("aivp_t4_halt_receipt", h.Hash, leaf, at)}
}

// caseVRequiringPolicy is rerunPolicy with an AI review required.
var caseVRequiringPolicy = strings.Replace(rerunPolicy, `"rules":[`, `"ai_review":{"contradiction":"halt","required":true},"rules":[`, 1)

// C-pol-15: a genuine review-required halt on a key with the built-in policy
// failed, because the built-in rule requires no review and the halt was
// judged by the key's rule alone (policygate.go:242-243), when the account's
// policy is what required it.
func TestCaseC_Pol15_ReviewRequiredHaltUnderBuiltInKeyPolicy(t *testing.T) {
	f := newFeedBuilder(t)
	doc := caseVReviewRequiredHalt(t, f, caseVRequiringPolicy, true)
	rr := verifyReceiptDocumentWith(&doc, receiptOptions{})
	t.Logf("review-required halt, built-in key policy, account policy sealed: tier=%s allPassed=%v reason=%q", rr.VerdictTier, rr.AllPassed, rr.Reason)
	if !rr.AllPassed || rr.VerdictTier == "FAILED" {
		t.Fatalf("a genuine review-required halt in an account whose policy requires the review must verify: %s", rr.Reason)
	}
}

// C-sov-09: an account's first sign-off lost its log answer and the sweep
// closed place 1 as interrupted; the history the server serves holds only
// that record and a head statement of place 1, and failed "holds no
// sign-offs" (signoff.go:290-292).
func TestCaseC_Sov09_HistoryOfOnlyAnInterruptedRecord(t *testing.T) {
	f := newFeedBuilder(t)
	closed := f.interruptedRecord(artifacts.GapChainSignOffs, artifacts.SignOffKind, 1)
	alone := checkSignOffHistory(encode(t, []any{closed}))
	t.Logf("history of one interrupted record: ok=%v reason=%q gaps=%d", alone.OK, alone.Reason, len(alone.Gaps))
	if !alone.OK || len(alone.Entries) != 0 || len(alone.Gaps) != 1 || alone.Account != feedAccount {
		t.Fatalf("a history holding only an interrupted record verifies, with no sign-offs: %+v", alone)
	}
	at, _ := time.Parse(time.RFC3339Nano, closed.RecordedAt)
	head := &artifacts.SignOffHead{Format: artifacts.SignOffHeadFormat, ChainID: feedAccount, Sequence: 1,
		HeadHash: artifacts.NoPreviousSignOff, StatedAt: at.Add(2 * time.Minute).Format(time.RFC3339)}
	head.HeadStatementHash = head.ComputeHash()
	head.Anchor = f.anchor(artifacts.SignOffHeadKind, head.HeadStatementHash, head.LeafHash(), at.Add(2*time.Minute))
	atClock(t, at.Add(time.Hour))
	withHead := checkSignOffHistory(encode(t, []any{closed, head}))
	t.Logf("with the head statement of place 1: ok=%v reason=%q complete=%q", withHead.OK, withHead.Reason, withHead.CompleteAsOf)
	if !withHead.OK || withHead.CompleteAsOf == "" {
		t.Fatalf("the served history with its head statement verifies and is complete: %+v", withHead)
	}
	// The head still binds: one of another account, or one stating a later
	// place, fails.
	other := *head
	other.ChainID = "account-99"
	other.HeadStatementHash = other.ComputeHash()
	other.Anchor = f.anchor(artifacts.SignOffHeadKind, other.HeadStatementHash, other.LeafHash(), at.Add(2*time.Minute))
	if c := checkSignOffHistory(encode(t, []any{closed, &other})); c.OK {
		t.Fatal("a head statement of another account must fail")
	}
	later := *head
	later.Sequence = 2
	later.HeadStatementHash = later.ComputeHash()
	later.Anchor = f.anchor(artifacts.SignOffHeadKind, later.HeadStatementHash, later.LeafHash(), at.Add(2*time.Minute))
	if c := checkSignOffHistory(encode(t, []any{closed, &later})); c.OK {
		t.Fatal("a head statement of a later place than the history holds must fail")
	}
}

// E-cli-job-15: genuine production run 3235's rule requires a sign-off. Alone
// it reads ANCHORED, SIGN-OFF NOT SHOWN, exit 4; as the one step of its job it
// read COMPLETE, exit 0 (jobmap.go:118-143 never applied the requirement).
// The job now reads as the record alone does: SIGN-OFF NOT SHOWN, exit 4,
// naming the step; with the account's sign-off history the approval in force
// is shown and the job is COMPLETE, exit 0; a tampered step beside it still
// fails the job, exit 1, first.
func TestCaseE_CliJob15_SignOffRequiredStepInJobMode(t *testing.T) {
	data := readTestRecord(t, "testdata/round59/run-3235-signoff-required.json")
	rec := recordFromBundle("only.json", data, jobOptions{})
	report := checkJobMap([]jobRecord{rec})
	t.Logf("step reason=%q rule=%q, job verdict=%s map=%s %v", rec.Reason, rec.SignOffRule, report.Verdict, report.MapVerdict, report.Problems)
	if rec.Reason != "" || rec.SignOffRule == "" || report.Verdict != "SIGNOFF_NOT_SHOWN" || report.MapVerdict != "COMPLETE" ||
		len(report.SignOffNotShown) != 1 || report.SignOffNotShown[0].Step != "only" {
		t.Fatalf("a step whose only shortfall is its sign-off reads SIGN-OFF NOT SHOWN, naming the step: %+v", report)
	}
	dir := t.TempDir()
	caseVWriteIn(t, dir, "only.json", data)
	got := caseVRun(t, nil, "--job", dir)
	t.Logf("--job exit %d", got.code)
	if got.code != 4 || !strings.Contains(got.stdout, "VERDICT: ⚠ SIGN-OFF NOT SHOWN for \"only\"") || !strings.Contains(got.stdout, "Exit code 4") {
		t.Fatalf("the job reads SIGN-OFF NOT SHOWN, exit 4: exit %d\n%s", got.code, got.stdout)
	}
	history := filepath.Join("testdata", "round59", "account-500-signoff-history.json")
	shown := caseVRun(t, nil, "--job", dir, "--signoff-history", history, "--signoff-head-max-age", "876000h")
	t.Logf("--job with the sign-off history: exit %d", shown.code)
	if shown.code != 0 || !strings.Contains(shown.stdout, "VERDICT: ✓ COMPLETE") {
		t.Fatalf("with the approval in force shown, the job is complete: exit %d\n%s%s", shown.code, shown.stdout, shown.stderr)
	}
	tampered := strings.Replace(string(data), `"step_id":"only"`, `"step_id":"second"`, 1)
	if tampered == string(data) {
		tampered = strings.Replace(string(data), `"step_id": "only"`, `"step_id": "second"`, 1)
	}
	if tampered == string(data) {
		t.Fatal("the tamper changed nothing")
	}
	caseVWriteIn(t, dir, "tampered.json", []byte(tampered))
	failed := caseVRun(t, nil, "--job", dir)
	t.Logf("--job with a tampered step: exit %d", failed.code)
	if failed.code != 1 || !strings.Contains(failed.stdout, "VERDICT: ✗ FAILED") {
		t.Fatalf("a tampered step fails the job, before any sign-off: exit %d\n%s", failed.code, failed.stdout)
	}
}

func caseVWriteIn(t *testing.T, dir, name string, data []byte) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
		t.Fatal(err)
	}
}

// E-cli-mode-04: with a history flag and no path, a record piped on stdin was
// never read, and the history check alone exited 0 (main.go:346-351, 400).
func TestCaseE_CliMode04_PipedRecordIsCheckedWithItsHistory(t *testing.T) {
	record := filepath.Join("testdata", "round59", "run-3235-signoff-required.json")
	history := filepath.Join("testdata", "round59", "account-500-signoff-history.json")
	args := []string{"--signoff-head-max-age", "876000h", "--signoff-history", history}
	byPath := caseVRun(t, nil, append(args, record)...)
	data := readTestRecord(t, record)
	piped := caseVRun(t, data, args...)
	t.Logf("by path: exit %d; piped: exit %d", byPath.code, piped.code)
	if byPath.code != 1 || piped.code != byPath.code || !strings.Contains(piped.stdout, "Sign-off rule:") {
		t.Fatalf("a piped record is checked as the same record given by path: path exit %d, piped exit %d\n%s", byPath.code, piped.code, piped.stdout)
	}
	// The history alone, with nothing piped, still runs alone.
	if alone := caseVRun(t, nil, args...); alone.code != 0 || !strings.Contains(alone.stdout, "sign-off history verification") {
		t.Fatalf("the history alone runs alone: exit %d\n%s%s", alone.code, alone.stdout, alone.stderr)
	}
}

// E-cli-mode-05: a history given with no record ran alone and ignored every
// other flag; and a history beside --signals ran instead of the feed check.
func TestCaseE_CliMode05_HistoryModesRefuseOtherFlags(t *testing.T) {
	history := filepath.Join("testdata", "round59", "account-500-signoff-history.json")
	got := caseVRun(t, nil, "--signoff-head-max-age", "876000h", "--signoff-history", history, "--strict", "--tamper-test", "--show-evidence-summary")
	t.Logf("history with --strict --tamper-test --show-evidence-summary: exit %d %s", got.code, strings.TrimSpace(got.stderr))
	if got.code != 2 || !strings.Contains(got.stderr, "--strict") {
		t.Fatalf("flags a history alone does not take are refused: exit %d\n%s", got.code, got.stderr)
	}
	both := caseVRun(t, nil, "--account-policy-history", "/nonexistent-h.json", "--signals", "/nonexistent-feed.json")
	t.Logf("history beside --signals: exit %d %s", both.code, strings.TrimSpace(both.stderr))
	if both.code != 2 || strings.Contains(both.stderr, "read --account-policy-history") || !strings.Contains(both.stderr, "--account-policy-history") {
		t.Fatalf("a history beside --signals is refused, not run in its place: exit %d\n%s", both.code, both.stderr)
	}
}

// E-cli-mode-07: --signals ran alone and ignored --strict, --tamper-test,
// --policy, --show-evidence-summary, --allow-unanchored and --signoff, whose
// files were never opened (main.go:392-399).
func TestCaseE_CliMode07_SignalsRefusesFlagsItDoesNotTake(t *testing.T) {
	feed := filepath.Join("testdata", "round63", "hosted-signals-2026-11-14.json")
	got := caseVRun(t, nil, "--signals", feed, "--strict", "--tamper-test", "--policy", "/missing.json",
		"--show-evidence-summary", "--allow-unanchored", "--signoff", "/missing2.json")
	t.Logf("--signals with record flags: exit %d %s", got.code, strings.TrimSpace(got.stderr))
	if got.code != 2 || !strings.Contains(got.stderr, "--policy") || !strings.Contains(got.stderr, "--signoff") {
		t.Fatalf("flags --signals does not take are refused: exit %d\n%s%s", got.code, got.stdout, got.stderr)
	}
}

// E-cli-flag-32: --aivp-traces outside --job was silently ignored.
func TestCaseE_CliFlag32_AivpTracesOutsideAJobIsRefused(t *testing.T) {
	got := caseVRun(t, nil, "--aivp-traces", "/nonexistent", filepath.Join("testdata", "round18", "run-249-production.json"))
	t.Logf("exit %d %s", got.code, strings.TrimSpace(got.stderr))
	if got.code != 2 || !strings.Contains(got.stderr, "--aivp-traces applies only with --job") {
		t.Fatalf("--aivp-traces without --job is refused: exit %d\n%s", got.code, got.stderr)
	}
}

// E-cli-tamp-12: --tamper-test ignored --allow-unanchored, --policy and
// --strict.
func TestCaseE_CliTamp12_TamperTestRefusesFlagsItIgnores(t *testing.T) {
	run249 := filepath.Join("testdata", "round18", "run-249-production.json")
	mock := filepath.Join("testdata", "policy-gate", "orchestrator-mock-allowed-run.json")
	for _, args := range [][]string{
		{"--tamper-test", "--allow-unanchored", mock},
		{"--tamper-test", "--policy", "/nonexistent.json", run249},
		{"--tamper-test", "--strict", run249},
	} {
		got := caseVRun(t, nil, args...)
		t.Logf("%v: exit %d %s", args[:len(args)-1], got.code, strings.TrimSpace(got.stderr))
		if got.code != 2 || !strings.Contains(got.stderr, args[1]) {
			t.Errorf("%v: a flag the tamper test ignores is refused: exit %d\n%s", args, got.code, got.stderr)
		}
	}
}

// E-cli-tamp-10: --tamper-test --json printed a plain line, not JSON, when the
// record itself does not verify (tamper.go:1132-1133).
func TestCaseE_CliTamp10_TamperTestJSONWhenTheRecordFails(t *testing.T) {
	got := caseVRun(t, nil, "--tamper-test", "--json", filepath.Join("testdata", "round6", "V2_request_substance_rewritten.json"))
	var out map[string]any
	jsonErr := json.Unmarshal([]byte(got.stdout), &out)
	t.Logf("exit %d, JSON error %v, stdout %q", got.code, jsonErr, strings.TrimSpace(got.stdout))
	if got.code != 1 || jsonErr != nil || out["passed"] != false || out["tested"] != false {
		t.Fatalf("stdout must be one JSON object: exit %d, %v\n%s", got.code, jsonErr, got.stdout)
	}
}

// E-cli-file-07: a zero-byte file read as "JSON is ambiguous" with exit 1,
// while empty stdin exits 2, and the help said "2 could not parse the input"
// though malformed JSON exits 1, as the README states.
func TestCaseE_CliFile07_EmptyAndMalformedInputAreNamed(t *testing.T) {
	empty := caseVRun(t, nil, caseVWrite(t, "empty.json", nil))
	t.Logf("zero-byte file: exit %d %s", empty.code, strings.TrimSpace(empty.stderr+empty.stdout))
	if empty.code != 2 || !strings.Contains(empty.stderr, "is empty") || strings.Contains(empty.stdout, "ambiguous") {
		t.Errorf("a zero-byte file is unreadable input, exit 2, as empty stdin is: exit %d\n%s%s", empty.code, empty.stdout, empty.stderr)
	}
	broken := caseVRun(t, nil, caseVWrite(t, "bad.json", []byte("{bad")))
	t.Logf("broken JSON: exit %d %s", broken.code, strings.TrimSpace(broken.stdout))
	if broken.code != 1 || !strings.Contains(broken.stdout, "not well-formed JSON") || strings.Contains(broken.stdout, "ambiguous") {
		t.Errorf("broken JSON fails with exit 1 and says it is not well-formed: exit %d\n%s", broken.code, broken.stdout)
	}
	help := caseVRun(t, nil, "--help")
	if strings.Contains(help.stderr, "2  could not parse the input") || !strings.Contains(help.stderr, "not well-formed JSON") {
		t.Errorf("the help's exit table matches what the verifier does:\n%s", help.stderr)
	}
}

// caseVSummaryVerdict returns the summary's verdict line.
func caseVSummaryVerdict(out string) string {
	for _, line := range strings.Split(out, "\n") {
		if strings.HasPrefix(strings.TrimSpace(line), "Verdict:") {
			return strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(line), "Verdict:"))
		}
	}
	return ""
}

// E-cli-flag-17: the summary's verdict read pass for an unanchored record that
// exits 1 (main.go:913-914 looked only at record coverage).
func TestCaseE_CliFlag17_SummaryVerdictMatchesTheExitCode(t *testing.T) {
	got := caseVRun(t, nil, "--show-evidence-summary", filepath.Join("testdata", "policy-gate", "orchestrator-mock-allowed-run.json"))
	verdict := caseVSummaryVerdict(got.stdout)
	t.Logf("exit %d, verdict %q", got.code, verdict)
	if got.code != 1 || !strings.HasPrefix(verdict, "fail") || !strings.Contains(verdict, "not anchored") {
		t.Fatalf("an unanchored record exits 1 and its summary says fail, and why: exit %d, %q", got.code, verdict)
	}
	allowed := caseVRun(t, nil, "--show-evidence-summary", "--allow-unanchored", filepath.Join("testdata", "policy-gate", "orchestrator-mock-allowed-run.json"))
	if v := caseVSummaryVerdict(allowed.stdout); allowed.code != 0 || !strings.HasPrefix(v, "pass") {
		t.Fatalf("with --allow-unanchored it exits 0 and reads pass: exit %d, %q", allowed.code, v)
	}
}

// E-cli-flag-18: the summary called genuine run 3235, whose only shortfall is
// a sign-off not shown, a "cryptographic mismatch", hashes_all_match false.
func TestCaseE_CliFlag18_SignOffNotShownIsNoCryptographicMismatch(t *testing.T) {
	record := filepath.Join("testdata", "round59", "run-3235-signoff-required.json")
	got := caseVRun(t, nil, "--show-evidence-summary", record)
	verdict := caseVSummaryVerdict(got.stdout)
	t.Logf("exit %d, verdict %q", got.code, verdict)
	if got.code != 4 || strings.Contains(verdict, "cryptographic mismatch") || !strings.Contains(verdict, "sign-off") {
		t.Fatalf("the summary says the sign-off was not shown: exit %d, %q", got.code, verdict)
	}
	asJSON := caseVRun(t, nil, "--json", "--show-evidence-summary", record)
	var s map[string]any
	if err := json.Unmarshal([]byte(asJSON.stdout), &s); err != nil || s["hashes_all_match"] != true {
		t.Fatalf("hashes_all_match is true for a record whose every hash matches: %v %s", err, asJSON.stdout)
	}
}

// E-cli-flag-19: the docs said the summary prints "alongside the cryptographic
// verification"; it prints in place of the full report, and the help must
// say so. The docs sentence (verdifax-docs verify/page.mdx) is corrected in
// the same change.
func TestCaseE_CliFlag19_SummaryHelpSaysItReplacesTheReport(t *testing.T) {
	fs := flag.NewFlagSet("help", flag.ContinueOnError)
	o := defineFlags(fs)
	_ = o
	usage := fs.Lookup("show-evidence-summary").Usage
	help := caseVRun(t, nil, "--help")
	t.Logf("flag usage: %q", usage)
	if !strings.Contains(usage, "in place of the full report") || !strings.Contains(help.stderr, "in place of the full report") {
		t.Fatalf("the help says the summary replaces the full report:\n%s\n%s", usage, help.stderr)
	}
	got := caseVRun(t, nil, "--show-evidence-summary", filepath.Join("testdata", "round18", "run-249-production.json"))
	full := caseVRun(t, nil, filepath.Join("testdata", "round18", "run-249-production.json"))
	if got.code != full.code || strings.Contains(got.stdout, "PIPELINE ARTIFACTS") || !strings.Contains(got.stdout, "EVIDENCE MATURITY SUMMARY") {
		t.Fatalf("the summary replaces the report and keeps its exit code: %d vs %d\n%s", got.code, full.code, got.stdout)
	}
}

// caseVWrongKey writes a base64 Ed25519 public key no record was signed by.
func caseVWrongKey(t *testing.T) string {
	t.Helper()
	pub, _, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return caseVWrite(t, "wrongkey.txt", []byte(base64.StdEncoding.EncodeToString(pub)))
}

func caseVJSONTier(t *testing.T, out string) (any, any, any) {
	t.Helper()
	var r map[string]any
	if err := json.Unmarshal([]byte(out), &r); err != nil {
		t.Fatalf("%v\n%s", err, out)
	}
	return r["all_passed"], r["verdict_tier"], r["record_coverage"]
}

// E-cli-flag-42: --signer-key with another key failed the record (exit 1,
// all_passed false) but left verdict_tier VERIFIED_ANCHORED and
// record_coverage complete_record_anchored.
func TestCaseE_CliFlag42_WrongSignerKeyFailsEveryField(t *testing.T) {
	key := caseVWrongKey(t)
	for _, record := range []string{"testdata/round18/run-249-production.json", "testdata/round64/run-5208-data-use.json", "testdata/round59/run-3223-key-policy.json"} {
		got := caseVRun(t, nil, "--json", "--signer-key", key, record)
		passed, tier, coverage := caseVJSONTier(t, got.stdout)
		t.Logf("%s: exit %d all_passed=%v verdict_tier=%v record_coverage=%v", record, got.code, passed, tier, coverage)
		if got.code != 1 || passed != false || tier != "FAILED" || coverage != "failed" {
			t.Errorf("%s: every JSON field agrees with exit 1", record)
		}
	}
}

// E-cli-flag-43: --request with another request failed the record but left
// verdict_tier and record_coverage reading verified (main.go:562-563).
func TestCaseE_CliFlag43_WrongRequestFileFailsEveryField(t *testing.T) {
	req := caseVWrite(t, "req.json", []byte(`{"payload_text":"not this request"}`))
	got := caseVRun(t, nil, "--json", "--request", req, "testdata/round64/run-5208-data-use.json")
	passed, tier, coverage := caseVJSONTier(t, got.stdout)
	t.Logf("exit %d all_passed=%v verdict_tier=%v record_coverage=%v", got.code, passed, tier, coverage)
	if got.code != 1 || passed != false || tier != "FAILED" || coverage != "failed" {
		t.Fatal("every JSON field agrees with exit 1")
	}
}

// E-cli-exit-11: with --strict, run 3235 exits 1 (scaffold flags) while its
// verdict text promised "Exit code 4" (main.go:1650).
func TestCaseE_CliExit11_StrictSignOffNotShownStatesItsExitCode(t *testing.T) {
	got := caseVRun(t, nil, "--strict", filepath.Join("testdata", "round59", "run-3235-signoff-required.json"))
	t.Logf("exit %d", got.code)
	if got.code != 1 || strings.Contains(got.stdout, "  Exit code 4; --strict-signoff fails it instead.") || !strings.Contains(got.stdout, "Exit code 1, since --strict") {
		t.Fatalf("the verdict states the exit code the run gives: exit %d\n%s", got.code, got.stdout)
	}
	plain := caseVRun(t, nil, filepath.Join("testdata", "round59", "run-3235-signoff-required.json"))
	if plain.code != 4 || !strings.Contains(plain.stdout, "Exit code 4; --strict-signoff fails it instead.") {
		t.Fatalf("without --strict the record exits 4 and says so: exit %d", plain.code)
	}
}

// E-cli-inv-09: the stand-in build's human report header named the release
// version, not the build's own (main.go:1577).
func TestCaseE_CliInv09_HeaderNamesTheBuildsVersion(t *testing.T) {
	before := buildFlavor
	buildFlavor = "standinlog"
	t.Cleanup(func() { buildFlavor = before })
	b := mustDecode(t, "testdata/round18/run-249-production.json")
	out := captureStdout(t, func() { printHumanReport(b, verify(b)) })
	header := strings.SplitN(strings.TrimSpace(out), "\n", 2)[0]
	t.Logf("header: %q", header)
	if !strings.Contains(header, Version+"+standinlog") {
		t.Fatalf("the header names %s: %q", toolVersion(), header)
	}
}

// E-cli-inv-14: a stray line in the help of -account-policy.
func TestCaseE_CliInv14_AccountPolicyHelpReadsAsOneSentence(t *testing.T) {
	help := caseVRun(t, nil, "--help").stderr
	if strings.Contains(help, "approve it\n                          both, and") ||
		!strings.Contains(help, "An allowed run must be allowed by\n                          both, and a record's AI review must apply the") {
		t.Fatalf("the -account-policy help reads in order:\n%s", help)
	}
}

// D-hosted-91: the help said 132 statements served before logging began; the
// verifier pins 279 (copyanchor.go:122).
func TestCaseD_Hosted91_HelpNamesThePinnedStatementCount(t *testing.T) {
	n := len(copyStatementsBeforeLog)
	help := caseVRun(t, nil, "--help").stderr
	fs := flag.NewFlagSet("help", flag.ContinueOnError)
	defineFlags(fs)
	usage := fs.Lookup("copy-anchor").Usage
	t.Logf("pinned %d; usage %q", n, usage)
	if !strings.Contains(help, fmt.Sprintf("the %d statements served before logging began", n)) ||
		!strings.Contains(usage, fmt.Sprintf("except the %d served before", n)) {
		t.Fatalf("the help names the %d statements the verifier pins", n)
	}
}

// B-formal-10: a formal_verification.kind this verifier does not know, with
// every hash recomputed, was accepted (main.go:1155 tested only Kind != "").
// Spec 2.1.1: a verifier refuses a label it does not know.
func TestCaseB_Formal10_UnknownFormalVerificationKindIsRefused(t *testing.T) {
	for _, path := range []string{"testdata/round40/hardware-run-2026-10.json", "testdata/round59/run-3223-key-policy.json", "testdata/round18/run-249-production.json"} {
		data := readTestRecord(t, path)
		changed, ok := tamperSetAt(data, tamperKeySteps("formal_verification.kind"), "verdifax.formal_verification.v99-unknown")
		if !ok {
			t.Fatalf("%s: could not set kind", path)
		}
		b, err := decodeBundle(tamperRecompute(changed))
		if err != nil {
			t.Fatalf("%s: %v", path, err)
		}
		r := verify(b)
		named := false
		for _, c := range r.CrossChecks {
			named = named || strings.Contains(c, "v99-unknown")
		}
		t.Logf("%s: AllPassed=%v tier=%s label named=%v", path, r.AllPassed, r.VerdictTier, named)
		if r.AllPassed || r.VerdictTier != "FAILED" || !named {
			t.Errorf("%s: an unknown label fails the record and is named", path)
		}
	}
}
