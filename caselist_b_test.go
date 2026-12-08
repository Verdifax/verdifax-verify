package main

// Case list of December 7, 2026, group b (business-records/case-list/
// B-keys-gates-operations.md): one test per NO TEST row whose code is in
// verdifax-verify. Each test checks the row's "Right answer" against the
// verifier as it now stands. Genuine saved records in testdata are used
// wherever the case involves a record; the test log of bundleanchor_test.go
// stands in for Rekor where an entry must be made afresh.
//
// B-keys-26 is NOT-LIVE: edition 20 would accept key 3 in the drain margin
// before the switch; Robert decided on December 7, 2026 to keep the code,
// which accepts key 3 only from keySwitchUnix (entryauth.go, key 3 NotBefore).
// key3_test.go:TestKey3IsRefusedForEntriesLoggedBeforeTheSwitch locks the
// live behavior.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
	"github.com/Verdifax/verdifax-verify/internal/rekorverify"
)

// ---------------------------------------------------------------------
// Helpers (all prefixed cbv).

// cbvEntryWithBody logs body (a hashedrekord for leafHex) on l, exactly as
// testLog.entry does, so the inclusion proof, checkpoint and signed entry
// timestamp all verify while the body itself may carry a bad signer.
func cbvEntryWithBody(t *testing.T, l *testLog, digest, leafHex string, body []byte) *artifacts.BundleAnchor {
	t.Helper()
	const index, size = 5, 7
	leaves := make([][]byte, size)
	for i := range leaves {
		leaves[i] = rfc6962Leaf([]byte(fmt.Sprintf("other entry %d", i)))
	}
	leaves[index] = rfc6962Leaf(body)
	root := merkleRoot(leaves)
	var path []string
	for _, p := range merklePath(leaves, index) {
		path = append(path, hex.EncodeToString(p))
	}
	note := fmt.Sprintf("test-log - 1\n%d\n%s\n", size, base64.StdEncoding.EncodeToString(root))
	sum := sha256.Sum256([]byte(note))
	sig, err := ecdsa.SignASN1(rand.Reader, l.key, sum[:])
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&l.key.PublicKey)
	hint := sha256.Sum256(der)
	blob := append(append([]byte(nil), hint[:4]...), sig...)
	checkpoint := note + "\n" + string(rune(0x2014)) + " test-log " + base64.StdEncoding.EncodeToString(blob) + "\n"
	const globalIndex = "123456789005"
	bodyB64 := base64.StdEncoding.EncodeToString(body)
	integrated := l.integratedTime
	if integrated == 0 {
		integrated = 1792159600
	}
	return &artifacts.BundleAnchor{
		Kind: artifacts.BundleAnchorKind, DigestForm: artifacts.BundleAnchorDigestForm, AnchoredDigest: digest,
		Backend: "rekor", LogEntryID: globalIndex, LogID: l.logID, LeafHashHex: leafHex,
		LogIndex: index, TreeSize: size, RootHashHex: hex.EncodeToString(root), InclusionPath: path,
		Checkpoint: checkpoint, SignedEntryTimestamp: l.signedEntryTimestamp(t, bodyB64, integrated, globalIndex),
		IntegratedTime: integrated, EntryBody: bodyB64,
	}
}

// cbvP384Body is a hashedrekord body for leafHex signed by a P-384 key:
// valid in itself, but not the key type a Verdifax producer uses.
func cbvP384Body(t *testing.T, leafHex string) []byte {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	der, _ := x509.MarshalPKIXPublicKey(&k.PublicKey)
	pubPEM := pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der})
	digest, _ := hex.DecodeString(leafHex)
	sig, err := ecdsa.SignASN1(rand.Reader, k, digest)
	if err != nil {
		t.Fatal(err)
	}
	return []byte(`{"apiVersion":"0.0.1","kind":"hashedrekord","spec":{"data":{"hash":` +
		`{"algorithm":"sha256","value":"` + leafHex + `"}},"signature":{"content":"` +
		base64.StdEncoding.EncodeToString(sig) + `","publicKey":{"content":"` +
		base64.StdEncoding.EncodeToString(pubPEM) + `"}}}}`)
}

// cbvAnchorRunWithBody gives b a run entry on l carrying body.
func cbvAnchorRunWithBody(t *testing.T, l *testLog, b *artifacts.AuditBundle, body []byte) {
	t.Helper()
	e := cbvEntryWithBody(t, l, strings.Repeat("0", 64), b.RekorAnchor.LeafHashHex, body)
	a := &b.RekorAnchor
	a.Backend, a.LogID, a.EntryBody = "rekor", e.LogID, e.EntryBody
	a.LogIndex, a.TreeSize, a.RootHashHex = e.LogIndex, e.TreeSize, e.RootHashHex
	a.InclusionPath, a.Checkpoint = e.InclusionPath, e.Checkpoint
	a.LogEntryID, a.IntegratedTime, a.SignedEntryTimestamp = e.LogEntryID, e.IntegratedTime, e.SignedEntryTimestamp
	b.PoteProof.LogEntryID = a.LogEntryID
	b.PoteProof.IntegratedTime = a.IntegratedTime
	b.PoteProof.LedgerCheckpoint = a.Checkpoint
	b.PoteProof.Hash = artifacts.RecomputePoteProofHash(b.PoteProof)
	b.BundleHash = artifacts.RecomputeBundleHash(b)
}

// cbvAnchorRecordWithBody gives b a record entry on l carrying a body made
// by mk for the record leaf.
func cbvAnchorRecordWithBody(t *testing.T, l *testLog, b *artifacts.AuditBundle, mk func(leaf string) []byte) {
	t.Helper()
	digest := artifacts.ComputeAnchoredRecordDigest(b)
	leaf := artifacts.ComputeBundleLeafHash(b.Envelope.EnvelopeID, digest)
	b.BundleAnchor = cbvEntryWithBody(t, l, digest, leaf, mk(leaf))
}

// cbvSetRow sets (or, with del, removes) a pre-anchor row.
func cbvSetRow(b *artifacts.AuditBundle, name, value string, del bool) {
	for i := range b.PreAnchor {
		if b.PreAnchor[i].Name == name {
			if del {
				b.PreAnchor = append(b.PreAnchor[:i], b.PreAnchor[i+1:]...)
				return
			}
			b.PreAnchor[i].Value = value
			return
		}
	}
}

// cbvV7 builds run 238 as a leaf v7 record whose sealed clock is clock
// (whole seconds, so the window edges are exact) and whose run and record
// entries are logged runAfter and recordAfter past that clock.
func cbvV7(t *testing.T, l *testLog, window string, clock time.Time, runAfter, recordAfter time.Duration) *artifacts.AuditBundle {
	t.Helper()
	b := loadRound7(t, "run-238-intact.json")
	cbvSetRow(b, "clock_epoch", clock.UTC().Format(time.RFC3339Nano), false)
	b.PreAnchor = append(b.PreAnchor,
		artifacts.PreAnchorEntry{Name: artifacts.CompleteRecordAnchorRow, Value: artifacts.CompleteRecordAnchorRequired},
		artifacts.PreAnchorEntry{Name: artifacts.AnchoringWindowRow, Value: window})
	b.PreAnchorDigest = artifacts.ComputePreAnchorDigestV3FromTable(b.PreAnchor)
	b.RekorAnchor.LeafHashHex = v7Leaf(b)
	l.integratedTime = clock.Add(runAfter).Unix()
	anchorRun(t, l, b)
	l.integratedTime = clock.Add(recordAfter).Unix()
	anchorRecord(t, l, b)
	return b
}

// cbvWholeClock is run 238's sealed clock cut to the whole second.
func cbvWholeClock(t *testing.T) time.Time {
	t.Helper()
	return clockOf(t, loadRound7(t, "run-238-intact.json")).Truncate(time.Second)
}

func cbvMustReason(t *testing.T, what string, c EntryAuthCheck, want string) {
	t.Helper()
	if !c.Performed || c.Match || !strings.Contains(c.Reason, want) {
		t.Fatalf("%s: entry check %+v, want a failure saying %q", what, c, want)
	}
}

func cbvMustMatch(t *testing.T, what string, c EntryAuthCheck) {
	t.Helper()
	if !c.Performed || !c.Match {
		t.Fatalf("%s: entry check %+v, want a match", what, c)
	}
}

func cbvDecode(t *testing.T, data []byte) *artifacts.AuditBundle {
	t.Helper()
	b, err := decodeBundle(data)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

func cbvLoad(t *testing.T, path string) *artifacts.AuditBundle {
	t.Helper()
	return cbvDecode(t, readTestRecord(t, path))
}

func cbvLoadReceipt(t *testing.T, path string) *artifacts.ReceiptDocument {
	t.Helper()
	d, err := artifacts.DecodeReceiptStrict(readTestRecord(t, path))
	if err != nil {
		t.Fatal(err)
	}
	return d
}

// ---------------------------------------------------------------------
// Pinned log-signing keys, one signer and the sealed window.

// B-keys-03: the run entry's body does not decode, its key is not ECDSA
// P-256, or its signature does not verify under its own key: FAILED, "the
// public-log entry of the run has no valid signer".
func TestCaseB_Keys03_RunEntryWithNoValidSigner(t *testing.T) {
	bodies := map[string]func(t *testing.T, leaf string) []byte{
		"signature does not verify under its own key": func(t *testing.T, leaf string) []byte { return hashedRekordBody(leaf) },
		"key is not ECDSA P-256":                      cbvP384Body,
	}
	for name, mk := range bodies {
		t.Run(name, func(t *testing.T) {
			l := fixedTestLog(t)
			l.install(t)
			b := resealAsV6(t, l)
			cbvAnchorRunWithBody(t, l, b, mk(t, b.RekorAnchor.LeafHashHex))
			anchorRecord(t, l, b)
			r := verify(b)
			if !r.RekorAnchor.Match {
				t.Fatalf("the log entry itself must verify, so only its signer is judged: %+v", r.RekorAnchor)
			}
			cbvMustReason(t, name, r.EntryAuth, "the public-log entry of the run has no valid signer")
			mustFail(t, name, r)
		})
	}
	// A body that does not decode never reaches a signer.
	if _, err := entrySignerOf("%%% not base64"); err == nil || !strings.Contains(err.Error(), "base64") {
		t.Fatalf("an entry body that is not base64 must have no signer: %v", err)
	}
	if _, err := rekorverify.EntrySigner([]byte("not json")); err == nil {
		t.Fatal("an entry body that is not JSON must have no signer")
	}
}

// B-keys-06: record entry by the same key, logged outside that key's period:
// FAILED, "the public-log entry of the record was logged at ..., outside the
// period".
func TestCaseB_Keys06_RecordEntryOutsideTheKeysPeriod(t *testing.T) {
	l := fixedTestLog(t)
	l.install(t)
	b := resealAsV6(t, l)
	l.integratedTime = b.RekorAnchor.IntegratedTime + 120
	anchorRecord(t, l, b)
	// The key stops being accepted between the run entry and the record
	// entry, as key 1 did at the switch.
	fp := signerFingerprint(t, l.signer)
	k := pinnedEntrySigners[fp]
	k.NotAfter = b.RekorAnchor.IntegratedTime + 60
	pinnedEntrySigners[fp] = k
	r := verify(b)
	cbvMustReason(t, "record entry after its key's period", r.EntryAuth, "the public-log entry of the record was logged at ")
	if !strings.Contains(r.EntryAuth.Reason, "outside the period") {
		t.Fatalf("reason must name the period: %q", r.EntryAuth.Reason)
	}
	mustFail(t, "record entry after its key's period", r)
}

// B-keys-07: record entry on the public log whose body has no valid signer:
// FAILED, "the public-log entry of the record has no valid signer".
func TestCaseB_Keys07_RecordEntryWithNoValidSigner(t *testing.T) {
	l := fixedTestLog(t)
	l.install(t)
	b := resealAsV6(t, l)
	cbvAnchorRecordWithBody(t, l, b, hashedRekordBody)
	r := verify(b)
	if !r.BundleAnchor.Performed || !r.BundleAnchor.Match {
		t.Fatalf("the record entry itself must verify, so only its signer is judged: %+v", r.BundleAnchor)
	}
	cbvMustReason(t, "record entry with a bad signature", r.EntryAuth, "the public-log entry of the record has no valid signer")
	mustFail(t, "record entry with a bad signature", r)
}

// B-keys-13: window boundary. Run entry logged exactly 600 s after
// clock_epoch passes; 601 s after fails.
// B-keys-14: skew boundary. Entry logged exactly 300 s before clock_epoch
// passes; 301 s before fails.
func TestCaseB_Keys13and14_WindowAndSkewEdges(t *testing.T) {
	clock := cbvWholeClock(t)
	cases := []struct {
		id    string
		after time.Duration
		pass  bool
	}{
		{"B-keys-13 +600 s", 600 * time.Second, true},
		{"B-keys-13 +601 s", 601 * time.Second, false},
		{"B-keys-14 -300 s", -300 * time.Second, true},
		{"B-keys-14 -301 s", -301 * time.Second, false},
	}
	for _, c := range cases {
		t.Run(c.id, func(t *testing.T) {
			l := fixedTestLog(t)
			l.install(t)
			b := cbvV7(t, l, "600", clock, c.after, c.after)
			r := verify(b)
			if c.pass {
				cbvMustMatch(t, c.id, r.EntryAuth)
				return
			}
			cbvMustReason(t, c.id, r.EntryAuth, "the public-log entry of the run was logged at ")
			if !strings.Contains(r.EntryAuth.Reason, "outside the sealed 600-second window") {
				t.Fatalf("reason must name the window: %q", r.EntryAuth.Reason)
			}
			mustFail(t, c.id, r)
		})
	}
	// On the genuine (fractional) clock, a v7 record logged at the
	// 600-second mark verifies completely.
	l := fixedTestLog(t)
	l.install(t)
	mustBeComplete(t, "v7 record logged 600 s after its clock", verify(resealAsV7(t, l, "600", 600*time.Second)))
}

// B-keys-15: v7 record whose run entry is inside the window and whose record
// entry is after it: FAILED, "the public-log entry of the record was logged
// at ..., outside the sealed ... window".
func TestCaseB_Keys15_RecordEntryAfterTheWindow(t *testing.T) {
	l := fixedTestLog(t)
	l.install(t)
	b := cbvV7(t, l, "600", cbvWholeClock(t), 20*time.Second, 601*time.Second)
	r := verify(b)
	cbvMustReason(t, "record entry after the window", r.EntryAuth, "the public-log entry of the record was logged at ")
	if !strings.Contains(r.EntryAuth.Reason, "outside the sealed 600-second window") {
		t.Fatalf("reason must name the window: %q", r.EntryAuth.Reason)
	}
	mustFail(t, "record entry after the window", r)
}

// B-keys-17: window row at the 3,600 s maximum is accepted; 3,601 s is
// refused (FAILED).
func TestCaseB_Keys17_WindowRowMaximum(t *testing.T) {
	l := fixedTestLog(t)
	l.install(t)
	r := verify(resealAsV7(t, l, "3600", 20*time.Second))
	mustBeComplete(t, "window row 3600", r)
	if r.EntryAuth.WindowSeconds != 3600 {
		t.Fatalf("window must read 3600: %+v", r.EntryAuth)
	}
	l2 := fixedTestLog(t)
	l2.install(t)
	r2 := verify(resealAsV7(t, l2, "3601", 20*time.Second))
	cbvMustReason(t, "window row 3601", r2.EntryAuth, "outside 1 to 3600 seconds")
	mustFail(t, "window row 3601", r2)
}

// B-keys-18: table seals a window row but has no clock_epoch row: FAILED,
// "the table seals an anchoring window but no clock_epoch".
func TestCaseB_Keys18_WindowRowWithoutClock(t *testing.T) {
	l := fixedTestLog(t)
	l.install(t)
	b := loadRound7(t, "run-238-intact.json")
	clock := clockOf(t, b)
	cbvSetRow(b, "clock_epoch", "", true)
	b.PreAnchor = append(b.PreAnchor,
		artifacts.PreAnchorEntry{Name: artifacts.CompleteRecordAnchorRow, Value: artifacts.CompleteRecordAnchorRequired},
		artifacts.PreAnchorEntry{Name: artifacts.AnchoringWindowRow, Value: "600"})
	b.PreAnchorDigest = artifacts.ComputePreAnchorDigestV3FromTable(b.PreAnchor)
	b.RekorAnchor.LeafHashHex = v7Leaf(b)
	l.integratedTime = clock.Add(20 * time.Second).Unix()
	anchorRun(t, l, b)
	anchorRecord(t, l, b)
	r := verify(b)
	cbvMustReason(t, "window row with no clock", r.EntryAuth, "the table seals an anchoring window but no clock_epoch")
	mustFail(t, "window row with no clock", r)
}

// B-keys-19: clock_epoch row is not an RFC 3339 time: FAILED, "the sealed
// clock_epoch ... is not an RFC 3339 time".
func TestCaseB_Keys19_ClockNotRFC3339(t *testing.T) {
	l := fixedTestLog(t)
	l.install(t)
	b := loadRound7(t, "run-238-intact.json")
	clock := clockOf(t, b)
	cbvSetRow(b, "clock_epoch", "16 October 2026 17:06", false)
	b.PreAnchor = append(b.PreAnchor,
		artifacts.PreAnchorEntry{Name: artifacts.CompleteRecordAnchorRow, Value: artifacts.CompleteRecordAnchorRequired},
		artifacts.PreAnchorEntry{Name: artifacts.AnchoringWindowRow, Value: "600"})
	b.PreAnchorDigest = artifacts.ComputePreAnchorDigestV3FromTable(b.PreAnchor)
	b.RekorAnchor.LeafHashHex = v7Leaf(b)
	l.integratedTime = clock.Add(20 * time.Second).Unix()
	anchorRun(t, l, b)
	anchorRecord(t, l, b)
	r := verify(b)
	cbvMustReason(t, "clock not RFC 3339", r.EntryAuth, "is not an RFC 3339 time")
	if !strings.Contains(r.EntryAuth.Reason, "the sealed clock_epoch") {
		t.Fatalf("reason must name the sealed clock: %q", r.EntryAuth.Reason)
	}
	mustFail(t, "clock not RFC 3339", r)
}

// B-keys-28: key 2 lower edge. An entry exactly 3,600 s before its run entry
// is accepted; 3,601 s before is refused.
func TestCaseB_Keys28_Key2LowerEdge(t *testing.T) {
	const hardwareRunEntry = 1791039647
	k := pinnedEntrySigners[verdifaxLogSigningKey2Fingerprint]
	if !signerAcceptsAt(k, hardwareRunEntry-3600) {
		t.Fatal("key 2 must accept an entry exactly 3600 s before the hardware run entry")
	}
	if signerAcceptsAt(k, hardwareRunEntry-3601) {
		t.Fatal("key 2 must refuse an entry 3601 s before the hardware run entry")
	}
	if !signerAcceptsAt(k, hardwareRunEntry) {
		t.Fatal("key 2 must accept the hardware run's own entry")
	}
	// The genuine hardware run's entry, logged by key 2, still verifies.
	if r := verify(loadRound8(t, "hardware-run-2026-10.json")); !r.EntryAuth.Match ||
		r.EntryAuth.SignerFingerprint != verdifaxLogSigningKey2Fingerprint {
		t.Fatalf("the hardware run must read as logged by key 2: %+v", r.EntryAuth)
	}
}

// B-keys-31: a pinned key whose PEM does not parse, or whose fingerprint does
// not match, stops the program at start-up (panic). The check is in
// entryauth.go's init, which a test cannot call, so this test builds a copy
// of the verifier's sources in a temporary folder with one pinned key
// damaged, runs the binary, and expects the panic. The working tree is not
// touched.
func TestCaseB_Keys31_BadPinnedKeyStopsTheBinary(t *testing.T) {
	if testing.Short() {
		t.Skip("builds two binaries")
	}
	src, err := os.ReadFile("entryauth.go")
	if err != nil {
		t.Fatal(err)
	}
	cases := []struct {
		name, from, to, want string
	}{
		{"fingerprint does not match", verdifaxLogSigningKey3Fingerprint + `"`, strings.Repeat("0", 64) + `"`,
			"pinned log-signing key fingerprint mismatch"},
		{"PEM does not parse", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErfGSv8mLyB/dzWBfrf8K2EuO7Z1g", "MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAE", "pinned log-signing key"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if !bytes.Contains(src, []byte(c.from)) {
				t.Fatalf("entryauth.go no longer holds %q", c.from)
			}
			dir := t.TempDir()
			cbvCopySources(t, ".", dir)
			damaged := bytes.Replace(src, []byte(c.from), []byte(c.to), 1)
			if err := os.WriteFile(filepath.Join(dir, "entryauth.go"), damaged, 0o644); err != nil {
				t.Fatal(err)
			}
			bin := filepath.Join(dir, "verdifax-verify")
			build := exec.Command("go", "build", "-o", bin, ".")
			build.Dir = dir
			build.Env = append(os.Environ(), "GOWORK=off")
			if out, buildErr := build.CombinedOutput(); buildErr != nil {
				t.Fatalf("build: %v\n%s", buildErr, out)
			}
			out, runErr := exec.Command(bin, "--version").CombinedOutput()
			var exitErr *exec.ExitError
			if !errors.As(runErr, &exitErr) || exitErr.ExitCode() == 0 {
				t.Fatalf("a damaged pinned key must stop the binary: err=%v\n%s", runErr, out)
			}
			if !strings.Contains(string(out), "panic: verdifax-verify: "+c.want) {
				t.Fatalf("the binary must stop with %q:\n%s", c.want, out)
			}
		})
	}
}

// cbvCopySources copies go.mod and every non-test Go source (and embedded
// documents) from src to dst, skipping testdata.
func cbvCopySources(t *testing.T, src, dst string) {
	t.Helper()
	walkErr := filepath.Walk(src, func(p string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		rel, _ := filepath.Rel(src, p)
		if info.IsDir() {
			base := info.Name()
			if rel != "." && (base == "testdata" || strings.HasPrefix(base, ".")) {
				return filepath.SkipDir
			}
			return os.MkdirAll(filepath.Join(dst, rel), 0o755)
		}
		keep := rel == "go.mod" || (strings.HasSuffix(rel, ".go") && !strings.HasSuffix(rel, "_test.go")) ||
			strings.Contains(rel, string(filepath.Separator)+"documents"+string(filepath.Separator))
		if !keep {
			return nil
		}
		data, readErr := os.ReadFile(p)
		if readErr != nil {
			return readErr
		}
		return os.WriteFile(filepath.Join(dst, rel), data, 0o644)
	})
	if walkErr != nil {
		t.Fatal(walkErr)
	}
}

// ---------------------------------------------------------------------
// Offline verification and verdicts: the binary.

type cbvRun struct {
	code           int
	stdout, stderr string
}

func cbvBuild(t *testing.T) string {
	t.Helper()
	bin := filepath.Join(t.TempDir(), "verdifax-verify")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, buildErr := build.CombinedOutput(); buildErr != nil {
		t.Fatalf("build: %v\n%s", buildErr, out)
	}
	return bin
}

func cbvExec(t *testing.T, bin string, env []string, stdin []byte, args ...string) cbvRun {
	t.Helper()
	cmd := exec.Command(bin, args...)
	if env != nil {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != nil {
		cmd.Stdin = bytes.NewReader(stdin)
	} else {
		cmd.Stdin = bytes.NewReader(nil)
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
	return cbvRun{code: code, stdout: out.String(), stderr: errOut.String()}
}

func cbvWant(t *testing.T, id string, got cbvRun, code int, inStdout, inStderr string) {
	t.Helper()
	if got.code != code {
		t.Fatalf("%s: exit %d, want %d\nstdout:\n%s\nstderr:\n%s", id, got.code, code, got.stdout, got.stderr)
	}
	if inStdout != "" && !strings.Contains(got.stdout, inStdout) {
		t.Fatalf("%s: stdout does not say %q:\n%s", id, inStdout, got.stdout)
	}
	if inStderr != "" && !strings.Contains(got.stderr, inStderr) {
		t.Fatalf("%s: stderr does not say %q:\n%s", id, inStderr, got.stderr)
	}
}

func cbvTemp(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o644); err != nil {
		t.Fatal(err)
	}
	return p
}

// cbvDeadProxy is a proxy address nothing listens on: any network call the
// binary made through the standard HTTP stack would fail.
var cbvDeadProxy = []string{"HTTP_PROXY=http://127.0.0.1:9", "HTTPS_PROXY=http://127.0.0.1:9", "ALL_PROXY=http://127.0.0.1:9",
	"http_proxy=http://127.0.0.1:9", "https_proxy=http://127.0.0.1:9", "NO_PROXY=", "no_proxy="}

// One binary build serves every CLI case of the offline feature.
func TestCaseB_OfflineCLI(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	bin := cbvBuild(t)
	const genuine = "testdata/round18/run-249-production.json"
	const receipt = "testdata/round10/deny-receipt-run242-production-v2.json"
	genuineBytes := readTestRecord(t, genuine)

	// B-offline-07: a strictly refused bundle prints a FAILED verdict in the
	// requested form (text or --json) and exits 1, not 2.
	t.Run("B-offline-07", func(t *testing.T) {
		dup := bytes.Replace(genuineBytes, []byte(`"run_id":`), []byte(`"run_id": 1, "run_id":`), 1)
		if bytes.Equal(dup, genuineBytes) {
			dup = bytes.Replace(genuineBytes, []byte(`"run_id": `), []byte(`"run_id": 1, "run_id": `), 1)
		}
		p := cbvTemp(t, "dup.json", dup)
		cbvWant(t, "B-offline-07 text", cbvExec(t, bin, nil, nil, p), 1, "VERDICT: ✗ FAILED", "")
		got := cbvExec(t, bin, nil, nil, "--json", p)
		cbvWant(t, "B-offline-07 json", got, 1, "", "")
		var v map[string]any
		if err := json.Unmarshal([]byte(got.stdout), &v); err != nil || v["verdict_tier"] != "FAILED" || v["all_passed"] != false {
			t.Fatalf("--json must print a FAILED verdict: %v\n%s", err, got.stdout)
		}
	})

	// B-offline-08: a file starting with a UTF-8 byte-order mark exits 2,
	// "save it as UTF-8 without one".
	t.Run("B-offline-08", func(t *testing.T) {
		p := cbvTemp(t, "bom.json", append([]byte{0xEF, 0xBB, 0xBF}, genuineBytes...))
		cbvWant(t, "B-offline-08", cbvExec(t, bin, nil, nil, p), 2, "", "save it as UTF-8 without one")
	})

	// B-offline-09: a document with no kind or no manifest_hash exits 2,
	// "not a Verdifax audit bundle or receipt document".
	t.Run("B-offline-09", func(t *testing.T) {
		for _, key := range []string{"kind", "manifest_hash"} {
			var m map[string]json.RawMessage
			if err := json.Unmarshal(genuineBytes, &m); err != nil {
				t.Fatal(err)
			}
			m[key] = json.RawMessage(`""`)
			raw, _ := json.Marshal(m)
			if key == "manifest_hash" {
				delete(m, key)
				raw, _ = json.Marshal(m)
			}
			cbvWant(t, "B-offline-09 "+key, cbvExec(t, bin, nil, nil, cbvTemp(t, key+".json", raw)), 2, "",
				"not a Verdifax audit bundle or receipt document")
		}
	})

	// B-offline-10: a path that cannot be read exits 2 with the read error;
	// empty stdin exits 2, "no bundle provided".
	t.Run("B-offline-10", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "no-such-record.json")
		cbvWant(t, "B-offline-10 unreadable path", cbvExec(t, bin, nil, nil, missing), 2, "", "read failed:")
		cbvWant(t, "B-offline-10 empty stdin", cbvExec(t, bin, nil, []byte{}), 2, "", "no bundle provided")
		cbvWant(t, "B-offline-10 blank stdin", cbvExec(t, bin, nil, []byte("  \n")), 2, "", "no bundle provided")
	})

	// B-offline-11: a flag written after the record path exits 2, "flags
	// such as --policy go before the path".
	t.Run("B-offline-11", func(t *testing.T) {
		cbvWant(t, "B-offline-11", cbvExec(t, bin, nil, nil, genuine, "--json"), 2, "",
			"flags such as --policy go before the path")
	})

	// B-offline-12: URL input. A non-2xx answer or a body over 32 MiB exits 2
	// with the reason; otherwise the downloaded record is checked offline.
	t.Run("B-offline-12", func(t *testing.T) {
		big := bytes.Repeat([]byte(" "), 32*1024*1024+1)
		srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			switch r.URL.Path {
			case "/missing":
				http.NotFound(w, r)
			case "/huge":
				_, _ = w.Write(big)
			case "/record":
				_, _ = w.Write(genuineBytes)
			}
		}))
		defer srv.Close()
		cbvWant(t, "B-offline-12 404", cbvExec(t, bin, nil, nil, srv.URL+"/missing"), 2, "", "expected 2xx")
		cbvWant(t, "B-offline-12 over 32 MiB", cbvExec(t, bin, nil, nil, srv.URL+"/huge"), 2, "", "exceeds 33554432 byte size limit")
		fromURL := cbvExec(t, bin, nil, nil, "--json", srv.URL+"/record")
		fromFile := cbvExec(t, bin, nil, nil, "--json", genuine)
		cbvWant(t, "B-offline-12 downloaded record", fromURL, fromFile.code, "\"verdict_tier\":\"VERIFIED_ANCHORED\"", "")
		if fromFile.code != 0 {
			t.Fatalf("the genuine record must exit 0 from a file: %d", fromFile.code)
		}
	})

	// B-offline-13: network turned off, file input: full verification and
	// the same verdict. The binary runs with every proxy variable pointing
	// at a port nothing listens on, so any HTTP call it made would fail;
	// the in-process half is TestCaseB_Offline13_NoNetworkCallOnFileInput.
	t.Run("B-offline-13", func(t *testing.T) {
		for _, f := range []string{genuine, "testdata/round8/run-239-intact.json", receipt} {
			cut := cbvExec(t, bin, cbvDeadProxy, nil, "--json", f)
			open := cbvExec(t, bin, nil, nil, "--json", f)
			if cut.code != 0 || cut.code != open.code || cut.stdout != open.stdout {
				t.Fatalf("%s: with the network cut, exit %d (open %d); outputs equal=%t\n%s", f, cut.code, open.code, cut.stdout == open.stdout, cut.stderr)
			}
		}
	})

	// B-anchor-47: log unreachable at verify time. File input verifies fully
	// offline (above, and here with the network cut); URL input fails to
	// download with exit 2.
	t.Run("B-anchor-47", func(t *testing.T) {
		cbvWant(t, "B-anchor-47 file", cbvExec(t, bin, cbvDeadProxy, nil, genuine), 0, "VERIFIED", "")
		ln, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addr := ln.Addr().String()
		_ = ln.Close()
		cbvWant(t, "B-anchor-47 url", cbvExec(t, bin, nil, nil, "http://"+addr+"/runs/249/bundle"), 2, "", "http fetch failed")
	})

	// B-offline-30: --strict on a record that passes every check but carries
	// scaffold-flagged values exits 1.
	t.Run("B-offline-30", func(t *testing.T) {
		plain := cbvExec(t, bin, nil, nil, "--json", genuine)
		var v map[string]any
		if err := json.Unmarshal([]byte(plain.stdout), &v); err != nil || v["all_passed"] != true || v["has_scaffold"] != true {
			t.Fatalf("run 249 must pass every check and carry scaffold flags: %v %v %v", err, v["all_passed"], v["has_scaffold"])
		}
		cbvWant(t, "B-offline-30 without --strict", plain, 0, "", "")
		cbvWant(t, "B-offline-30 --strict", cbvExec(t, bin, nil, nil, "--strict", genuine), 1, "", "")
	})

	// B-offline-36: --strict-signoff or --strict-hardware given with a
	// receipt exits 2.
	t.Run("B-offline-36", func(t *testing.T) {
		cbvWant(t, "B-offline-36 --strict-signoff", cbvExec(t, bin, nil, nil, "--strict-signoff", receipt), 2, "",
			"--strict-signoff applies only to an audit bundle")
		cbvWant(t, "B-offline-36 --strict-hardware", cbvExec(t, bin, nil, nil, "--strict-hardware", receipt), 2, "",
			"--strict-hardware applies only to an audit bundle")
	})

	// B-offline-42: input that carries both manifest_hash and a receipt key
	// is read as a bundle.
	t.Run("B-offline-42", func(t *testing.T) {
		both := bytes.Replace(genuineBytes, []byte("{"), []byte(`{"deny_receipt":{},`), 1)
		if isReceiptDocument(both) {
			t.Fatal("a document with manifest_hash must not be read as a receipt")
		}
		if !isReceiptDocument(readTestRecord(t, receipt)) {
			t.Fatal("control: the receipt must read as a receipt")
		}
		got := cbvExec(t, bin, nil, nil, cbvTemp(t, "both.json", both))
		cbvWant(t, "B-offline-42", got, 1, "Bundle JSON:", "")
		if strings.Contains(got.stdout, "Receipt JSON") {
			t.Fatalf("read as a receipt:\n%s", got.stdout)
		}
	})

	// B-offline-44: --policy, --signer-key or --request naming a file that
	// cannot be read exits 2: "read --policy: ..." and the same for the
	// others, for a bundle and for a receipt.
	t.Run("B-offline-44", func(t *testing.T) {
		missing := filepath.Join(t.TempDir(), "absent")
		for _, input := range []string{genuine, receipt} {
			for _, f := range []string{"policy", "signer-key", "request"} {
				cbvWant(t, "B-offline-44 --"+f+" "+input, cbvExec(t, bin, nil, nil, "--"+f, missing, input), 2, "", "read --"+f+":")
			}
		}
	})

	// B-offline-46: a replay (probe) run's record anchors on the in-process
	// mock ledger. The orchestrator's own record on that ledger reads
	// SELF-CONSISTENT ONLY, NOT ANCHORED: exit 1, or 0 with
	// --allow-unanchored.
	t.Run("B-offline-46", func(t *testing.T) {
		const probe = "testdata/round8/orchestrator-e2e-v7-mock.json"
		got := cbvExec(t, bin, nil, nil, "--json", probe)
		cbvWant(t, "B-offline-46", got, 1, "\"verdict_tier\":\"SELF_CONSISTENT_NOT_ANCHORED\"", "")
		cbvWant(t, "B-offline-46 --allow-unanchored", cbvExec(t, bin, nil, nil, "--allow-unanchored", probe), 0, "", "")
	})
}

// B-offline-13: network turned off, file input: full verification and the
// same verdict. In process, every HTTP round trip is made to fail the test;
// the genuine records verify with no call made. The only net/http use in the
// verifier's sources is the URL download in main.go.
func TestCaseB_Offline13_NoNetworkCallOnFileInput(t *testing.T) {
	prev := http.DefaultTransport
	calls := 0
	http.DefaultTransport = cbvNoNetwork(func() { calls++ })
	t.Cleanup(func() { http.DefaultTransport = prev })
	for _, f := range []string{"testdata/round18/run-249-production.json", "testdata/round8/run-239-intact.json",
		"testdata/round40/hardware-run-2026-10.json"} {
		r := verify(cbvLoad(t, f))
		if !r.AllPassed || !r.Anchored {
			t.Fatalf("%s must verify and be anchored offline: tier %s", f, r.VerdictTier)
		}
	}
	rr := verifyReceiptDocument(cbvLoadReceipt(t, "testdata/round10/deny-receipt-run242-production-v2.json"))
	if rr.VerdictTier != "VERIFIED_ANCHORED" {
		t.Fatalf("the receipt must verify offline: %s %s", rr.VerdictTier, rr.Reason)
	}
	if calls != 0 {
		t.Fatalf("file input made %d network calls", calls)
	}
	// Source check: net/http is imported only by main.go.
	matches, _ := filepath.Glob("*.go")
	inner, _ := filepath.Glob("internal/*/*.go")
	for _, f := range append(matches, inner...) {
		if strings.HasSuffix(f, "_test.go") {
			continue
		}
		data, _ := os.ReadFile(f)
		if (bytes.Contains(data, []byte(`"net/http"`)) || bytes.Contains(data, []byte(`"net"`))) && f != "main.go" {
			t.Errorf("%s imports a network package", f)
		}
	}
}

type cbvNoNetwork func()

func (f cbvNoNetwork) RoundTrip(*http.Request) (*http.Response, error) {
	f()
	return nil, io.ErrUnexpectedEOF
}

// B-offline-12 (in process): the download itself.
func TestCaseB_Offline12_DownloadReasons(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/gone" {
			w.WriteHeader(http.StatusGone)
			return
		}
		_, _ = w.Write([]byte(`{"ok":true}`))
	}))
	defer srv.Close()
	if _, err := fetchBundleHTTP(srv.URL + "/gone"); err == nil || !strings.Contains(err.Error(), "410") {
		t.Fatalf("a 410 must be refused with its status: %v", err)
	}
	if body, err := fetchBundleHTTP(srv.URL + "/ok"); err != nil || string(body) != `{"ok":true}` {
		t.Fatalf("a 200 body must be returned unchanged: %q %v", body, err)
	}
}

// B-offline-42 (in process): manifest_hash wins over a receipt key.
func TestCaseB_Offline42_BundleWinsOverReceiptKey(t *testing.T) {
	for _, kind := range artifacts.ReceiptKinds {
		doc := []byte(`{"manifest_hash":"x","` + kind + `":{}}`)
		if isReceiptDocument(doc) {
			t.Errorf("%s with manifest_hash read as a receipt", kind)
		}
		if !isReceiptDocument([]byte(`{"` + kind + `":{}}`)) {
			t.Errorf("control: %s alone must read as a receipt", kind)
		}
	}
}

// B-offline-47 (SUSPECT, fixed): mapped to
// TestCaseB_Offline47_MalformedJobBlockFailsOffline (caselist_v_test.go).

// ---------------------------------------------------------------------
// Halt and refusal receipts.

// B-receipt-39: a v3 anchor but no receipt_context, or a context with a v1
// or v2 anchor: FAILED.
func TestCaseB_Receipt39_ContextAndAnchorKindMustAgree(t *testing.T) {
	v3 := cbvLoadReceipt(t, "testdata/round59/run-3236-account-refusal-receipt.json")
	if r := verifyReceiptDocument(v3); r.VerdictTier != "VERIFIED_ANCHORED" {
		t.Fatalf("control: run 3236's receipt must verify: %s %s", r.VerdictTier, r.Reason)
	}
	ctx := v3.ReceiptContext
	v3.ReceiptContext = nil
	r := verifyReceiptDocument(v3)
	if r.VerdictTier != "FAILED" || !strings.Contains(r.Reason, "binds a receipt_context, and the document carries none") {
		t.Fatalf("v3 anchor with no context: %s %s", r.VerdictTier, r.Reason)
	}
	for _, f := range []string{"testdata/round10/deny-receipt-run242-production-v2.json", "testdata/round10/deny-receipt-run241-production.json"} {
		d := cbvLoadReceipt(t, f)
		d.ReceiptContext = ctx
		r := verifyReceiptDocument(d)
		if r.VerdictTier != "FAILED" || !strings.Contains(r.Reason, "carries a receipt_context, and its anchor does not bind one") {
			t.Fatalf("%s with a context: %s %s", f, r.VerdictTier, r.Reason)
		}
		if !receiptExitShouldFail(r, true) {
			t.Fatal("a failed receipt fails even with --allow-unanchored")
		}
	}
}

// B-receipt-43: a receipt entry by a pinned key outside that key's period:
// FAILED "outside the period".
func TestCaseB_Receipt43_ReceiptEntryOutsideTheKeysPeriod(t *testing.T) {
	// The genuine run 241 receipt, logged by key 1, with key 1's period
	// moved to end before its entry.
	d := cbvLoadReceipt(t, "testdata/round10/deny-receipt-run241-production.json")
	if r := verifyReceiptDocument(d); r.VerdictTier != "VERIFIED_ANCHORED" {
		t.Fatalf("control: run 241's receipt must verify: %s %s", r.VerdictTier, r.Reason)
	}
	prev := pinnedEntrySigners
	moved := make(map[string]pinnedSigner, len(prev))
	for fp, k := range prev {
		moved[fp] = k
	}
	k1 := moved[verdifaxLogSigningKey1Fingerprint]
	k1.NotAfter = d.ReceiptAnchor.IntegratedTime
	moved[verdifaxLogSigningKey1Fingerprint] = k1
	pinnedEntrySigners = moved
	t.Cleanup(func() { pinnedEntrySigners = prev })
	r := verifyReceiptDocument(d)
	if r.VerdictTier != "FAILED" || !strings.Contains(r.Reason, "outside the period") {
		t.Fatalf("receipt entry after its key's period: %s %s", r.VerdictTier, r.Reason)
	}
	// The same on the test log.
	pinnedEntrySigners = prev
	l := fixedTestLog(t)
	l.install(t)
	d2 := loadReceiptDoc(t)
	anchorReceiptOn(t, l, d2, 2*time.Second)
	fp := signerFingerprint(t, l.signer)
	k := pinnedEntrySigners[fp]
	k.NotBefore = d2.ReceiptAnchor.IntegratedTime + 1
	pinnedEntrySigners[fp] = k
	if r := verifyReceiptDocument(d2); r.VerdictTier != "FAILED" || !strings.Contains(r.Reason, "outside the period") {
		t.Fatalf("test-log receipt entry before its key's period: %s %s", r.VerdictTier, r.Reason)
	}
}

// B-receipt-44: an entry exactly 600 s after the clock passes, 601 s fails;
// exactly 300 s before passes, 301 s before fails. The gap is truncated to
// whole seconds, so up to 600.99 s passes.
func TestCaseB_Receipt44_ReceiptWindowEdges(t *testing.T) {
	cases := []struct {
		name  string
		after time.Duration
		pass  bool
	}{
		{"+600 s", 600 * time.Second, true},
		{"+601 s", 601 * time.Second, false},
		{"-300 s", -300 * time.Second, true},
		{"-301 s", -301 * time.Second, false},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			l := fixedTestLog(t)
			l.install(t)
			d := loadReceiptDoc(t)
			clock, err := time.Parse(time.RFC3339Nano, d.DenyReceipt.DenyClock)
			if err != nil {
				t.Fatal(err)
			}
			d.DenyReceipt.DenyClock = clock.Truncate(time.Second).UTC().Format(time.RFC3339Nano)
			d.DenyReceipt.Hash = ""
			if _, err := artifacts.BuildDenyReceiptHash(d.DenyReceipt); err != nil {
				t.Fatal(err)
			}
			anchorReceiptOn(t, l, d, c.after)
			r := verifyReceiptDocument(d)
			if c.pass {
				if r.VerdictTier != "VERIFIED_ANCHORED" {
					t.Fatalf("%s: %s %s", c.name, r.VerdictTier, r.Reason)
				}
				return
			}
			if r.VerdictTier != "FAILED" || !strings.Contains(r.Reason, "outside the 600-second window") {
				t.Fatalf("%s: %s %s", c.name, r.VerdictTier, r.Reason)
			}
		})
	}
	// Truncation: on the genuine fractional clock (.75179 s), an entry at
	// the whole second just past clock+601 s is 600.25 s late and passes.
	l := fixedTestLog(t)
	l.install(t)
	d := loadReceiptDoc(t)
	anchorReceiptOn(t, l, d, 601*time.Second)
	r := verifyReceiptDocument(d)
	if r.VerdictTier != "VERIFIED_ANCHORED" || r.GapSeconds == nil || *r.GapSeconds != 600 {
		t.Fatalf("an entry 600.25 s after the clock reads a 600 s gap and passes: %s %s %v", r.VerdictTier, r.Reason, r.GapSeconds)
	}
}

// ---------------------------------------------------------------------
// Formal proof binding.

// B-formal-05: the formal_verification section edited with its hash
// recomputed, on an older record with no second entry (run 237). No hash
// catches it: the verdict is partial coverage at best, and the field is
// listed as uncovered.
func TestCaseB_Formal05_RecomputedEditOnAnOlderRecord(t *testing.T) {
	data := readTestRecord(t, "testdata/round6/run-237-intact.json")
	edited, ok := tamperSetAt(data, tamperKeySteps("formal_verification.commit_sha"), strings.Repeat("e", 40))
	if !ok {
		t.Fatal("could not edit formal_verification.commit_sha")
	}
	edited = tamperRecompute(edited)
	b := cbvDecode(t, edited)
	if b.FormalVerification.CommitSHA != strings.Repeat("e", 40) {
		t.Fatal("the edit did not stick")
	}
	r := verify(b)
	if !r.AllPassed || r.VerdictTier != "ANCHORED_PARTIAL_COVERAGE" || completeRecordAnchored(r) {
		t.Fatalf("the recomputed edit passes, at partial coverage only: tier=%s passed=%t", r.VerdictTier, r.AllPassed)
	}
	if !exitShouldFail(r, false, false) && !partialCoverageExit(r, false) {
		t.Fatal("a partial-coverage record must not exit 0 without --allow-partial")
	}
	uncovered := strings.Join(uncoveredFields(edited, r), "\n")
	if !strings.Contains(uncovered, "formal_verification") {
		t.Fatalf("formal_verification must be listed as uncovered:\n%s", uncovered)
	}
}

// B-formal-07: an older record with no section is reported "absent (no
// claim)", not a failure.
func TestCaseB_Formal07_NoSectionIsAbsentNotAFailure(t *testing.T) {
	data := readTestRecord(t, "testdata/round6/run-237-intact.json")
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "formal_verification")
	raw, _ := json.Marshal(m)
	raw = tamperRecompute(raw)
	b := cbvDecode(t, raw)
	if b.FormalVerification.Kind != "" {
		t.Fatal("the section must be gone")
	}
	r := verify(b)
	for _, c := range r.Categories {
		if c.Name == "formal_verification" {
			t.Fatalf("no row is checked for an absent section: %+v", c)
		}
	}
	if !r.AllPassed {
		t.Fatalf("an absent section is no failure: tier %s %v", r.VerdictTier, r.CrossChecks)
	}
	if s := buildEvidenceSummary(b, r, false); s.FormalVerification != "absent (no claim)" {
		t.Fatalf("summary says %q", s.FormalVerification)
	}
}

// B-formal-08: section stripped from a record with a second entry (run 239):
// the fifth value recomputes over an empty section to a constant that does
// not match the anchored digest; FAILED.
func TestCaseB_Formal08_StrippedSectionBreaksTheSecondEntry(t *testing.T) {
	data := readTestRecord(t, "testdata/round8/run-239-intact.json")
	var m map[string]json.RawMessage
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	delete(m, "formal_verification")
	raw, _ := json.Marshal(m)
	raw = tamperRecompute(raw)
	b := cbvDecode(t, raw)
	empty := artifacts.RecomputeFormalVerificationHash(artifacts.FormalVerification{})
	pairs := artifacts.AnchoredRecordPairs(b)
	if pairs[4].Name != "formal_verification" || pairs[4].Value != empty {
		t.Fatalf("the fifth value must be the empty-section constant: %+v", pairs[4])
	}
	r := verify(b)
	if r.BundleAnchor.Match {
		t.Fatalf("the second entry must not match a stripped section: %+v", r.BundleAnchor)
	}
	mustFail(t, "formal_verification stripped from run 239", r)
}

// B-formal-09: kind blanked, other fields kept. The section is treated as
// absent and its hash not checked; only the second entry catches it.
func TestCaseB_Formal09_BlankedKindOnlyTheSecondEntryCatches(t *testing.T) {
	b := cbvLoad(t, "testdata/round8/run-239-intact.json")
	b.FormalVerification.Kind = ""
	r := verify(b)
	for _, c := range r.Categories {
		if c.Name == "formal_verification" {
			t.Fatalf("a blank kind must skip the section's row: %+v", c)
		}
	}
	for _, c := range r.Seals {
		if c.Field == "formal_verification" {
			t.Fatalf("a blank kind must skip the section's seal row: %+v", c)
		}
	}
	if r.BundleAnchor.Match {
		t.Fatalf("the second entry must catch the blanked kind: %+v", r.BundleAnchor)
	}
	mustFail(t, "formal_verification.kind blanked on run 239", r)
}

// B-formal-10 (SUSPECT, fixed): mapped to
// TestCaseB_Formal10_UnknownFormalVerificationKindIsRefused (caselist_v_test.go).

// ---------------------------------------------------------------------
// Hardware quote before the record (the verifier's half).

func cbvHardware(t *testing.T) *artifacts.AuditBundle {
	t.Helper()
	return cbvLoad(t, "testdata/round40/hardware-run-2026-10.json")
}

func cbvQuoteFails(t *testing.T, id string, b *artifacts.AuditBundle, want string) {
	t.Helper()
	c := verifySevSnpQuote(b)
	if c.Match || !strings.Contains(c.Computed, want) {
		t.Fatalf("%s: quote row %+v, want a failure saying %q", id, c, want)
	}
}

// B-sevsnp-19: sev_snp claimed but the quote, VLEK or chain is missing:
// fails, "quote evidence missing".
// B-sevsnp-20: quote_b64 is not valid base64: fails, "quote_b64 undecodable".
// B-sevsnp-21: a post-run record missing the envelope or record hash: fails,
// "bundle missing envelope/aer hashes".
// B-sevsnp-22: no verification block: fails.
// B-sevsnp-24: stated report_version or signing_key_type differs from the
// report: fails, "do not match the AMD report".
// B-sevsnp-26: an older record with no policy_hex or vmpl: not compared; no
// failure.
// B-sevsnp-27: any of the three verified flags false while the report
// verifies: fails.
func TestCaseB_Sevsnp19to27_QuoteRowOnTheHardwareRun(t *testing.T) {
	if c := verifySevSnpQuote(cbvHardware(t)); !c.Match {
		t.Fatalf("control: the genuine hardware run's quote must verify: %+v", c)
	}
	t.Run("B-sevsnp-19", func(t *testing.T) {
		for name, edit := range map[string]func(*artifacts.AuditBundle){
			"quote": func(b *artifacts.AuditBundle) { b.HardwareAttestation.QuoteB64 = "" },
			"vlek":  func(b *artifacts.AuditBundle) { b.HardwareAttestation.VLEKCertPEM = "" },
			"chain": func(b *artifacts.AuditBundle) { b.HardwareAttestation.CertChainPEM = "" },
		} {
			b := cbvHardware(t)
			edit(b)
			cbvQuoteFails(t, "B-sevsnp-19 "+name, b, "quote evidence missing")
		}
	})
	t.Run("B-sevsnp-20", func(t *testing.T) {
		b := cbvHardware(t)
		b.HardwareAttestation.QuoteB64 = "!!not base64!!"
		cbvQuoteFails(t, "B-sevsnp-20", b, "quote_b64 undecodable")
	})
	t.Run("B-sevsnp-21", func(t *testing.T) {
		for name, edit := range map[string]func(*artifacts.AuditBundle){
			"envelope hash": func(b *artifacts.AuditBundle) { b.FinalVFA.EnvelopeHash = "" },
			"record hash":   func(b *artifacts.AuditBundle) { b.FinalVFA.AerHash = "" },
		} {
			b := cbvHardware(t)
			b.ExecutionRecord = nil // a post-run record: the quote binds the envelope and record hashes
			edit(b)
			cbvQuoteFails(t, "B-sevsnp-21 "+name, b, "bundle missing envelope/aer hashes")
		}
	})
	t.Run("B-sevsnp-22", func(t *testing.T) {
		b := cbvHardware(t)
		b.HardwareAttestation.Verification = nil
		cbvQuoteFails(t, "B-sevsnp-22", b, "carries no verification block")
	})
	t.Run("B-sevsnp-24", func(t *testing.T) {
		b := cbvHardware(t)
		b.HardwareAttestation.Verification.ReportVersion++
		cbvQuoteFails(t, "B-sevsnp-24 report_version", b, "do not match the AMD report: verification.report_version")
		b = cbvHardware(t)
		b.HardwareAttestation.Verification.SigningKeyType = "vcek"
		cbvQuoteFails(t, "B-sevsnp-24 signing_key_type", b, "do not match the AMD report: verification.signing_key_type")
	})
	t.Run("B-sevsnp-26", func(t *testing.T) {
		b := cbvHardware(t)
		if v := b.HardwareAttestation.Verification; v.PolicyHex != "" || v.VMPL != nil {
			t.Fatalf("the October 2026 record predates policy_hex and vmpl: %+v", v)
		}
		if c := verifySevSnpQuote(b); !c.Match {
			t.Fatalf("absent policy_hex and vmpl are not compared: %+v", c)
		}
	})
	t.Run("B-sevsnp-27", func(t *testing.T) {
		for name, edit := range map[string]func(*artifacts.SevSnpVerifyClaim){
			"chain_verified":     func(v *artifacts.SevSnpVerifyClaim) { v.ChainVerified = false },
			"signature_verified": func(v *artifacts.SevSnpVerifyClaim) { v.SignatureVerified = false },
			"report_data_bound":  func(v *artifacts.SevSnpVerifyClaim) { v.ReportDataBound = false },
		} {
			b := cbvHardware(t)
			edit(b.HardwareAttestation.Verification)
			cbvQuoteFails(t, "B-sevsnp-27 "+name, b, "the report verifies, the record says it does not")
		}
	})
}

// B-sevsnp-30: a record that says hardware_attested false but whose slot is
// not the hw.none constant: the execution_record_hardware row fails.
func TestCaseB_Sevsnp30_NoHardwareClaimWithAFilledSlot(t *testing.T) {
	b := cbvLoad(t, "testdata/round18/run-249-production.json")
	if b.ExecutionRecord == nil || b.ExecutionRecord.HardwareAttested ||
		b.ExecutionRecord.HardwareAttestationHash != artifacts.NoHardwareAttestationHash {
		t.Fatalf("control: run 249 seals hw.none: %+v", b.ExecutionRecord)
	}
	row := func(b *artifacts.AuditBundle) HashCheck {
		for _, c := range verifyExecutionRecord(b) {
			if c.Name == "execution_record_hardware" {
				return c
			}
		}
		t.Fatal("no execution_record_hardware row")
		return HashCheck{}
	}
	if c := row(b); !c.Match {
		t.Fatalf("control: the hw.none row matches: %+v", c)
	}
	b.ExecutionRecord.HardwareAttestationHash = strings.Repeat("a", 64)
	if c := row(b); c.Match {
		t.Fatalf("hardware_attested false with a filled slot must fail the row: %+v", c)
	}
	if r := verify(b); r.AllPassed {
		t.Fatal("the record must fail")
	}
}

// ---------------------------------------------------------------------
// Air-gap queue: the public verifier's half.

// B-airgap-56: the public verifier given an air-gap record checks no
// public-log entry. The verdict is at most SELF_CONSISTENT_NOT_ANCHORED,
// with a failing exit unless unanchored records are accepted.
func TestCaseB_Airgap56_AirGapRecordIsNeverAnchored(t *testing.T) {
	data := readTestRecord(t, "testdata/round8/orchestrator-e2e-v7-mock.json")
	// The orchestrator's v7 record, as the air-gap ledger seals it: the
	// backend and the entry number it writes (airgap_ledger.go).
	s := string(data)
	s = strings.ReplaceAll(s, `"backend":"mock"`, `"backend":"airgap"`)
	s = strings.ReplaceAll(s, `"backend": "mock"`, `"backend": "airgap"`)
	s = strings.ReplaceAll(s, `"ledger_backend":"mock"`, `"ledger_backend":"airgap"`)
	s = strings.ReplaceAll(s, `"ledger_backend": "mock"`, `"ledger_backend": "airgap"`)
	b := cbvDecode(t, []byte(s))
	if b.RekorAnchor.Backend != "airgap" {
		t.Fatalf("backend not set: %q", b.RekorAnchor.Backend)
	}
	raw, _ := json.Marshal(b)
	raw = tamperRecompute(raw)
	b = cbvDecode(t, raw)
	if b.BundleAnchor != nil {
		digest := artifacts.ComputeAnchoredRecordDigest(b)
		b.BundleAnchor.AnchoredDigest = digest
		b.BundleAnchor.LeafHashHex = artifacts.ComputeBundleLeafHash(b.Envelope.EnvelopeID, digest)
	}
	r := verify(b)
	if r.RekorAnchor.Performed || r.BundleAnchor.Performed || r.EntryAuth.Performed || r.Anchored {
		t.Fatalf("no public-log entry is checked for an air-gap record: rekor=%+v bundle=%+v", r.RekorAnchor, r.BundleAnchor)
	}
	if r.VerdictTier != "SELF_CONSISTENT_NOT_ANCHORED" && r.VerdictTier != "FAILED" {
		t.Fatalf("an air-gap record is at most SELF_CONSISTENT_NOT_ANCHORED: %s", r.VerdictTier)
	}
	if r.VerdictTier != "SELF_CONSISTENT_NOT_ANCHORED" {
		t.Fatalf("the resealed record must be self-consistent: %s %v", r.VerdictTier, r.CrossChecks)
	}
	if !exitShouldFail(r, false, false) || exitShouldFail(r, false, true) {
		t.Fatal("an air-gap record fails unless --allow-unanchored is passed")
	}
}

// ---------------------------------------------------------------------
// Federation: hosted-copy statements.

func cbvCopyKeys(t *testing.T) (*ecdsa.PrivateKey, map[string]copyStatementKey) {
	t.Helper()
	return testCopyKey(t, 0)
}

// B-fed-42: a malformed header or no pinned key fails.
func TestCaseB_Fed42_MalformedHeaderOrNoPinnedKey(t *testing.T) {
	servedBeforeLogForTest(t)
	key, keys := cbvCopyKeys(t)
	record := []byte(`{"run_id":7,"manifest_hash":"x"}`)
	sum := sha256.Sum256(record)
	token := strings.Repeat("d", 32)
	good := copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "o", Kind: "bundle",
		OriginRunID: 7, RecordSHA256: hex.EncodeToString(sum[:]), Sequence: 1, StatedAt: "2026-11-27T15:00:00Z"}
	h := signCopyStatement(key, good)
	if c := checkCopyStatement(h, "", token, record, copySignOff{}, keys); !c.OK {
		t.Fatalf("control: a good statement: %+v", c)
	}
	parts := strings.Split(h, ".")
	cases := []struct{ name, header, want string }{
		{"one part", parts[0], "not two base64url parts"},
		{"three parts", h + ".x", "not two base64url parts"},
		{"empty", "", "not two base64url parts"},
		{"statement not base64url", "***." + parts[1], "not base64url"},
		{"signature not base64url", parts[0] + ".***", "not base64url"},
		{"empty statement", "." + parts[1], "not base64url"},
		{"empty signature", parts[0] + ".", "not base64url"},
	}
	for _, c := range cases {
		if got := checkCopyStatement(c.header, "", token, record, copySignOff{}, keys); got.OK || !strings.Contains(got.Reason, c.want) {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}
	if got := checkCopyStatement(h, "", token, record, copySignOff{}, map[string]copyStatementKey{}); got.OK ||
		!strings.Contains(got.Reason, "pins no copy-statement key") {
		t.Errorf("no pinned key: %+v", got)
	}
}

// B-fed-43: wrong format, drop action, token mismatch, missing fields: fails.
func TestCaseB_Fed43_StatementFieldsAreChecked(t *testing.T) {
	servedBeforeLogForTest(t)
	key, keys := cbvCopyKeys(t)
	record := []byte(`{"run_id":7,"manifest_hash":"x"}`)
	sum := sha256.Sum256(record)
	token := strings.Repeat("d", 32)
	good := copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "o", Kind: "bundle",
		OriginRunID: 7, RecordSHA256: hex.EncodeToString(sum[:]), Sequence: 1, StatedAt: "2026-11-27T15:00:00Z"}
	cases := []struct {
		name string
		edit func(*copyStatement)
		want string
	}{
		{"wrong format", func(s *copyStatement) { s.Format = "verdifax.hosted-copy-statement.v0" }, "the format of the statement is"},
		{"drop action", func(s *copyStatement) { s.Action = "drop" }, "not one that keeps a copy"},
		{"token mismatch", func(s *copyStatement) { s.Token = strings.Repeat("e", 32) }, "the statement is for token"},
		{"no origin", func(s *copyStatement) { s.Origin = "" }, "names no origin, sequence or time"},
		{"no sequence", func(s *copyStatement) { s.Sequence = 0 }, "names no origin, sequence or time"},
		{"no time", func(s *copyStatement) { s.StatedAt = "" }, "names no origin, sequence or time"},
		{"time not RFC 3339", func(s *copyStatement) { s.StatedAt = "yesterday" }, "names no origin, sequence or time"},
	}
	for _, c := range cases {
		s := good
		c.edit(&s)
		if got := checkCopyStatement(signCopyStatement(key, s), "", token, record, copySignOff{}, keys); got.OK || !strings.Contains(got.Reason, c.want) {
			t.Errorf("%s: %+v, want %q", c.name, got, c.want)
		}
	}
	// A signed statement with a field this verifier does not model.
	raw, _ := json.Marshal(good)
	raw = bytes.Replace(raw, []byte("{"), []byte(`{"extra":1,`), 1)
	d := sha256.Sum256(raw)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
	h := base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
	if got := checkCopyStatement(h, "", token, record, copySignOff{}, keys); got.OK || !strings.Contains(got.Reason, "not a copy statement") {
		t.Errorf("unknown field: %+v", got)
	}
}

// keep strconv imported for table names built at run time.
var _ = strconv.Itoa
