package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"strings"
	"testing"
	"time"
)

// Round 65, N40: a hosted copy's served statement checks only with a pinned
// copy-statement key, only for its own token, bytes and run, and only when
// it keeps the copy.
func TestACopyStatementBindsTheTokenToTheRecord(t *testing.T) {
	servedBeforeLogForTest(t)
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	fpSum := sha256.Sum256(der)
	keys := map[string]copyStatementKey{hex.EncodeToString(fpSum[:]): {Label: "test copy-statement key",
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}
	record := []byte(`{"run_id":282,"kind":"bundle"}`)
	sum := sha256.Sum256(record)
	token := strings.Repeat("a", 32)
	header := func(k *ecdsa.PrivateKey, s copyStatement) string {
		raw, _ := json.Marshal(s)
		d := sha256.Sum256(raw)
		sig, _ := ecdsa.SignASN1(rand.Reader, k, d[:])
		return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
	}
	good := copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "attested.verdifax.com", Kind: "bundle",
		OriginRunID: 282, RecordSHA256: hex.EncodeToString(sum[:]), Sequence: 9, StatedAt: "2026-11-26T15:00:00.5Z"}
	if c := checkCopyStatement(header(key, good), "", token, record, copySignOff{}, keys); !c.OK || c.RunID != 282 || c.Sequence != 9 {
		t.Fatalf("a good statement: %+v", c)
	}
	cases := map[string]func() (string, string, []byte){
		"another key":    func() (string, string, []byte) { return header(other, good), token, record },
		"another token":  func() (string, string, []byte) { return header(key, good), strings.Repeat("b", 32), record },
		"other bytes":    func() (string, string, []byte) { return header(key, good), token, []byte(`{"run_id":282,"kind":"x"}`) },
		"a withdrawal":   func() (string, string, []byte) { d := good; d.Action = "drop"; return header(key, d), token, record },
		"another run":    func() (string, string, []byte) { d := good; d.OriginRunID = 283; return header(key, d), token, record },
		"another format": func() (string, string, []byte) { d := good; d.Format = "v0"; return header(key, d), token, record },
		"not two parts":  func() (string, string, []byte) { return "abc", token, record },
		"a changed byte": func() (string, string, []byte) { h := header(key, good); return "x" + h[1:], token, record },
	}
	for name, mk := range cases {
		h, tok, rec := mk()
		if c := checkCopyStatement(h, "", tok, rec, copySignOff{}, keys); c.OK || c.Reason == "" {
			t.Errorf("%s: %+v, want a failure with its reason", name, c)
		}
	}
	if c := checkCopyStatement(header(key, good), "", token, record, copySignOff{}, nil); c.OK {
		t.Errorf("a verifier that pins no copy-statement key passed a statement")
	}
}

// Round 65, N40: every pinned copy-statement key is a P-256 public key whose
// fingerprint, the hex SHA-256 of its DER SubjectPublicKeyInfo, is the one it
// is pinned under, and the machine's key made on November 26, 2026 is pinned.
func TestEveryPinnedCopyStatementKeyMatchesItsFingerprint(t *testing.T) {
	const machine = "93a6eb8db2b50f62c462cc92e588e9f3bd98668c81e8cffad4f7dd4f4c2afe7e"
	if _, ok := copyStatementKeys[machine]; !ok {
		t.Fatalf("the hardware machine's copy-statement key %s is not pinned", machine)
	}
	for fp, k := range copyStatementKeys {
		block, _ := pem.Decode([]byte(k.PEM))
		if block == nil {
			t.Fatalf("%s: the pinned PEM does not decode", fp)
		}
		sum := sha256.Sum256(block.Bytes)
		if got := hex.EncodeToString(sum[:]); got != fp {
			t.Fatalf("%s: the pinned key's fingerprint is %s", fp, got)
		}
		parsed, err := x509.ParsePKIXPublicKey(block.Bytes)
		pub, ok := parsed.(*ecdsa.PublicKey)
		if err != nil || !ok || pub.Curve != elliptic.P256() {
			t.Fatalf("%s: the pinned key is not an ECDSA P-256 key", fp)
		}
		if k.Label == "" {
			t.Fatalf("%s: the pinned key has no label", fp)
		}
	}
}

// testCopyKey makes a pinned test copy-statement key accepted from notBefore.
func testCopyKey(t *testing.T, notBefore int64) (*ecdsa.PrivateKey, map[string]copyStatementKey) {
	t.Helper()
	key, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKIXPublicKey(&key.PublicKey)
	fp := sha256.Sum256(der)
	return key, map[string]copyStatementKey{hex.EncodeToString(fp[:]): {Name: "test", Label: "test copy-statement key", NotBefore: notBefore,
		PEM: string(pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: der}))}}
}

func signCopyStatement(k *ecdsa.PrivateKey, s copyStatement) string {
	raw, _ := json.Marshal(s)
	d := sha256.Sum256(raw)
	sig, _ := ecdsa.SignASN1(rand.Reader, k, d[:])
	return base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
}

// Round 66, N48: the sign-off file served at the same link is checked by the
// tool, not by eye, and the record's kind is read from the record.
func TestACopyStatementChecksTheSignOffFileAndTheKind(t *testing.T) {
	servedBeforeLogForTest(t)
	key, keys := testCopyKey(t, 0)
	record := []byte(`{"run_id":282,"manifest_hash":"x"}`)
	receipt := []byte(`{"run_id":282,"deny_receipt":{}}`)
	signoff := []byte(`[{"decision":"approve"}]`)
	rs, ss := sha256.Sum256(record), sha256.Sum256(signoff)
	token := strings.Repeat("a", 32)
	good := copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "attested.verdifax.com", Kind: "bundle",
		OriginRunID: 282, RecordSHA256: hex.EncodeToString(rs[:]), SignOffSHA256: hex.EncodeToString(ss[:]), Sequence: 9, StatedAt: "2026-11-27T15:00:00Z"}
	h := signCopyStatement(key, good)
	if c := checkCopyStatement(h, "", token, record, copySignOff{Given: true, Bytes: signoff}, keys); !c.OK || !c.SignOffChecked {
		t.Fatalf("the served sign-off file with its stated SHA-256: %+v", c)
	}
	if c := checkCopyStatement(h, "", token, record, copySignOff{Given: true, Bytes: append([]byte(" "), signoff...)}, keys); c.OK || !strings.Contains(c.Reason, "sign-off file") {
		t.Errorf("a sign-off file one byte off passed: %+v", c)
	}
	if c := checkCopyStatement(h, "", token, record, copySignOff{Strict: true}, keys); c.OK || !strings.Contains(c.Reason, "--strict-signoff") {
		t.Errorf("--strict-signoff with no sign-off file passed: %+v", c)
	}
	if c := checkCopyStatement(h, "", token, record, copySignOff{}, keys); !c.OK || c.SignOffChecked {
		t.Errorf("without --strict-signoff a missing file must pass and read not checked: %+v", c)
	}
	none := good
	none.SignOffSHA256 = ""
	if c := checkCopyStatement(signCopyStatement(key, none), "", token, record, copySignOff{Given: true, Bytes: signoff}, keys); c.OK {
		t.Errorf("a sign-off file given for a statement that names none passed: %+v", c)
	}
	if c := checkCopyStatement(signCopyStatement(key, none), "", token, record, copySignOff{Strict: true}, keys); !c.OK {
		t.Errorf("a statement that names no sign-off file needs none, even under --strict-signoff: %+v", c)
	}
	asReceipt := good
	asReceipt.Kind = "receipt"
	if c := checkCopyStatement(signCopyStatement(key, asReceipt), "", token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "is a bundle") {
		t.Errorf("a bundle stated as a receipt passed: %+v", c)
	}
	rr := sha256.Sum256(receipt)
	asBundle := good
	asBundle.RecordSHA256 = hex.EncodeToString(rr[:])
	if c := checkCopyStatement(signCopyStatement(key, asBundle), "", token, receipt, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "is a receipt") {
		t.Errorf("a receipt stated as a bundle passed: %+v", c)
	}
	asBundle.Kind = "receipt"
	if c := checkCopyStatement(signCopyStatement(key, asBundle), "", token, receipt, copySignOff{}, keys); !c.OK {
		t.Errorf("a receipt stated as a receipt: %+v", c)
	}
}

// Round 66, N49: a copy-statement key vouches only for statements stated
// within its period, and the machine's key from the moment KMS created it.
func TestACopyStatementKeyIsAcceptedOnlyWithinItsPeriod(t *testing.T) {
	servedBeforeLogForTest(t)
	key, keys := testCopyKey(t, copyStatementKeyCreatedUnix)
	record := []byte(`{"run_id":5}`)
	sum := sha256.Sum256(record)
	token := strings.Repeat("c", 32)
	s := copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "o", Kind: "bundle", OriginRunID: 5,
		RecordSHA256: hex.EncodeToString(sum[:]), Sequence: 1}
	s.StatedAt = time.Unix(copyStatementKeyCreatedUnix-1, 0).UTC().Format(time.RFC3339Nano)
	if c := checkCopyStatement(signCopyStatement(key, s), "", token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "outside the period") {
		t.Errorf("a statement dated before the key existed passed: %+v", c)
	}
	s.StatedAt = time.Unix(copyStatementKeyCreatedUnix, 0).UTC().Format(time.RFC3339Nano)
	if c := checkCopyStatement(signCopyStatement(key, s), "", token, record, copySignOff{}, keys); !c.OK {
		t.Errorf("a statement dated at the key's creation: %+v", c)
	}
	for fp, k := range copyStatementKeys {
		if k.NotBefore == 0 || k.Name == "" || k.Custody == "" || k.Purpose == "" || k.FirstUse == "" {
			t.Errorf("%s: a pinned copy-statement key needs a period start, a name, custody, purpose and first use for --keys", fp)
		}
	}
	if k := copyStatementKeys["93a6eb8db2b50f62c462cc92e588e9f3bd98668c81e8cffad4f7dd4f4c2afe7e"]; k.NotBefore != 1795725762 || k.NotAfter != 0 {
		t.Errorf("the machine's key must be accepted from 2026-11-26T20:42:42Z, its KMS creation, with no end: %+v", k)
	}
}

// servedBeforeLogForTest treats every statement as one served before
// statements were logged, so a test of the other checks needs no log entry.
func servedBeforeLogForTest(t *testing.T) {
	t.Helper()
	prev := copyStatementServedBeforeLog
	copyStatementServedBeforeLog = func(string) bool { return true }
	t.Cleanup(func() { copyStatementServedBeforeLog = prev })
}

// copyStatementEntry logs a statement on test log l under signer and returns
// the X-Verdifax-Hosted-Copy-Anchor value for it.
func copyStatementEntry(t *testing.T, l *testLog, signer *ecdsa.PrivateKey, header string, integrated int64) string {
	t.Helper()
	raw, err := base64.RawURLEncoding.DecodeString(strings.Split(header, ".")[0])
	if err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	leaf := hex.EncodeToString(sum[:])
	prevSigner, prevTime := l.signer, l.integratedTime
	l.signer, l.integratedTime = signer, integrated
	a := l.entry(t, leaf, leaf)
	l.signer, l.integratedTime = prevSigner, prevTime
	js, _ := json.Marshal(copyStatementAnchor{LogEntryID: a.LogEntryID, LogID: a.LogID, LeafHashHex: a.LeafHashHex, EntryBody: a.EntryBody,
		LogIndex: a.LogIndex, TreeSize: a.TreeSize, RootHashHex: a.RootHashHex, InclusionPath: a.InclusionPath, Checkpoint: a.Checkpoint,
		SignedEntryTimestamp: a.SignedEntryTimestamp, IntegratedTime: a.IntegratedTime})
	return base64.RawURLEncoding.EncodeToString(js)
}

// Round 67, N53: a statement is accepted only with its own public-log entry,
// signed by the same copy-statement key, and the key's period is judged by
// the log's time, never by the time the statement states; a statement with
// no entry passes only when it is one of those served before statements were
// logged.
func TestACopyStatementIsJudgedByItsPublicLogEntry(t *testing.T) {
	l := newTestLog(t)
	l.install(t)
	key, keys := testCopyKey(t, 0)
	for fp, k := range keys {
		k.NotBefore, k.NotAfter = 1792000000, 1793000000
		keys[fp] = k
	}
	other, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	record := []byte(`{"run_id":282,"manifest_hash":"x"}`)
	sum := sha256.Sum256(record)
	token := strings.Repeat("a", 32)
	// Stated inside the period, as a holder of a retired key would write it.
	s := copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "attested.verdifax.com", Kind: "bundle",
		OriginRunID: 282, RecordSHA256: hex.EncodeToString(sum[:]), Sequence: 9, StatedAt: "2026-10-18T12:00:00Z"}
	h := signCopyStatement(key, s)
	if c := checkCopyStatement(h, copyStatementEntry(t, l, key, h, 1792500000), token, record, copySignOff{}, keys); !c.OK || c.LogEntryID == "" || c.ServedBeforeLog {
		t.Fatalf("a statement logged inside the period: %+v", c)
	}
	if c := checkCopyStatement(h, "", token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "no public-log entry") {
		t.Errorf("a statement with no entry and not served before logging: %+v", c)
	}
	if c := checkCopyStatement(h, copyStatementEntry(t, l, key, h, 1793500000), token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "outside the period") {
		t.Errorf("a statement stated inside the period but logged after it (a backdated statement): %+v", c)
	}
	if c := checkCopyStatement(h, copyStatementEntry(t, l, other, h, 1792500000), token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "not by the copy-statement key") {
		t.Errorf("a statement whose entry another key signed: %+v", c)
	}
	s2 := s
	s2.Sequence = 10
	h2 := signCopyStatement(key, s2)
	if c := checkCopyStatement(h, copyStatementEntry(t, l, key, h2, 1792500000), token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "public-log entry is for") {
		t.Errorf("a statement with another statement's entry: %+v", c)
	}
	a := copyStatementEntry(t, l, key, h, 1792500000)
	js, _ := base64.RawURLEncoding.DecodeString(a)
	var ca copyStatementAnchor
	_ = json.Unmarshal(js, &ca)
	ca.IntegratedTime = 1792400000 // a changed log time: the signed entry timestamp no longer verifies
	js, _ = json.Marshal(ca)
	if c := checkCopyStatement(h, base64.RawURLEncoding.EncodeToString(js), token, record, copySignOff{}, keys); c.OK || !strings.Contains(c.Reason, "does not verify") {
		t.Errorf("a statement whose entry's log time was changed: %+v", c)
	}
}

// The 279 statements served before statements were logged, one for every
// copy the hosted service then held, are pinned by their SHA-256 only.
func TestTheStatementsServedBeforeLoggingArePinnedExactly(t *testing.T) {
	if len(copyStatementsBeforeLog) != 279 {
		t.Fatalf("%d statements pinned, want the 279 served before logging on November 28, 2026", len(copyStatementsBeforeLog))
	}
	for d := range copyStatementsBeforeLog {
		if len(d) != 64 || strings.ToLower(d) != d {
			t.Errorf("pinned value %q is not a lowercase SHA-256", d)
		}
	}
}
