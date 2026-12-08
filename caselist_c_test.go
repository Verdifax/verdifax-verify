package main

// Case list group C (business-records/case-list/C-jobs-feed-signoff.md):
// verifier rows. Each test builds the case named by its ID and checks the
// "Right answer" column.

import (
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// C-chain-07: a chain entry logged exactly 600 seconds after the item's time,
// or exactly 300 seconds before it, passes; one second past either edge
// fails.
func TestCaseC_Chain07_WindowEdges(t *testing.T) {
	if artifacts.ReceiptAnchoringWindowSeconds != 600 || anchoringClockSkew != 300*time.Second {
		t.Fatalf("C-chain-07: the window is %d seconds after and %v before", artifacts.ReceiptAnchoringWindowSeconds, anchoringClockSkew)
	}
	l := newTestLog(t)
	l.install(t)
	for _, c := range []struct {
		after time.Duration
		ok    bool
	}{{600 * time.Second, true}, {601 * time.Second, false}, {-300 * time.Second, true}, {-301 * time.Second, false}} {
		chain := activationChain(t, l, 1)
		sealActivation(t, l, &chain[0], c.after)
		got := historyOf(t, chain)
		if got.OK != c.ok {
			t.Errorf("C-chain-07: logged %v after the item's time: ok=%v, want %v (%s)", c.after, got.OK, c.ok, got.Reason)
		}
		if !c.ok && !strings.Contains(got.Reason, "window") {
			t.Errorf("C-chain-07: %v: the reason must name the window: %s", c.after, got.Reason)
		}
	}
}

// C-chain-09: an entry signed by a pinned log key outside that key's period
// of use fails; inside the period it passes.
func TestCaseC_Chain09_PinnedKeyOutsideItsPeriod(t *testing.T) {
	l := newTestLog(t)
	l.install(t)
	chain := activationChain(t, l, 1)
	fp := signerFingerprint(t, l.signer)
	key, pinned := pinnedEntrySigners[fp]
	if !pinned {
		t.Fatal("setup: the test log's key is not pinned")
	}
	t.Cleanup(func() { pinnedEntrySigners[fp] = key })
	if got := historyOf(t, chain); !got.OK {
		t.Fatalf("C-chain-09: inside the key's period: %s", got.Reason)
	}
	logged := chain[0].Anchor.IntegratedTime
	for name, period := range map[string][2]int64{
		"retired at the entry's time": {0, logged},
		"retired before":              {0, logged - 3600},
		"not yet in use":              {logged + 1, 0},
	} {
		k := key
		k.NotBefore, k.NotAfter = period[0], period[1]
		pinnedEntrySigners[fp] = k
		if got := historyOf(t, chain); got.OK || !strings.Contains(got.Reason, "outside the period") {
			t.Errorf("C-chain-09: %s: %+v", name, got)
		}
	}
	k := key
	k.NotBefore, k.NotAfter = logged, logged+1
	pinnedEntrySigners[fp] = k
	if got := historyOf(t, chain); !got.OK {
		t.Errorf("C-chain-09: an entry at the first second of the period passes: %s", got.Reason)
	}
}

// C-reqkey-22: a version 2 request signature seals the whole body's hash,
// the AI output hash and the job link. The record verifies; a changed body
// hash, AI output or job fails.
func TestCaseC_Reqkey22_Version2SealsBodyOutputAndJob(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(nil)
	if err != nil {
		t.Fatal(err)
	}
	build := func() *artifacts.AuditBundle {
		b := &artifacts.AuditBundle{}
		b.Envelope.PayloadHash, b.Envelope.ProgramID = strings.Repeat("a", 64), strings.Repeat("b", 64)
		b.Envelope.RouteID, b.Envelope.RegistryRecordHash = "route", strings.Repeat("c", 64)
		b.AivpT4.AiOutputHash = strings.Repeat("d", 64)
		b.Nrep.Job = &artifacts.JobLink{JobID: "loan-9", StepID: "review", PreviousRecordHashes: []string{strings.Repeat("e", 64)}, Final: true}
		fields := artifacts.SealedRequestFields{PayloadHash: b.Envelope.PayloadHash, ProgramID: b.Envelope.ProgramID, RouteID: b.Envelope.RouteID,
			RegistryRecordHash: b.Envelope.RegistryRecordHash, AiOutputHash: b.AivpT4.AiOutputHash}
		at, body := "2026-11-04T20:00:00Z", strings.Repeat("f", 64)
		sig := ed25519.Sign(priv, artifacts.RequestSignaturePreimageV2(body, fields, b.Nrep.Job, at, requestNonce))
		b.Nrep.RequestSignature = &artifacts.RequestSignature{Version: artifacts.RequestSignatureVersion2, PublicKey: base64.StdEncoding.EncodeToString(pub),
			Signature: base64.StdEncoding.EncodeToString(sig), SignedAt: at, Nonce: requestNonce, BodyHash: body, AiOutputHash: b.AivpT4.AiOutputHash}
		return b
	}
	if c := verifyRequestSignature(build()); !c.Performed || !c.Match || c.BodyHash != strings.Repeat("f", 64) {
		t.Fatalf("C-reqkey-22: a genuine version 2 signature: %+v", c)
	}
	for name, change := range map[string]func(*artifacts.AuditBundle){
		"body hash":               func(b *artifacts.AuditBundle) { b.Nrep.RequestSignature.BodyHash = strings.Repeat("0", 64) },
		"AI output in the record": func(b *artifacts.AuditBundle) { b.AivpT4.AiOutputHash = strings.Repeat("1", 64) },
		"AI output in both": func(b *artifacts.AuditBundle) {
			b.AivpT4.AiOutputHash = strings.Repeat("1", 64)
			b.Nrep.RequestSignature.AiOutputHash = b.AivpT4.AiOutputHash
		},
		"job id":                      func(b *artifacts.AuditBundle) { b.Nrep.Job.JobID = "loan-10" },
		"step id":                     func(b *artifacts.AuditBundle) { b.Nrep.Job.StepID = "other" },
		"previous steps":              func(b *artifacts.AuditBundle) { b.Nrep.Job.PreviousRecordHashes = nil },
		"final flag":                  func(b *artifacts.AuditBundle) { b.Nrep.Job.Final = false },
		"job removed":                 func(b *artifacts.AuditBundle) { b.Nrep.Job = nil },
		"version 2 read as version 1": func(b *artifacts.AuditBundle) { b.Nrep.RequestSignature.Version = "" },
	} {
		b := build()
		change(b)
		if c := verifyRequestSignature(b); !c.Performed || c.Match {
			t.Errorf("C-reqkey-22: %s changed and the signature still matched: %+v", name, c)
		}
	}
}

// C-jobv-21: --job given a folder with no JSON files is unreadable: exit 2.
func TestCaseC_Jobv21_NoJSONFilesInTheJobFolder(t *testing.T) {
	empty := t.TempDir()
	notJSON := t.TempDir()
	if err := os.WriteFile(filepath.Join(notJSON, "notes.txt"), []byte("not a record"), 0o644); err != nil {
		t.Fatal(err)
	}
	for name, dir := range map[string]string{"empty folder": empty, "only a text file": notJSON} {
		if r := caseVRun(t, nil, "--job", dir); r.code != 2 {
			t.Errorf("C-jobv-21: %s: exit %d, want 2\nstdout: %s\nstderr: %s", name, r.code, r.stdout, r.stderr)
		}
	}
}

// C-sov-07: a forked sign-off history, two items at one place, fails.
func TestCaseC_Sov07_ForkedHistoryFails(t *testing.T) {
	l := newTestLog(t)
	l.install(t)
	a := newApprover(t)
	one := artifacts.SignOffTarget{Kind: artifacts.SignOffTargetRecord, RunID: 1, Digest: strings.Repeat("a", 64)}
	chain := signOffChain(t, l, "account-7", a, []artifacts.SignOffTarget{one, one}, []string{artifacts.SignOffApprove, artifacts.SignOffReject})
	if c := checkSignOffHistory(encode(t, chain)); !c.OK {
		t.Fatalf("setup: the whole history must pass: %s", c.Reason)
	}
	// A second item at place 2, following the same first sign-off.
	fork := chain[1]
	fork.Decision, fork.Nonce = artifacts.SignOffApprove, strings.Repeat("0", 31)+"9"
	fork.Signature = base64.StdEncoding.EncodeToString(ed25519.Sign(a.priv, fork.Preimage()))
	sealSignOff(t, l, &fork)
	if fork.SignOffHash == chain[1].SignOffHash || fork.Sequence != chain[1].Sequence {
		t.Fatal("setup: the fork must be another item at the same place")
	}
	for name, items := range map[string][]artifacts.SignOff{
		"both at place 2":     {chain[0], chain[1], fork},
		"fork first":          {chain[0], fork, chain[1]},
		"the same item twice": {chain[0], chain[1], chain[1]},
	} {
		if c := checkSignOffHistory(encode(t, items)); c.OK {
			t.Errorf("C-sov-07: %s passed", name)
		}
	}
}

// signOffHistoryWithHead is a one-item history ending with its head.
func signOffHistoryWithHead(t *testing.T) ([]artifacts.SignOff, *artifacts.SignOffHead) {
	t.Helper()
	l := newTestLog(t)
	l.install(t)
	a := newApprover(t)
	one := artifacts.SignOffTarget{Kind: artifacts.SignOffTargetRecord, RunID: 1, Digest: strings.Repeat("a", 64)}
	chain := signOffChain(t, l, "account-7", a, []artifacts.SignOffTarget{one}, []string{artifacts.SignOffApprove})
	return chain, sealHead(t, l, "account-7", chain)
}

// C-sov-12: a sign-off head exactly at the age limit passes; only an age
// greater than the limit fails.
func TestCaseC_Sov12_HeadAgeExactlyAtTheLimit(t *testing.T) {
	chain, head := signOffHistoryWithHead(t)
	logged := time.Unix(head.Anchor.IntegratedTime, 0)
	atClock(t, logged.Add(defaultHeadMaxAge))
	if c := checkSignOffHistory(history(t, chain, head)); !c.OK || c.CompleteAsOf == "" {
		t.Fatalf("C-sov-12: a head exactly 24 hours old: %+v", c)
	}
	atClock(t, logged.Add(defaultHeadMaxAge+time.Second))
	if c := checkSignOffHistory(history(t, chain, head)); c.OK || !strings.Contains(c.Reason, "older than the limit") {
		t.Fatalf("C-sov-12: a head one second past the limit: %+v", c)
	}
}

// C-sov-13: a sign-off head stated after the check's clock (negative age)
// passes, its age shown as "after this check's clock by".
func TestCaseC_Sov13_HeadAfterTheChecksClock(t *testing.T) {
	chain, head := signOffHistoryWithHead(t)
	atClock(t, time.Unix(head.Anchor.IntegratedTime, 0).Add(-3*time.Hour))
	if c := checkSignOffHistory(history(t, chain, head)); !c.OK || c.CompleteAge != "after this check's clock by 3 hours" {
		t.Fatalf("C-sov-13: %+v", c)
	}
}

// feedWithHead is a verified feed ending with its head.
func feedWithHead(t *testing.T) ([]byte, *artifacts.FeedHead) {
	t.Helper()
	f := newFeedBuilder(t)
	f.full()
	h := f.head()
	return pageWithHead(t, f.events, h), h
}

// C-feedv-09: a feed head exactly at the age limit passes; one second more
// fails.
func TestCaseC_Feedv09_FeedHeadAgeExactlyAtTheLimit(t *testing.T) {
	page, h := feedWithHead(t)
	logged := time.Unix(h.Anchor.IntegratedTime, 0)
	atClock(t, logged.Add(defaultHeadMaxAge))
	if c := checkSignalFeed(page, nil); !c.OK || c.CompleteAsOf == "" {
		t.Fatalf("C-feedv-09: a feed head exactly 24 hours old: %+v", c)
	}
	atClock(t, logged.Add(defaultHeadMaxAge+time.Second))
	if c := checkSignalFeed(page, nil); c.OK || !strings.Contains(c.Reason, "older than the limit") {
		t.Fatalf("C-feedv-09: one second past the limit: %+v", c)
	}
}

// C-feedv-10: a feed head stated after the check's clock passes, shown as
// "after this check's clock by".
func TestCaseC_Feedv10_FeedHeadAfterTheChecksClock(t *testing.T) {
	page, h := feedWithHead(t)
	atClock(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(-90*time.Minute))
	if c := checkSignalFeed(page, nil); !c.OK || c.CompleteAge != "after this check's clock by 1 hour" {
		t.Fatalf("C-feedv-10: %+v", c)
	}
}

// C-feedv-11: --feed-head-max-age of 0, a negative value or something not a
// duration is refused, exit 2.
func TestCaseC_Feedv11_FeedHeadMaxAgeRefusals(t *testing.T) {
	feed := caseVWrite(t, "feed.json", []byte(`{"events":[],"next_after":0,"newest":0}`))
	for _, v := range []string{"0", "0s", "-1h", "-5m", "a day", "24"} {
		r := caseVRun(t, nil, "--signals", feed, "--feed-head-max-age", v)
		if r.code != 2 || !strings.Contains(r.stderr, "must be a positive duration") {
			t.Errorf("C-feedv-11: --feed-head-max-age %q: exit %d, stderr %q", v, r.code, r.stderr)
		}
	}
	if r := caseVRun(t, nil, "--signals", feed, "--feed-head-max-age", "72h"); r.code == 2 {
		t.Errorf("C-feedv-11: a positive duration must be accepted: %q", r.stderr)
	}
}

// C-feedv-16: an event whose kind does not match its record fails: a failure
// receipt carried as run.refused or as run.halted, with the event's hash
// made for the claimed kind so only the kind is wrong.
func TestCaseC_Feedv16_EventKindDoesNotMatchItsRecord(t *testing.T) {
	for _, kind := range []string{artifacts.SignalRunRefused, artifacts.SignalRunHalted} {
		f := newFeedBuilder(t)
		f.full()
		f.failedRun()
		if c := checkSignalFeed(feedBody(t, f.events), nil); !c.OK {
			t.Fatalf("setup: %s", c.Reason)
		}
		last := &f.events[len(f.events)-1]
		var doc artifacts.ReceiptDocument
		if err := json.Unmarshal(last.Data.Entry, &doc); err != nil || doc.FailureReceipt == nil {
			t.Fatalf("setup: %v", err)
		}
		link := artifacts.SignalLink{Account: feedAccount, Sequence: last.Data.Sequence, PreviousSignalHash: last.Data.PreviousSignalHash}
		last.Data.Kind, last.Type = kind, artifacts.SignalTypePrefix+kind
		last.Data.EventHash = artifacts.SignalEventHash(kind, doc.FailureReceipt.Hash, link)
		if c := checkSignalFeed(feedBody(t, f.events), nil); c.OK {
			t.Errorf("C-feedv-16: a failure receipt carried as %s passed", kind)
		}
	}
}
