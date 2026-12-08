package main

// Case list group d (business-records/case-list/D-accounts-reports.md): the
// verifier's side of the signal feed for successful runs, the setup-change
// watch, owner signatures and key chains, the owner-reads setting, deletion
// tombstones and account stops. Feeds are built as the server builds them
// (feedBuilder), checked with the code as it stands.

import (
	"encoding/base64"
	"encoding/json"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// dV1RunSealedFeed is a feed of a key and three successful runs.
func dV1RunSealedFeed(t *testing.T) *feedBuilder {
	f := newFeedBuilder(t)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	f.runSealed()
	f.runSealed()
	f.runSealed()
	return f
}

// dV1Check checks a page with its head, at a time just after the head.
func dV1Check(t *testing.T, events []signalCloudEvent, h *artifacts.FeedHead, documents map[string][]byte) SignalFeedCheck {
	t.Helper()
	atClock(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute))
	return checkSignalFeedWith(pageWithHead(t, events, h), nil, nil, documents)
}

// D-runsealed-10: signoff_required added to, or removed from, a sealed
// run.sealed record fails: the record's hash does not match.
func TestCaseD_RunSealed10_SignOffRequiredEditedFails(t *testing.T) {
	removed := newFeedBuilder(t)
	removed.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	removed.runSealedRequiringSignOff(true)
	if c := checkSignalFeed(feedBody(t, removed.events), nil); c.OK || !strings.Contains(c.Reason, "run-sealed record") {
		t.Fatalf("signoff_required removed must fail: %+v", c.Reason)
	}
	added := newFeedBuilder(t)
	added.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	added.runSealed()
	events := withEntry(t, added.events, 2, func(m map[string]any) { m["signoff_required"] = true })
	if c := checkSignalFeed(feedBody(t, events), nil); c.OK || !strings.Contains(c.Reason, "run-sealed record") {
		t.Fatalf("signoff_required added must fail: %+v", c.Reason)
	}
}

// D-runsealed-23: a run.sealed event whose public-log anchoring failed is
// accepted as committed by a later logged event.
func TestCaseD_RunSealed23_UnloggedRunSealedCommittedLater(t *testing.T) {
	f := dV1RunSealedFeed(t)
	events := withoutLogEntry(t, f.events, 2) // the second run.sealed
	c := checkSignalFeed(feedBody(t, events), nil)
	if !c.OK || c.CommittedLater != 1 || c.Entries[2].CommittedBy != 4 || c.Entries[2].Kind != artifacts.SignalRunSealed {
		t.Fatalf("an unlogged run.sealed must be committed by the later event: %+v", c)
	}
}

// D-runsealed-24: the last run.sealed event unlogged, with no later event,
// fails: no later event commits it.
func TestCaseD_RunSealed24_LastRunSealedUnloggedFails(t *testing.T) {
	f := dV1RunSealedFeed(t)
	events := withoutLogEntry(t, f.events, 3)
	c := checkSignalFeed(feedBody(t, events), nil)
	if c.OK || !strings.Contains(c.Reason, "no later event in the feed has one that commits it") {
		t.Fatalf("the last unlogged run.sealed must fail: %+v", c.Reason)
	}
}

// D-runsealed-25: a run.sealed removed from the middle of the feed fails:
// missing or out of order.
func TestCaseD_RunSealed25_RunSealedRemovedFromTheMiddleFails(t *testing.T) {
	f := dV1RunSealedFeed(t)
	events := append(append([]signalCloudEvent{}, f.events[:2]...), f.events[3:]...)
	if c := checkSignalFeed(feedBody(t, events), nil); c.OK || !strings.Contains(c.Reason, "missing or out of order") {
		t.Fatalf("a removed run.sealed must fail: %+v", c.Reason)
	}
}

// D-runsealed-26: the last run.sealed removed from a feed served with its
// head statement fails: the feed ends before the head.
func TestCaseD_RunSealed26_LastRunSealedRemovedWithHeadFails(t *testing.T) {
	f := dV1RunSealedFeed(t)
	h := f.head()
	c := dV1Check(t, f.events[:3], h, nil)
	if c.OK || !strings.Contains(c.Reason, "events were left out of the end") {
		t.Fatalf("a feed cut before its head must fail: %+v", c.Reason)
	}
	if whole := dV1Check(t, f.events, h, nil); !whole.OK {
		t.Fatalf("the whole feed with its head passes: %s", whole.Reason)
	}
}

// D-runsealed-27: the last event removed from a feed with no head statement
// passes, but completeness is not proven, and the reader is told.
func TestCaseD_RunSealed27_LastEventRemovedWithoutHeadIsNotProvenComplete(t *testing.T) {
	f := dV1RunSealedFeed(t)
	c := checkSignalFeed(feedBody(t, f.events[:3]), nil)
	if !c.OK || c.CompleteAsOf != "" || c.HeadSequence != 0 {
		t.Fatalf("a feed with no head passes and is not shown complete: %+v", c)
	}
	out := captureStdout(t, func() { printSignalFeed(&c) })
	if !strings.Contains(out, "ends with no head statement, so a later event may exist") {
		t.Fatalf("the reader must be told completeness is not proven:\n%s", out)
	}
}

// D-runsealed-28: an event that names run X while its record belongs to run
// Y fails with those words.
func TestCaseD_RunSealed28_EventNamesAnotherRunFails(t *testing.T) {
	f := dV1RunSealedFeed(t)
	events := append([]signalCloudEvent{}, f.events...)
	events[1].Data.RunID = 999
	c := checkSignalFeed(feedBody(t, events), nil)
	if c.OK || !strings.Contains(c.Reason, "it names run 999, and its record belongs to run 901") {
		t.Fatalf("the event naming another run must fail: %+v", c.Reason)
	}
}

// D-runsealed-29: any sealed field of a run.sealed record changed fails at
// the record's hash check.
func TestCaseD_RunSealed29_AnySealedFieldChangedFails(t *testing.T) {
	for field, value := range map[string]any{
		"record_hash": strings.Repeat("8", 64),
		"run_id":      float64(950),
		"sealed_at":   feedStart.Add(time.Hour).Format(time.RFC3339Nano),
		"setup_hash":  strings.Repeat("c", 64),
	} {
		f := dV1RunSealedFeed(t)
		events := withEntry(t, f.events, 2, func(m map[string]any) { m[field] = value })
		if field == "run_id" {
			events[1].Data.RunID = 950
		}
		if c := checkSignalFeed(feedBody(t, events), nil); c.OK || !strings.Contains(c.Reason, "run-sealed record") {
			t.Errorf("%s changed must fail at the record's check: %+v", field, c.Reason)
		}
	}
}

// D-runsealed-30: a run.sealed record with an unknown format, an extra field
// or an empty sealed_at is refused.
func TestCaseD_RunSealed30_StrictReadingOfTheRecord(t *testing.T) {
	for name, edit := range map[string]func(m map[string]any){
		"unknown format":  func(m map[string]any) { m["format"] = "verdifax.run-sealed.v9" },
		"extra field":     func(m map[string]any) { m["extra"] = 1 },
		"empty sealed_at": func(m map[string]any) { m["sealed_at"] = "" },
	} {
		f := dV1RunSealedFeed(t)
		events := withEntry(t, f.events, 2, edit)
		if c := checkSignalFeed(feedBody(t, events), nil); c.OK {
			t.Errorf("%s must be refused", name)
		}
	}
}

// dV1SetupFeed is a feed with a policy change and one setup change followed
// by its run.
func dV1SetupFeed(t *testing.T, previous string) (*feedBuilder, artifacts.PolicyActivation, string) {
	f := newFeedBuilder(t)
	a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
	setup := f.setupChangeFor(a.ActivationHash, previous, "claims-model-2", nil)
	f.runSealedWithSetup(setup)
	return f, a, setup
}

// D-setupwatch-29: read from the start, a scope's first setup change that
// names a previous fingerprint fails.
func TestCaseD_SetupWatch29_FirstChangeWithAPreviousFingerprintFails(t *testing.T) {
	f, _, _ := dV1SetupFeed(t, strings.Repeat("c", 64))
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if c.OK || !strings.Contains(c.Reason, "is the first in scope account in a feed read from its start") {
		t.Fatalf("the first change naming a previous fingerprint must fail: %+v", c.Reason)
	}
	ok, _, _ := dV1SetupFeed(t, "")
	if c := checkSignalFeed(feedBody(t, ok.events), nil); !c.OK {
		t.Fatalf("a first change with no previous fingerprint passes: %s", c.Reason)
	}
}

// D-setupwatch-30: read from a later point, the first change's previous
// fingerprint is not judged.
func TestCaseD_SetupWatch30_LaterPointDoesNotJudgeTheFirstPrevious(t *testing.T) {
	f := newFeedBuilder(t)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
	setup := f.setupChangeFor(a.ActivationHash, strings.Repeat("c", 64), "claims-model-2", nil)
	f.runSealedWithSetup(setup)
	first := checkSignalFeed(feedBody(t, f.events[:1]), nil)
	if !first.OK {
		t.Fatal(first.Reason)
	}
	point := &signalPoint{first.Last, first.LastEventHash}
	if c := checkSignalFeed(feedBody(t, f.events[1:]), point); !c.OK {
		t.Fatalf("from a later point the first previous fingerprint is not judged: %s", c.Reason)
	}
	if c := checkSignalFeed(feedBody(t, f.events[1:]), nil); !c.OK {
		t.Fatalf("a later page with no point does not judge it either: %s", c.Reason)
	}
}

// D-setupwatch-32: the event after a setup change that is not that run's
// event (another run, another record hash, another receipt kind) fails.
func TestCaseD_SetupWatch32_EventAfterAChangeIsNotThatRunsFails(t *testing.T) {
	for name, mutate := range map[string]func(c *artifacts.SetupChange){
		"another run":         func(c *artifacts.SetupChange) { c.RunID += 5 },
		"another record hash": func(c *artifacts.SetupChange) { c.RecordHash = strings.Repeat("8", 64) },
		"another kind": func(c *artifacts.SetupChange) {
			c.RecordKind = "deny_receipt"
		},
	} {
		f := newFeedBuilder(t)
		a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
		setup := f.setupChangeFor(a.ActivationHash, "", "claims-model-2", mutate)
		f.runSealedWithSetup(setup)
		c := checkSignalFeed(feedBody(t, f.events), nil)
		if c.OK || !strings.Contains(c.Reason, "this event is not the event of that run") {
			t.Errorf("%s: %+v", name, c.Reason)
		}
	}
}

// D-setupwatch-34: a counted run whose fingerprint no change set is not
// judged when the feed is read from a later point (the change may come
// before the read); read from the start it fails (D-setupwatch-33).
func TestCaseD_SetupWatch34_UnknownFingerprintFromALaterPointIsNotJudged(t *testing.T) {
	f := newFeedBuilder(t)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	f.runSealedWithSetup(strings.Repeat("d", 64))
	if c := checkSignalFeed(feedBody(t, f.events), nil); c.OK || !strings.Contains(c.Reason, "no setup change in the feed set it") {
		t.Fatalf("from the start it fails: %+v", c.Reason)
	}
	point := &signalPoint{1, f.events[0].Data.EventHash}
	if c := checkSignalFeed(feedBody(t, f.events[1:]), point); !c.OK {
		t.Fatalf("from a later point it is not judged: %s", c.Reason)
	}
}

// D-setupwatch-35: after a declared restore gap in the feed, the scopes
// reset and the checks start fresh: a change naming a previous fingerprint
// no change in the feed set, and a run with a fingerprint set before the
// gap, both pass.
func TestCaseD_SetupWatch35_RestoreGapResetsTheScopes(t *testing.T) {
	build := func(withGap bool) SignalFeedCheck {
		f := newFeedBuilder(t)
		a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
		first := f.setupChangeFor(a.ActivationHash, "", "claims-model-2", nil)
		f.runSealedWithSetup(first)
		if withGap {
			dV1GapTo(f, 11)
		}
		second := f.setupChangeFor(a.ActivationHash, strings.Repeat("c", 64), "claims-model-3", nil)
		f.runSealedWithSetup(second)
		return checkSignalFeed(feedBody(t, dV1Events(f)), nil)
	}
	if c := build(false); c.OK || !strings.Contains(c.Reason, "names previous fingerprint") {
		t.Fatalf("without the gap the wrong previous fingerprint fails: %+v", c.Reason)
	}
	if c := build(true); !c.OK || c.DeclaredGaps != 1 {
		t.Fatalf("after a declared restore gap the scope starts fresh: %+v", c.Reason)
	}
}

// D-setupwatch-36 and D-setupwatch-37: a feed that ends on a setup change
// with no run after it fails with a head statement and is a note without
// one.
func TestCaseD_SetupWatch36and37_FeedEndingOnAChange(t *testing.T) {
	f := newFeedBuilder(t)
	a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
	f.setupChangeFor(a.ActivationHash, "", "claims-model-2", nil)
	// D-setupwatch-36
	if c := dV1Check(t, f.events, f.head(), nil); c.OK || !strings.Contains(c.Reason, "so the event of the run itself is missing") {
		t.Fatalf("with a head statement the feed must fail: %+v", c.Reason)
	}
	// D-setupwatch-37
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if !c.OK || !strings.Contains(strings.Join(c.Notes, " "), "the event of the run itself follows it in the next page") {
		t.Fatalf("without a head statement it is a note only: %+v", c)
	}
}

// dV1GapTo adds a restore gap of the feed's own chain at place seq, losing
// every place after the last event, and pads the builder so the events
// after it take the places after seq; dV1Events drops the padding.
func dV1GapTo(f *feedBuilder, seq int64) {
	last := int64(len(f.events))
	f.gap(artifacts.GapChainSignals, last+1, seq-1, seq)
	for int64(len(f.events)) < seq {
		f.events = append(f.events, signalCloudEvent{ID: "dv1-padding"})
	}
}

func dV1Events(f *feedBuilder) []signalCloudEvent {
	var out []signalCloudEvent
	for _, e := range f.events {
		if e.ID != "dv1-padding" {
			out = append(out, e)
		}
	}
	return out
}

// dV1ReviewFeed is a feed with a policy change whose policy declares a
// review date (due feedReviewBy) and one more event.
func dV1ReviewFeed(t *testing.T, withDue bool) (*feedBuilder, artifacts.PolicyActivation) {
	f := newFeedBuilder(t)
	a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	if withDue {
		f.reviewDueFor(a, nil, 20*time.Second)
	}
	return f, a
}

// D-setupwatch-52: review.due missing, with no head statement, is a note
// only.
func TestCaseD_SetupWatch52_MissingReviewDueWithoutHeadIsANote(t *testing.T) {
	f, _ := dV1ReviewFeed(t, false)
	c := checkSignalFeedWith(feedBody(t, f.events), nil, nil, feedRound64Documents(t))
	if !c.OK || !strings.Contains(strings.Join(c.Notes, " "), "with no head statement the feed cannot show whether its review.due is missing") {
		t.Fatalf("a missing review.due with no head is a note only: %+v", c)
	}
}

// D-setupwatch-53: a head statement logged exactly at the due time plus the
// grace (11 minutes) is not yet a failure; one second later it is.
func TestCaseD_SetupWatch53_HeadExactlyAtDuePlusGrace(t *testing.T) {
	if reviewDueGrace != 11*time.Minute {
		t.Fatalf("the grace is %v, the case says 11 minutes", reviewDueGrace)
	}
	for _, c := range []struct {
		shift time.Duration
		ok    bool
	}{{0, true}, {time.Second, false}} {
		f, _ := dV1ReviewFeed(t, false)
		// headAt logs the head 20 seconds after its stated time.
		logged := feedReviewBy.Add(reviewDueGrace + c.shift)
		got := dV1Check(t, f.events, f.headAt(logged.Add(-20*time.Second)), feedRound64Documents(t))
		if got.OK != c.ok {
			t.Errorf("head logged at due plus grace plus %v: ok %v (%s), want %v", c.shift, got.OK, got.Reason, c.ok)
		}
		if !c.ok && !strings.Contains(got.Reason, "holds no review.due for it") {
			t.Errorf("past the grace the failure names the missing review.due: %s", got.Reason)
		}
	}
}

// D-setupwatch-55: a review.due whose activation is not in what was given
// is a note only: an activation this part of the feed does not show, or one
// whose policy document was not given with --signals-policy.
func TestCaseD_SetupWatch55_ReviewDueActivationNotGivenIsANote(t *testing.T) {
	f, a := dV1ReviewFeed(t, true)
	point := &signalPoint{1, f.events[0].Data.EventHash}
	c := checkSignalFeedWith(feedBody(t, f.events[1:]), point, nil, nil)
	if !c.OK || !strings.Contains(strings.Join(c.Notes, " "), "review.due, names policy change "+truncate(a.ActivationHash, 16)+", which this part of the feed does not show") {
		t.Fatalf("an activation outside the feed read is a note: %+v", c)
	}
	whole := checkSignalFeedWith(feedBody(t, f.events), nil, nil, nil)
	if !whole.OK || !strings.Contains(strings.Join(whole.Notes, " "), "give their policy documents with --signals-policy") {
		t.Fatalf("an activation whose document was not given is a note: %+v", whole)
	}
}

// D-setupwatch-56: a review.due that does not repeat its activation's data,
// or whose declaration differs from the policy document, fails.
func TestCaseD_SetupWatch56_ReviewDueThatDoesNotRepeatItsActivationFails(t *testing.T) {
	for name, b := range map[string]struct {
		mutate func(r *artifacts.ReviewDue)
		want   string
	}{
		"another document": {func(r *artifacts.ReviewDue) { r.DocumentHash = strings.Repeat("5", 64) }, "does not repeat that change"},
		"another time":     {func(r *artifacts.ReviewDue) { r.ActivatedAt = feedStart.Format(time.RFC3339Nano) }, "does not repeat that change"},
		"another sequence": {func(r *artifacts.ReviewDue) {
			r.ActivationSequence, r.Statement = 2, artifacts.ReviewDueStatement(2)
		}, "does not repeat that change"},
		"another declaration": {func(r *artifacts.ReviewDue) {
			r.ReviewBy = feedReviewBy.Add(-time.Minute).Format(time.RFC3339)
			r.DueAt, _ = artifacts.ReviewDueAt(r.ReviewBy, 0, r.ActivatedAt)
		}, "is not the one the policy document given"},
	} {
		f := newFeedBuilder(t)
		a := f.activationOf(feedRound64Policy, 1, artifacts.NoPreviousActivation)
		f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
		f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
		f.reviewDueFor(a, b.mutate, 20*time.Second)
		c := checkSignalFeedWith(feedBody(t, f.events), nil, nil, feedRound64Documents(t))
		if c.OK || !strings.Contains(c.Reason, b.want) {
			t.Errorf("%s: %+v, want %q", name, c.Reason, b.want)
		}
	}
}

// D-setupwatch-57: without --signals-policy documents the review checks are
// limited to the feed itself: a declaration no document confirms passes, a
// missing review.due past a head is not failed, a feed-internal break still
// fails, and the report says how to check more.
func TestCaseD_SetupWatch57_WithoutPolicyDocumentsChecksTheFeedOnly(t *testing.T) {
	f, a := dV1ReviewFeed(t, false)
	f.reviewDueFor(a, func(r *artifacts.ReviewDue) {
		r.ReviewBy = feedReviewBy.Add(-time.Minute).Format(time.RFC3339)
		r.DueAt, _ = artifacts.ReviewDueAt(r.ReviewBy, 0, r.ActivatedAt)
	}, 20*time.Second)
	c := checkSignalFeedWith(feedBody(t, f.events), nil, nil, nil)
	if !c.OK || !strings.Contains(strings.Join(c.Notes, " "), "--signals-policy") {
		t.Fatalf("without documents the declaration is not compared: %+v", c)
	}
	g, _ := dV1ReviewFeed(t, false)
	if c := dV1Check(t, g.events, g.headAt(feedStart.Add(time.Hour)), nil); !c.OK {
		t.Fatalf("without documents a missing review.due is not known: %s", c.Reason)
	}
	h, ha := dV1ReviewFeed(t, true)
	h.reviewDueFor(ha, nil, 20*time.Second)
	if c := checkSignalFeedWith(feedBody(t, h.events), nil, nil, nil); c.OK || !strings.Contains(c.Reason, "second review.due") {
		t.Fatalf("a feed-internal break still fails: %+v", c.Reason)
	}
}

// dV1OwnerChange adds an owner-decided account change with the given owner
// signature.
func dV1OwnerChange(f *feedBuilder, action, value string, sig *artifacts.OwnerSignature) {
	link, at := f.next()
	c := artifacts.AccountChange{Format: artifacts.AccountChangeFormat, Action: action, DecidedBy: artifacts.DecidedByOwner, Value: value,
		ChangedAt: at.Format(time.RFC3339Nano), OwnerSignature: sig, Signal: link}
	c.AccountChangeHash = c.ComputeHash()
	c.Anchor = f.anchor(artifacts.AccountChangeKind, c.AccountChangeHash, c.LeafHash(), at)
	f.add(artifacts.SignalAccountChanged, link, c.AccountChangeHash, 0, c)
}

// D-owner-27: an owner signature in a feed that names no Ed25519 key, or is
// malformed (bad nonce, empty signed_at), fails with those words.
func TestCaseD_Owner27_MalformedOwnerSignatureFails(t *testing.T) {
	action, value := artifacts.AccountSettingVerdifaxDelete, artifacts.SettingBlocked
	for name, b := range map[string]struct {
		edit func(o *artifacts.OwnerSignature)
		want string
	}{
		"no Ed25519 key": {func(o *artifacts.OwnerSignature) { o.PublicKey = base64.StdEncoding.EncodeToString(make([]byte, 16)) }, "names no Ed25519 public key"},
		"not base64":     {func(o *artifacts.OwnerSignature) { o.PublicKey = "not base64!" }, "names no Ed25519 public key"},
		"bad nonce":      {func(o *artifacts.OwnerSignature) { o.Nonce = "zz" }, "malformed"},
		"short nonce":    {func(o *artifacts.OwnerSignature) { o.Nonce = strings.Repeat("0b", 8) }, "malformed"},
		"empty time":     {func(o *artifacts.OwnerSignature) { o.SignedAt = "" }, "malformed"},
	} {
		f := newFeedBuilder(t)
		sig := ownerSignature(action, value)
		b.edit(sig)
		dV1OwnerChange(f, action, value, sig)
		c := checkSignalFeed(feedBody(t, f.events), nil)
		if c.OK || !strings.Contains(c.Reason, b.want) {
			t.Errorf("%s: %+v, want %q", name, c.Reason, b.want)
		}
	}
	good := newFeedBuilder(t)
	dV1OwnerChange(good, action, value, ownerSignature(action, value))
	if c := checkSignalFeed(feedBody(t, good.events), nil); !c.OK {
		t.Fatalf("a sound owner signature passes: %s", c.Reason)
	}
}

// D-owner-61: a rotation or a holder's clear for a key whose registration
// is not in the feed read is accepted, and the chain is marked unrooted in
// the report.
func TestCaseD_Owner61_ChangeWithoutRegistrationIsUnrooted(t *testing.T) {
	a, _ := keyOfSeed("a")
	_, bKey := keyOfSeed("b")
	for name, build := range map[string]func(f *feedBuilder){
		"rotation": func(f *feedBuilder) { f.requestKeyChange(artifacts.AccountRequestKeyRotated, stopMemberKeyID, bKey, a) },
		"clear":    func(f *feedBuilder) { f.requestKeyChange(artifacts.AccountRequestKeyCleared, stopMemberKeyID, "", a) },
	} {
		f := newFeedBuilder(t)
		f.memberKeyCreated(stopMemberKeyID, nil)
		build(f)
		c := checkSignalFeed(feedBody(t, f.events), nil)
		if !c.OK {
			t.Errorf("%s: a change with no registration in the feed is accepted: %s", name, c.Reason)
			continue
		}
		var found bool
		for _, ch := range c.RequestKeyChains {
			if ch.KeyID == stopMemberKeyID {
				found = true
				if !ch.Unrooted {
					t.Errorf("%s: the chain must be marked unrooted: %+v", name, ch)
				}
			}
		}
		if !found {
			t.Errorf("%s: the key's chain is not in the report", name)
		}
	}
}

// D-owner-66: an --owner-request-key value that cannot be read is exit code
// 2: a file that holds no base64 Ed25519 key (returned) and a file that does
// not exist (read in a child process, since it ends the process).
func TestCaseD_Owner66_UnreadableOwnerRequestKeyIsExit2(t *testing.T) {
	dir := t.TempDir()
	feed := filepath.Join(dir, "feed.json")
	if err := os.WriteFile(feed, []byte(`{"events":[]}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if os.Getenv("DV1_CHILD") == "owner66" {
		os.Exit(runSignalsMode(os.Getenv("DV1_FEED"), "", filepath.Join(os.TempDir(), "dv1-no-such-key.pub"), "", false, false))
	}
	bad := filepath.Join(dir, "key.pub")
	if err := os.WriteFile(bad, []byte("not a key"), 0o600); err != nil {
		t.Fatal(err)
	}
	if code := runSignalsMode(feed, "", bad, "", false, false); code != 2 {
		t.Fatalf("a key file holding no Ed25519 key: exit %d, want 2", code)
	}
	cmd := exec.Command(os.Args[0], "-test.run=^TestCaseD_Owner66_UnreadableOwnerRequestKeyIsExit2$")
	cmd.Env = append(os.Environ(), "DV1_CHILD=owner66", "DV1_FEED="+feed)
	out, err := cmd.CombinedOutput()
	code := 0
	if exitErr, ok := err.(*exec.ExitError); ok {
		code = exitErr.ExitCode()
	} else if err != nil {
		t.Fatal(err)
	}
	if code != 2 || !strings.Contains(string(out), "owner-request-key") {
		t.Fatalf("a key file that does not exist must exit 2 naming the flag: exit %d\n%s", code, out)
	}
}

// D-ownerreads-18: an owner_reads change decided by verdifax_admin in a feed
// fails: only the account's owner makes this change.
func TestCaseD_OwnerReads18_VerdifaxCannotSetOwnerReads(t *testing.T) {
	f := newFeedBuilder(t)
	f.byVerdifax = true
	f.accountChange(artifacts.AccountSettingOwnerReads, 0, artifacts.SettingAllowed)
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if c.OK || !strings.Contains(c.Reason, "only the account's owner makes this change") {
		t.Fatalf("Verdifax setting owner_reads must fail: %+v", c.Reason)
	}
	g := newFeedBuilder(t)
	g.accountChange(artifacts.AccountSettingOwnerReads, 0, artifacts.SettingAllowed)
	if c := checkSignalFeed(feedBody(t, g.events), nil); !c.OK {
		t.Fatalf("the owner setting owner_reads passes: %s", c.Reason)
	}
}

// D-ownerreads-21: owner_reads allowed by an unconfirmed key after a fresh
// start is not a block, so it is not held pending: no held note and no
// owner block for it.
func TestCaseD_OwnerReads21_UnconfirmedOwnerReadsAllowIsNotHeld(t *testing.T) {
	f, a, _, b, bKey := n28Base(t)
	f.ownerSetting(artifacts.AccountSettingOwnerReads, artifacts.SettingBlocked, a)
	verdifaxDoes(f, func() { f.requestKeyChange(artifacts.AccountRequestKeyCleared, n28Owner, "", nil) })
	f.requestKeyChange(artifacts.AccountRequestKeyRegistered, n28Owner, bKey, nil)
	f.ownerSetting(artifacts.AccountSettingOwnerReads, artifacts.SettingAllowed, b)
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if !c.OK {
		t.Fatalf("the feed passes: %s", c.Reason)
	}
	if isOwnerBlockSetting(artifacts.AccountSettingOwnerReads) || len(ownerBlockSettings) != 3 {
		t.Fatalf("owner_reads is not one of the three block settings: %v", ownerBlockSettings)
	}
	if _, held := c.OwnerBlocks[artifacts.AccountSettingOwnerReads]; held {
		t.Fatalf("owner_reads is not reported as a block: %v", c.OwnerBlocks)
	}
	for _, n := range c.Notes {
		if strings.Contains(n, "is held") {
			t.Fatalf("no setting is held pending: %q", n)
		}
	}
}

// dV1DeletedEvent adds an event of kind for a run whose record (hash
// recordHash) was deleted, then its tombstone, and serves the event with
// the tombstone in place of its record, as the server does.
func dV1DeletedEvent(f *feedBuilder, kind, recordHash string, edit func(d *artifacts.RunDeletion)) {
	link, _ := f.next()
	f.runID++
	f.add(kind, link, recordHash, f.runID, map[string]string{"placeholder": "deleted"})
	i := len(f.events) - 1
	tlink, tat := f.next()
	d := artifacts.RunDeletion{Format: artifacts.RunDeletionFormat, DecidedBy: artifacts.DecidedByVerdifax, RunID: f.runID,
		RecordHash: recordHash, LogEntries: []string{"123456789001"}, ChangedAt: tat.Format(time.RFC3339Nano), Signal: tlink}
	if edit != nil {
		edit(&d)
	}
	d.DeletionHash = d.ComputeHash()
	d.Anchor = f.anchor(artifacts.RunDeletionKind, d.DeletionHash, d.LeafHash(), tat)
	f.add(artifacts.SignalRunDeleted, tlink, d.DeletionHash, f.runID, d)
	e := &f.events[i].Data
	e.Entry, e.Deleted = json.RawMessage("null"), &d
}

// D-deletion-27: a deleted halted run's event served with its tombstone
// verifies through the tombstone.
func TestCaseD_Deletion27_DeletedHaltedRunVerifiesThroughItsTombstone(t *testing.T) {
	f := newFeedBuilder(t)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	dV1DeletedEvent(f, artifacts.SignalRunHalted, strings.Repeat("e", 64), nil)
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if !c.OK || c.Entries[1].Kind != artifacts.SignalRunHalted || c.Entries[1].RecordDeletedBy != artifacts.DecidedByVerdifax || c.Entries[1].TombstoneSequence != 3 {
		t.Fatalf("a deleted halted run must verify through its tombstone: %+v", c)
	}
}

// D-deletion-29: a tombstone served on a run.sealed event fails: only
// refused, halted or failed events carry one.
func TestCaseD_Deletion29_TombstoneOnARunSealedFails(t *testing.T) {
	f := newFeedBuilder(t)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	dV1DeletedEvent(f, artifacts.SignalRunSealed, strings.Repeat("e", 64), nil)
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if c.OK || !strings.Contains(c.Reason, "only the event of a stopped run stands for a record") {
		t.Fatalf("a tombstone on run.sealed must fail: %+v", c.Reason)
	}
}

// D-deletion-30: a tombstone from another account fails.
func TestCaseD_Deletion30_TombstoneFromAnotherAccountFails(t *testing.T) {
	f := newFeedBuilder(t)
	f.keyChange(artifacts.SignalKeyCreated, artifacts.KeyScopeSignals)
	f.failedRun()
	var doc artifacts.ReceiptDocument
	if err := json.Unmarshal(f.events[1].Data.Entry, &doc); err != nil {
		t.Fatal(err)
	}
	// The other account's tombstone, sealed and logged in its own feed.
	_, at := f.next()
	d := artifacts.RunDeletion{Format: artifacts.RunDeletionFormat, DecidedBy: artifacts.DecidedByVerdifax, RunID: f.runID,
		RecordHash: doc.FailureReceipt.Hash, LogEntries: []string{"123456789001"}, ChangedAt: at.Format(time.RFC3339Nano),
		Signal: artifacts.SignalLink{Account: "account-8", Sequence: 7, PreviousSignalHash: strings.Repeat("f", 64)}}
	d.DeletionHash = d.ComputeHash()
	d.Anchor = f.anchor(artifacts.RunDeletionKind, d.DeletionHash, d.LeafHash(), at)
	e := &f.events[1].Data
	e.Entry, e.Deleted = json.RawMessage("null"), &d
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if c.OK || !strings.Contains(c.Reason, "belongs to account-8") {
		t.Fatalf("a tombstone of another account must fail: %+v", c.Reason)
	}
}

// D-stop-12: owner stops, Verdifax stops, the owner resumes, Verdifax
// resumes: the feed passes with two periods, each with its own resume place.
func TestCaseD_Stop12_OwnerVerdifaxOwnerResumesVerdifaxResumes(t *testing.T) {
	f := stopFeedStart(t, grantedStop)
	owner := f.stopAccount("owner", stopOwnerKeyID, artifacts.StopSignoffsAccept, 0, true, nil)
	verdifax := f.stopAccount("verdifax", 0, artifacts.StopSignoffsAccept, 0, false, nil)
	f.denyRun(true, strings.Repeat("4", 64))
	f.resumeAccount("owner", stopOwnerKeyID, owner, nil)
	ownerResume := f.events[len(f.events)-1].Data.Sequence
	f.denyRun(true, strings.Repeat("4", 64))
	f.resumeAccount("verdifax", 0, verdifax, nil)
	verdifaxResume := f.events[len(f.events)-1].Data.Sequence
	c := checkStopFeed(t, f, nil)
	if !c.OK || len(c.StoppedPeriods) != 2 {
		t.Fatalf("the feed passes with two periods: %s %+v", c.Reason, c.StoppedPeriods)
	}
	o, v := c.StoppedPeriods[0], c.StoppedPeriods[1]
	if o.Holder != "owner" || o.ResumeSequence != ownerResume || v.Holder != "verdifax" || v.ResumeSequence != verdifaxResume || o.ResumeSequence == v.ResumeSequence {
		t.Fatalf("each period has its own resume place: %+v %+v", o, v)
	}
	if o.RunsRefused != 1 || v.RunsRefused != 2 {
		t.Fatalf("refusals counted while each stood: owner %d, Verdifax %d", o.RunsRefused, v.RunsRefused)
	}
}

// D-stop-15 (verifier half): Verdifax stops first, then the owner (counting
// a run in progress); each resume lifts only its own hold, and the feed
// passes in both release orders.
func TestCaseD_Stop15_VerdifaxFirstThenOwnerBothReleaseOrders(t *testing.T) {
	for _, ownerFirst := range []bool{true, false} {
		f := stopFeedStart(t, grantedStop)
		verdifax := f.stopAccount("verdifax", 0, artifacts.StopSignoffsAccept, 1, false, nil)
		owner := f.stopAccount("owner", stopOwnerKeyID, artifacts.StopSignoffsAccept, 1, true, nil)
		f.runSealed()
		if ownerFirst {
			f.resumeAccount("owner", stopOwnerKeyID, owner, nil)
			f.resumeAccount("verdifax", 0, verdifax, nil)
		} else {
			f.resumeAccount("verdifax", 0, verdifax, nil)
			f.resumeAccount("owner", stopOwnerKeyID, owner, nil)
		}
		c := checkStopFeed(t, f, nil)
		if !c.OK || len(c.StoppedPeriods) != 2 || c.StoppedPeriods[0].ResumeSequence == 0 || c.StoppedPeriods[1].ResumeSequence == 0 {
			t.Errorf("owner resumes first %v: %s %+v", ownerFirst, c.Reason, c.StoppedPeriods)
		}
		// A resume naming the other holder's stop fails.
		g := stopFeedStart(t, grantedStop)
		gv := g.stopAccount("verdifax", 0, artifacts.StopSignoffsAccept, 0, false, nil)
		g.stopAccount("owner", stopOwnerKeyID, artifacts.StopSignoffsAccept, 0, true, nil)
		g.resumeAccount("owner", stopOwnerKeyID, gv, nil)
		if c := checkStopFeed(t, g, nil); c.OK || !strings.Contains(c.Reason, "each holder lifts only its own stop") {
			t.Errorf("each resume lifts only its own hold: %+v", c.Reason)
		}
	}
}

// D-stop-62: read from the start, a resume naming a place the feed does not
// show fails with those words. Read from the start, every earlier place is
// in the feed (the chain check fails a missing one first), so the words are
// checked on the stop rules themselves; in a whole feed a resume naming a
// later place fails too, at the record's own shape check.
func TestCaseD_Stop62_ResumeOfAnUnseenPlaceFromTheStartFails(t *testing.T) {
	s := newStopFeed(true, nil)
	s.event(artifacts.SignalKeyCreated, 1, &checkedEntry{keyID: stopOwnerKeyID, keyScope: artifacts.KeyScopeOwner}, func(int64) bool { return true })
	resume := &artifacts.AccountStop{Action: artifacts.StopActionResume, DecidedBy: artifacts.DecidedByVerdifax, LiftsSequence: 3}
	why := s.event(artifacts.SignalAccountResumed, 5, &checkedEntry{stop: resume}, func(int64) bool { return false })
	if why != "it lifts a stop at event 3, which the feed does not show" {
		t.Fatalf("read from the start, an unseen place must fail with the case's words: %q", why)
	}
	f := stopFeedStart(t, grantedStop)
	f.resumeAccount("verdifax", 0, 99, nil)
	if c := checkStopFeed(t, f, nil); c.OK {
		t.Fatal("a resume naming a place the feed does not show must fail")
	}
}

// D-stop-65: an owner stop by a key whose key.created comes before the part
// of the feed given is a note, not a failure.
func TestCaseD_Stop65_OwnerStopByAKeyBeforeThePartGivenIsANote(t *testing.T) {
	f := stopFeedStart(t, grantedStop)
	f.stopAccount("owner", 77, artifacts.StopSignoffsAccept, 0, false, nil)
	h := f.head()
	atClock(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute))
	point := &signalPoint{4, f.events[3].Data.EventHash}
	c := checkSignalFeedWith(pageWithHead(t, f.events[4:], h), point, nil, nil)
	if !c.OK || !strings.Contains(strings.Join(c.Notes, " "), "key 77 placed the owner stop") {
		t.Fatalf("a key whose creation is not shown is a note: %+v", c)
	}
}

// dV1DeletedRefusal adds a refused run's event whose record was deleted.
func dV1DeletedRefusal(f *feedBuilder) {
	dV1DeletedEvent(f, artifacts.SignalRunRefused, strings.Repeat("e", 64), nil)
}

// D-stop-71: while stopped, a refused, halted or failed run carrying a
// deletion tombstone is not counted, and is noted.
func TestCaseD_Stop71_DeletedRunWhileStoppedIsNotCountedButNoted(t *testing.T) {
	for _, kind := range []string{artifacts.SignalRunRefused, artifacts.SignalRunHalted, artifacts.SignalRunFailed} {
		f := stopFeedStart(t, grantedStop)
		stop := f.stopAccount("verdifax", 0, artifacts.StopSignoffsAccept, 0, false, nil)
		dV1DeletedEvent(f, kind, strings.Repeat("e", 64), nil)
		f.resumeAccount("verdifax", 0, stop, nil)
		c := checkStopFeed(t, f, nil)
		if !c.OK {
			t.Errorf("%s: a deleted run while stopped with no run in progress is not counted: %s", kind, c.Reason)
			continue
		}
		if p := c.StoppedPeriods[0]; p.RunsEndedAfter != 0 || p.RunsRefused != 0 {
			t.Errorf("%s: the deleted run must not be counted: %+v", kind, p)
		}
		if !strings.Contains(strings.Join(c.Notes, " "), "a run whose record was deleted, was sealed while the account was stopped") {
			t.Errorf("%s: the deleted run must be noted: %v", kind, c.Notes)
		}
	}
}

// D-stop-72: after a restore gap in the feed's own chain, stops are no
// longer known complete: a later lift of a stop the feed does not show is a
// note, not a failure.
func TestCaseD_Stop72_RestoreGapMakesAnUnseenLiftANote(t *testing.T) {
	f := stopFeedStart(t, grantedStop)
	dV1GapTo(f, 21)
	f.resumeAccount("verdifax", 0, 12, nil)
	events := dV1Events(f)
	f.events = events
	c := checkStopFeed(t, f, nil)
	notes := strings.Join(c.Notes, " ")
	if !c.OK || !strings.Contains(notes, "after the restore gap at event 21") || !strings.Contains(notes, "lifts the Verdifax stop at event 12, which is not in this part of the feed") {
		t.Fatalf("after a restore gap an unseen lift is noted: %+v", c)
	}
}

// D-stop-73: a stop record edited after sealing (runs_in_progress lowered)
// fails the record's hash check.
func TestCaseD_Stop73_StopRecordEditedAfterSealingFails(t *testing.T) {
	f := stopFeedStart(t, grantedStop)
	stop := f.stopAccount("verdifax", 0, artifacts.StopSignoffsAccept, 2, false, nil)
	f.runSealed()
	events := withEntry(t, f.events, stop, func(m map[string]any) { m["runs_in_progress"] = float64(1) })
	h := f.head()
	atClock(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute))
	c := checkSignalFeedWith(pageWithHead(t, events, h), nil, nil, nil)
	if c.OK || !strings.Contains(c.Reason, "its account stop") {
		t.Fatalf("an edited stop record must fail its hash check: %+v", c.Reason)
	}
}
