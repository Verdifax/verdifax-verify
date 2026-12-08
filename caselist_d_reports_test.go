package main

// Case list group d (December 8, 2026): the verifier's response-time report,
// passed targets, board summary, hosted-copy statements, the formal
// verification summary and the compliance pages' receipt claims. Each test
// checks the "Right answer" column of business-records/case-list/
// D-accounts-reports.md against the working tree.

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
	"github.com/Verdifax/verdifax-verify/internal/feedcount"
)

// dV2Pack is a sound response-time pack over reportFeed, checked one
// minute after its head is logged.
func dV2Pack(t *testing.T, request *int64) (*feedBuilder, *artifacts.FeedHead, responseTimesPack) {
	t.Helper()
	f := reportFeed(t)
	h := f.head()
	atCheck(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute))
	return f, h, packOf(t, f, h, feedStart, feedStart.Add(time.Hour), request)
}

// D-resptimes-32: --target of exactly 366 days is accepted, in seconds and
// as a duration; one second more is refused.
func TestCaseD_RespTimes32_TargetOf366DaysIsAccepted(t *testing.T) {
	for _, v := range []string{"31622400", "8784h"} {
		got, err := parseTargetFlag(v)
		if err != nil || got == nil || *got != 31622400 {
			t.Errorf("--target %s: %v %v, want 31622400 accepted", v, got, err)
		}
	}
	if _, err := parseTargetFlag("31622401"); err == nil {
		t.Error("--target 31622401 (366 days and a second) was accepted")
	}
}

// D-resptimes-37: --target given and the report was asked with no request
// target: fail, showing the report's target as none.
func TestCaseD_RespTimes37_TargetGivenReportHasNone(t *testing.T) {
	_, _, p := dV2Pack(t, nil)
	want := int64(120)
	c := checkResponseTimes(encode(t, p), nil, nil, nil, &want, time.Time{}, time.Time{})
	if c.OK || !strings.Contains(c.Reason, "asked with request target none, and --target gives 120 seconds") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-39 (verifier half): a report from an account whose feed had
// no event carries no head; the verifier refuses it.
func TestCaseD_RespTimes39_ReportWithNoHeadIsRefused(t *testing.T) {
	_, _, p := dV2Pack(t, nil)
	p.Head, p.HeadSequence, p.Feed, p.Results = nil, 0, nil, nil
	c := checkResponseTimes(encode(t, p), nil, nil, nil, nil, time.Time{}, time.Time{})
	if c.OK || !strings.Contains(c.Reason, "the report carries no feed head") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-42: a report naming the v1 or v2 rules is measured the same
// way and verifies.
func TestCaseD_RespTimes42_V1AndV2ReportsVerify(t *testing.T) {
	request := int64(120)
	_, _, base := dV2Pack(t, &request)
	for _, rules := range []string{feedcount.CountingRulesV1, feedcount.CountingRulesV2, feedcount.CountingRules} {
		p := base
		p.CountingRules = rules
		c := checkResponseTimes(encode(t, p), nil, nil, nil, nil, time.Time{}, time.Time{})
		if !c.OK || len(c.Results) != len(base.Results) || c.Aggregates.FirstSignOff.Reached != base.Aggregates.FirstSignOff.Reached {
			t.Errorf("rules %s: ok %v, reason %q", rules, c.OK, c.Reason)
		}
	}
}

// D-resptimes-44: a report whose period is not two RFC 3339 times fails.
func TestCaseD_RespTimes44_PeriodNotRFC3339(t *testing.T) {
	_, _, p := dV2Pack(t, nil)
	p.To = "tomorrow"
	c := checkResponseTimes(encode(t, p), nil, nil, nil, nil, time.Time{}, time.Time{})
	if c.OK || !strings.Contains(c.Reason, "is not two RFC 3339 times") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-45: a report body with an unknown field fails the strict
// decode.
func TestCaseD_RespTimes45_UnknownFieldFailsStrictDecode(t *testing.T) {
	_, _, p := dV2Pack(t, nil)
	var m map[string]any
	if err := json.Unmarshal(encode(t, p), &m); err != nil {
		t.Fatal(err)
	}
	m["extra_figure"] = 1
	c := checkResponseTimes(encode(t, m), nil, nil, nil, nil, time.Time{}, time.Time{})
	if c.OK || !strings.Contains(c.Reason, "is not a "+feedcount.ResponseTimesForm+" body") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-50: a report whose account differs from its feed's fails.
func TestCaseD_RespTimes50_ReportAccountDiffersFromFeed(t *testing.T) {
	_, _, p := dV2Pack(t, nil)
	p.Account = "account-9"
	c := checkResponseTimes(encode(t, p), nil, nil, nil, nil, time.Time{}, time.Time{})
	if c.OK || !strings.Contains(c.Reason, "the report belongs to account-9, and its feed belongs to "+feedAccount) {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-52: a plain feed page with no head statement fails.
func TestCaseD_RespTimes52_PlainPageWithNoHead(t *testing.T) {
	f, h, _ := dV2Pack(t, nil)
	_ = h
	c := checkResponseTimes(pageWithHead(t, f.events, nil), nil, nil, nil, nil, feedStart, feedStart.Add(time.Hour))
	if c.OK || !strings.Contains(c.Reason, "the feed ends with no head statement") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// dV2RunSealed adds a successful run requiring a sign-off with target;
// logged=false leaves it without its own public-log entry.
func dV2RunSealed(f *feedBuilder, target *artifacts.SealedTarget, logged bool) int64 {
	link, at := f.next()
	f.runID++
	r := artifacts.RunSealed{Format: artifacts.RunSealedFormat, RunID: f.runID, RecordHash: strings.Repeat("7", 64),
		SealedAt: at.Format(time.RFC3339Nano), SignOffRequired: true, SignOffTarget: target, Signal: link}
	r.RunSealedHash = r.ComputeHash()
	if logged {
		r.Anchor = f.anchor(artifacts.RunSealedKind, r.RunSealedHash, r.LeafHash(), at)
	}
	f.add(artifacts.SignalRunSealed, link, r.RunSealedHash, f.runID, r)
	return link.Sequence
}

// dV2CCVHalt adds a run halted by its budget (a CCV halt receipt) and
// returns its place.
func dV2CCVHalt(f *feedBuilder) int64 {
	link, at := f.next()
	f.runID++
	r := &artifacts.CCVHaltReceipt{AllowTokenHash: strings.Repeat("a", 64), AnchorRequired: true, BudgetHash: strings.Repeat("b", 64),
		BudgetLimit: 1000, ConstraintType: "max_tokens", ConsumedAtHalt: 1001, EnvelopeID: "env-" + strconv.FormatInt(f.runID, 10),
		EvaluatorVersion: "ccv-1.0.0", HaltClock: at.Format(time.RFC3339Nano), HaltReasonCode: "BUDGET_EXCEEDED",
		PartialExecutionHash: strings.Repeat("c", 64), Version: "vfa.ccv_halt.v1"}
	if _, err := artifacts.BuildCCVHaltReceiptHash(r); err != nil {
		f.t.Fatal(err)
	}
	ctx := &artifacts.ReceiptContext{Request: artifacts.SealedRequestFields{PayloadHash: strings.Repeat("1", 64), ProgramID: strings.Repeat("2", 64),
		RouteID: "route-a", RegistryRecordHash: strings.Repeat("3", 64)}, AccountID: feedAccount, Signal: &link}
	leaf := artifacts.ComputeReceiptLeafHashV3("ccv_halt_receipt", r.EnvelopeID, r.Hash, f.runID, ctx.Hash())
	doc := artifacts.ReceiptDocument{OK: true, RunID: f.runID, CCVHaltReceipt: r, ReceiptContext: ctx,
		ReceiptAnchor: f.anchor("ccv_halt_receipt", r.Hash, leaf, at)}
	f.add(artifacts.SignalRunHalted, link, r.Hash, f.runID, doc)
	return link.Sequence
}

// dV2TargetPassed adds a passed-target record for the result at resultSeq,
// built the way the server builds it, with the target given (the result's
// own when it sealed one). logged=false leaves it without its own entry.
func dV2TargetPassed(f *feedBuilder, resultSeq int64, target artifacts.SealedTarget, mutate func(*artifacts.SignOffTargetPassed), logged bool) {
	link, at := f.next()
	var ev signalCloudEvent
	for _, e := range f.events {
		if e.Data.Sequence == resultSeq {
			ev = e
		}
	}
	r := artifacts.SignOffTargetPassed{Format: artifacts.SignOffTargetPassedFormat, RunID: ev.Data.RunID, ResultSequence: resultSeq,
		Within: target.Within, Compare: target.Compare, Notice: target.Notice, Statement: artifacts.SignOffTargetStatement,
		StatedAt: at.Format(time.RFC3339Nano), Signal: link}
	switch ev.Data.Kind {
	case artifacts.SignalRunSealed:
		var rs artifacts.RunSealed
		if err := json.Unmarshal(ev.Data.Entry, &rs); err != nil {
			f.t.Fatal(err)
		}
		r.ResultKind, r.ResultHash, r.Source = artifacts.TargetResultRecord, rs.RunSealedHash, artifacts.TargetSourceSignOff
		if rs.Anchor != nil {
			r.StartBasis, r.Start = artifacts.TargetStartPublicLog, time.Unix(rs.Anchor.IntegratedTime, 0).UTC().Format(time.RFC3339Nano)
		} else {
			clock, _ := time.Parse(time.RFC3339Nano, rs.SealedAt)
			r.StartBasis, r.Start = artifacts.TargetStartRecordTime, clock.UTC().Format(time.RFC3339Nano)
		}
	default:
		var doc artifacts.ReceiptDocument
		if err := json.Unmarshal(ev.Data.Entry, &doc); err != nil {
			f.t.Fatal(err)
		}
		r.ResultKind, r.ResultHash = artifacts.TargetResultReceipt, ev.Data.EventHash
		r.ResultHash = dV2ReceiptHash(doc)
		r.Source = artifacts.TargetSourceStops
		if ev.Data.Kind == artifacts.SignalRunRefused {
			r.Source = artifacts.TargetSourceRefusals
		}
		r.StartBasis, r.Start = artifacts.TargetStartPublicLog, time.Unix(doc.ReceiptAnchor.IntegratedTime, 0).UTC().Format(time.RFC3339Nano)
	}
	if mutate != nil {
		mutate(&r)
	}
	r.Deadline, _ = artifacts.TargetDeadline(r.Start, r.Within)
	r.TargetPassedHash = r.ComputeHash()
	if logged {
		r.Anchor = f.anchor(artifacts.SignOffTargetKind, r.TargetPassedHash, r.LeafHash(), at)
	}
	f.add(artifacts.SignalSignOffTargetPassed, link, r.TargetPassedHash, r.RunID, r)
}

func dV2ReceiptHash(doc artifacts.ReceiptDocument) string {
	switch {
	case doc.DenyReceipt != nil:
		return doc.DenyReceipt.Hash
	case doc.CCVHaltReceipt != nil:
		return doc.CCVHaltReceipt.Hash
	}
	return ""
}

var dV2Target = artifacts.SealedTarget{Within: 60, Compare: artifacts.TargetCompareFirstSignOff, Notice: artifacts.TargetNoticeEvent}

// D-resptimes-69: a target comparing first_approval where only a reject
// arrived by the deadline: the verifier skips the reject and passes the
// record.
func TestCaseD_RespTimes69_RejectIsNotTheApprovalCompared(t *testing.T) {
	target := artifacts.SealedTarget{Within: 60, Compare: artifacts.TargetCompareFirstApproval, Notice: artifacts.TargetNoticeEvent}
	f := stopFeedStart(t, nil)
	result := dV2RunSealed(f, &target, true)
	f.recordSignOff(f.runID, artifacts.SignOffReject)
	dV2TargetPassed(f, result, target, nil, true)
	if c := checkStopFeed(t, f, nil); !c.OK || c.TargetsPassed != 1 {
		t.Fatalf("first_approval with only a reject: ok %v, reason %q", c.OK, c.Reason)
	}
	// Control: the same reject under first_signoff fails the record.
	g := stopFeedStart(t, nil)
	r2 := dV2RunSealed(g, &dV2Target, true)
	g.recordSignOff(g.runID, artifacts.SignOffReject)
	dV2TargetPassed(g, r2, dV2Target, nil, true)
	if c := checkStopFeed(t, g, nil); c.OK || !strings.Contains(c.Reason, "a sign-off on that result") {
		t.Fatalf("first_signoff with a reject by the deadline: ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-72: a start basis of record_time stated for a result that
// has a public-log entry fails.
func TestCaseD_RespTimes72_RecordTimeBasisForALoggedResult(t *testing.T) {
	f := stopFeedStart(t, nil)
	result := dV2RunSealed(f, &dV2Target, true)
	f.runSealed()
	dV2TargetPassed(f, result, dV2Target, func(r *artifacts.SignOffTargetPassed) {
		var rs artifacts.RunSealed
		for _, e := range f.events {
			if e.Data.Sequence == result {
				_ = json.Unmarshal(e.Data.Entry, &rs)
			}
		}
		r.StartBasis, r.Start = artifacts.TargetStartRecordTime, rs.SealedAt
	}, true)
	c := checkStopFeed(t, f, nil)
	if c.OK || !strings.Contains(c.Reason, "("+artifacts.TargetStartRecordTime+"), and the entry of its result is on the public log") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-73 (verifier half): a result with no public-log entry of its
// own starts at its sealed record time, basis record_time, and the verifier
// holds the record to that; public_log for it fails.
func TestCaseD_RespTimes73_UnloggedResultStartsAtItsRecordTime(t *testing.T) {
	build := func(t *testing.T, mutate func(*artifacts.SignOffTargetPassed)) SignalFeedCheck {
		f := stopFeedStart(t, nil)
		result := dV2RunSealed(f, &dV2Target, false)
		f.runSealed()
		dV2TargetPassed(f, result, dV2Target, mutate, true)
		return checkStopFeed(t, f, nil)
	}
	if c := build(t, nil); !c.OK || c.TargetsPassed != 1 {
		t.Fatalf("record_time start for an unlogged result: ok %v, reason %q", c.OK, c.Reason)
	}
	c := build(t, func(r *artifacts.SignOffTargetPassed) { r.StartBasis = artifacts.TargetStartPublicLog })
	if c.OK || !strings.Contains(c.Reason, "which has no public-log entry of its own, was sealed at") {
		t.Fatalf("public_log basis for an unlogged result: ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-75: a result that sealed no target, named by a passed-target
// record: the target cannot be compared and the record passes on its other
// checks.
func TestCaseD_RespTimes75_ResultWithNoSealedTarget(t *testing.T) {
	f := stopFeedStart(t, nil)
	result := dV2RunSealed(f, nil, true)
	f.runSealed()
	dV2TargetPassed(f, result, dV2Target, nil, true)
	if c := checkStopFeed(t, f, nil); !c.OK || c.TargetsPassed != 1 {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-77 (verifier half): a passed target with source
// response_targets.stops for a halted run is accepted.
func TestCaseD_RespTimes77_StopsSourceForAHaltedRun(t *testing.T) {
	stops := artifacts.SealedTarget{Within: 60, Compare: artifacts.TargetCompareFirstSignOff, Notice: artifacts.TargetNoticeEvent}
	f := stopFeedStart(t, nil)
	result := dV2CCVHalt(f)
	f.runSealed()
	dV2TargetPassed(f, result, stops, nil, true)
	c := checkStopFeed(t, f, nil)
	if !c.OK || c.TargetsPassed != 1 {
		t.Fatalf("halted run, source stops: ok %v, reason %q", c.OK, c.Reason)
	}
	g := stopFeedStart(t, nil)
	r2 := dV2CCVHalt(g)
	g.runSealed()
	dV2TargetPassed(g, r2, stops, func(r *artifacts.SignOffTargetPassed) { r.Source = artifacts.TargetSourceRefusals }, true)
	if c := checkStopFeed(t, g, nil); c.OK || !strings.Contains(c.Reason, "comes from "+artifacts.TargetSourceStops) {
		t.Fatalf("halted run, source refusals: ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-resptimes-82: a passed-target record whose result is outside the part
// of the feed given is noted, not failed.
func TestCaseD_RespTimes82_ResultOutsideTheFeedGiven(t *testing.T) {
	f := stopFeedStart(t, nil)
	result := dV2RunSealed(f, &dV2Target, true)
	f.runSealed()
	cut := len(f.events)
	dV2TargetPassed(f, result, dV2Target, nil, true)
	h := f.head()
	atCheck(t, time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute))
	last := f.events[cut-1].Data
	c := checkSignalFeedWith(pageWithHead(t, f.events[cut:], h), &signalPoint{last.Sequence, last.EventHash}, nil, nil)
	if !c.OK || !dV2Contains(c.Notes, "which is not in this part of the feed") {
		t.Fatalf("ok %v, reason %q, notes %q", c.OK, c.Reason, c.Notes)
	}
}

// D-resptimes-83: a passed-target record with no public-log entry of its
// own is noted, not failed.
func TestCaseD_RespTimes83_PassedTargetWithNoEntryOfItsOwn(t *testing.T) {
	f := stopFeedStart(t, nil)
	result := dV2RunSealed(f, &dV2Target, true)
	f.runSealed()
	dV2TargetPassed(f, result, dV2Target, nil, false)
	f.runSealed()
	c := checkStopFeed(t, f, nil)
	if !c.OK || !dV2Contains(c.Notes, "carries no public-log entry of its own") {
		t.Fatalf("ok %v, reason %q, notes %q", c.OK, c.Reason, c.Notes)
	}
}

func dV2Contains(list []string, part string) bool {
	for _, s := range list {
		if strings.Contains(s, part) {
			return true
		}
	}
	return false
}

// dV2Summary is a sound summary over reportFeed with its head, the page and
// the check time set.
func dV2Summary(t *testing.T, mutate func(*artifacts.PeriodSummary)) (*feedBuilder, *artifacts.FeedHead, []byte, []byte) {
	t.Helper()
	f := reportFeed(t)
	h := f.head()
	from, to := feedStart, time.Unix(h.Anchor.IntegratedTime, 0).Add(-time.Minute)
	stated := time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute)
	atCheck(t, stated.Add(time.Minute))
	return f, h, summaryOf(t, f, h, from, to, stated, mutate), pageWithHead(t, f.events, h)
}

// D-summary-47: the summary's account differs from the feed's: fail.
func TestCaseD_Summary47_AccountsDiffer(t *testing.T) {
	_, _, s, page := dV2Summary(t, func(p *artifacts.PeriodSummary) { p.Account = "account-9" })
	c := checkSummary(s, page, nil, nil, nil, nil)
	if c.OK || !strings.Contains(c.Reason, "the summary belongs to account-9, and the feed given belongs to "+feedAccount) {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-summary-49: the head place is in the feed with another hash: fail.
func TestCaseD_Summary49_HeadPlaceWithAnotherHash(t *testing.T) {
	_, h, s, page := dV2Summary(t, func(p *artifacts.PeriodSummary) { p.HeadHash = strings.Repeat("e", 64) })
	c := checkSummary(s, page, nil, nil, nil, nil)
	want := "the head of the summary names event " + strconv.FormatInt(h.Sequence, 10) + " with hash eeeeeeeeeeeeeeee"
	if c.OK || !strings.Contains(c.Reason, want) || !strings.Contains(c.Reason, "and event "+strconv.FormatInt(h.Sequence, 10)+" of the feed is") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// dV2LaterFeed is reportFeed with a summary head over its first n events,
// stated 50 seconds after event n+1, a later run and the later head. The
// summary covers a stretch after event n and before event n+1, so it
// counts nothing.
func dV2LaterFeed(t *testing.T) (f *feedBuilder, n int, h, later *artifacts.FeedHead, summary []byte) {
	t.Helper()
	f = reportFeed(t)
	n = len(f.events)
	sealedAt := feedStart.Add(time.Duration(n+1) * time.Minute)
	h = f.headOverAt(n, sealedAt.Add(50*time.Second))
	f.runSealed()
	later = f.head()
	stated := time.Unix(later.Anchor.IntegratedTime, 0).Add(time.Minute)
	atCheck(t, time.Unix(later.Anchor.IntegratedTime, 0).Add(time.Minute))
	from := feedStart.Add(time.Duration(n)*time.Minute + 10*time.Second)
	summary = summaryOf(t, f, h, from, sealedAt.Add(-30*time.Second), stated, nil)
	return
}

// D-summary-50: a feed that starts after the summary's head fails "give it
// from before the period", except when --after is the head itself.
// D-summary-63: a feed given from a later point is noted: earlier stops,
// sign-offs or deletions are not counted.
func TestCaseD_Summary50and63_FeedStartingAfterTheHead(t *testing.T) {
	f, n, h, later, s := dV2LaterFeed(t)
	page := pageWithHead(t, f.events[n:], later)
	prev := f.events[n-2].Data
	c := checkSummary(s, page, h, &signalPoint{prev.Sequence, prev.EventHash}, nil, nil)
	if c.OK {
		t.Fatal("a feed starting after the head, --after before it, passed")
	}
	// The feed check itself refuses a page that does not follow --after;
	// give it from the head and check the summary's own rule.
	headPoint := f.events[n-1].Data
	c = checkSummary(s, page, h, &signalPoint{headPoint.Sequence, headPoint.EventHash}, nil, nil)
	if !c.OK {
		t.Fatalf("--after at the summary's head: %s", c.Reason)
	}
	if !dV2Contains(c.Notes, "the feed given starts at event "+strconv.FormatInt(int64(n+1), 10)+"; a stop placed, a sign-off or a deletion before it counts in some figures, so give the feed from its start.") {
		t.Errorf("D-summary-63: notes %q", c.Notes)
	}
	// Without --after at the head: the summary's head is before the feed.
	p := artifacts.PeriodSummary{}
	if err := json.Unmarshal(s, &p); err != nil {
		t.Fatal(err)
	}
	feed := SignalFeedCheck{First: int64(n + 1), Last: int64(n + 1)}
	if why := summaryHeadInFeed(&p, &feed, nil); !strings.Contains(why, "after the head of the summary, event "+strconv.FormatInt(int64(n), 10)+"; give it from before the period") {
		t.Fatalf("no --after: %q", why)
	}
	if why := summaryHeadInFeed(&p, &feed, &signalPoint{int64(n - 1), prev.EventHash}); why == "" {
		t.Fatal("--after short of the head was taken as the head")
	}
	if why := summaryHeadInFeed(&p, &feed, &signalPoint{headPoint.Sequence, headPoint.EventHash}); why != "" {
		t.Fatalf("--after at the head: %q", why)
	}
}

// D-summary-53: --summary-head is a valid head, but not the summary's, or
// the summary names another event than its head statement: fail.
func TestCaseD_Summary53_SummaryHeadIsNotTheSummarys(t *testing.T) {
	f, n, h, later, s := dV2LaterFeed(t)
	page := pageWithHead(t, f.events, later)
	other := f.headOverAt(n-1, feedStart.Add(time.Duration(n+1)*time.Minute+40*time.Second))
	c := checkSummary(s, page, other, nil, nil, nil)
	if c.OK || !strings.Contains(c.Reason, "the head statement given is "+other.HeadStatementHash[:16]) || !strings.Contains(c.Reason, "and the summary names "+h.HeadStatementHash[:16]) {
		t.Fatalf("another valid head: ok %v, reason %q", c.OK, c.Reason)
	}
	// The summary names event n-1 while its head statement is that of n.
	var p artifacts.PeriodSummary
	if err := json.Unmarshal(s, &p); err != nil {
		t.Fatal(err)
	}
	p.HeadSequence, p.HeadHash = f.events[n-2].Data.Sequence, f.events[n-2].Data.EventHash
	p.SummaryHash = p.ComputeHash()
	p.Anchor = f.anchor(artifacts.PeriodSummaryKind, p.SummaryHash, p.LeafHash(), time.Unix(later.Anchor.IntegratedTime, 0))
	c = checkSummary(encode(t, p), page, h, nil, nil, nil)
	want := "the head statement of the summary names event " + strconv.FormatInt(int64(n), 10) + " of " + feedAccount + ", and the summary names event " + strconv.FormatInt(int64(n-1), 10)
	if c.OK || !strings.Contains(c.Reason, want) {
		t.Fatalf("another event: ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-summary-55: a head stated exactly at the period's end fails; it must be
// strictly after.
func TestCaseD_Summary55_HeadStatedExactlyAtTheEnd(t *testing.T) {
	f := reportFeed(t)
	h := f.head()
	statedAt, _ := time.Parse(time.RFC3339Nano, h.StatedAt)
	stated := time.Unix(h.Anchor.IntegratedTime, 0).Add(time.Minute)
	atCheck(t, stated.Add(time.Minute))
	page := pageWithHead(t, f.events, h)
	s := summaryOf(t, f, h, feedStart, statedAt, stated, nil)
	c := checkSummary(s, page, nil, nil, nil, nil)
	if c.OK || !strings.Contains(c.Reason, "not after the end of the period") {
		t.Fatalf("exactly at to: ok %v, reason %q", c.OK, c.Reason)
	}
	// One second earlier the head is strictly after the end.
	if c := checkSummary(summaryOf(t, f, h, feedStart, statedAt.Add(-time.Second), stated, nil), page, nil, nil, nil, nil); strings.Contains(c.Reason, "not after the end of the period") {
		t.Fatalf("one second before the head: %s", c.Reason)
	}
}

// D-summary-56: a head stated after the period's end but logged before it
// fails.
func TestCaseD_Summary56_HeadLoggedBeforeTheEnd(t *testing.T) {
	f := reportFeed(t)
	last := f.events[len(f.events)-1].Data
	stated := feedStart.Add(time.Duration(last.Sequence)*time.Minute + time.Minute)
	h := &artifacts.FeedHead{Format: artifacts.FeedHeadFormat, Account: feedAccount, Sequence: last.Sequence, HeadHash: last.EventHash,
		StatedAt: stated.Format(time.RFC3339Nano)}
	h.HeadStatementHash = h.ComputeHash()
	// Logged 40 seconds before the time it states (the anchor adds 20 s).
	h.Anchor = f.anchor(artifacts.FeedHeadKind, h.HeadStatementHash, h.LeafHash(), stated.Add(-time.Minute))
	summaryAt := stated.Add(time.Minute)
	atCheck(t, summaryAt.Add(time.Minute))
	to := stated.Add(-10 * time.Second)
	s := summaryOf(t, f, h, feedStart, to, summaryAt, nil)
	c := checkSummary(s, pageWithHead(t, f.events, h), h, nil, nil, nil)
	if c.OK || !strings.Contains(c.Reason, "the head of the summary is on the public log at") || !strings.Contains(c.Reason, "before the end of the period") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// dV2Copy is a sound copy statement over a bundle-shaped record, the record
// and its token.
func dV2Copy(t *testing.T) (header string, token string, record []byte, keys map[string]copyStatementKey, good copyStatement, sign func(copyStatement) string) {
	t.Helper()
	servedBeforeLogForTest(t)
	key, keys := testCopyKey(t, 0)
	record = []byte(`{"run_id":282,"manifest_hash":"x"}`)
	sum := sha256.Sum256(record)
	token = strings.Repeat("a", 32)
	good = copyStatement{Format: copyStatementFormat, Action: "keep", Token: token, Origin: "attested.verdifax.com", Kind: "bundle",
		OriginRunID: 282, RecordSHA256: hex.EncodeToString(sum[:]), Sequence: 9, StatedAt: "2026-11-27T15:00:00Z"}
	sign = func(s copyStatement) string { return signCopyStatement(key, s) }
	header = sign(good)
	if c := checkCopyStatement(header, "", token, record, copySignOff{}, keys); !c.OK {
		t.Fatalf("the sound statement fails: %s", c.Reason)
	}
	return
}

// D-hosted-70: statement parts that are not base64url, or empty: FAILED
// "not base64url".
func TestCaseD_Hosted70_PartsNotBase64URL(t *testing.T) {
	header, token, record, keys, _, _ := dV2Copy(t)
	parts := strings.Split(header, ".")
	for name, h := range map[string]string{
		"statement not base64url": "!!!." + parts[1],
		"signature not base64url": parts[0] + ".a+b/",
		"empty statement":         "." + parts[1],
		"empty signature":         parts[0] + ".",
	} {
		c := checkCopyStatement(h, "", token, record, copySignOff{}, keys)
		if c.OK || !strings.Contains(c.Reason, "not base64url") {
			t.Errorf("%s: ok %v, reason %q", name, c.OK, c.Reason)
		}
	}
}

// D-hosted-73: signed bytes carrying an unknown field: FAILED "not a copy
// statement".
func TestCaseD_Hosted73_SignedBytesWithAnUnknownField(t *testing.T) {
	_, token, record, keys, good, _ := dV2Copy(t)
	key, keys2 := testCopyKey(t, 0)
	_ = keys
	var m map[string]any
	raw, _ := json.Marshal(good)
	_ = json.Unmarshal(raw, &m)
	m["extra"] = "x"
	raw, _ = json.Marshal(m)
	d := sha256.Sum256(raw)
	sig, _ := ecdsa.SignASN1(rand.Reader, key, d[:])
	h := base64.RawURLEncoding.EncodeToString(raw) + "." + base64.RawURLEncoding.EncodeToString(sig)
	c := checkCopyStatement(h, "", token, record, copySignOff{}, keys2)
	if c.OK || !strings.Contains(c.Reason, "not a copy statement") {
		t.Fatalf("ok %v, reason %q", c.OK, c.Reason)
	}
}

// D-hosted-75: no origin, sequence 0 or an unreadable time: FAILED "names
// no origin, sequence or time".
func TestCaseD_Hosted75_NoOriginSequenceOrTime(t *testing.T) {
	_, token, record, keys, good, sign := dV2Copy(t)
	for name, edit := range map[string]func(*copyStatement){
		"no origin":       func(s *copyStatement) { s.Origin = "" },
		"sequence 0":      func(s *copyStatement) { s.Sequence = 0 },
		"unreadable time": func(s *copyStatement) { s.StatedAt = "yesterday" },
	} {
		s := good
		edit(&s)
		c := checkCopyStatement(sign(s), "", token, record, copySignOff{}, keys)
		if c.OK || !strings.Contains(c.Reason, "names no origin, sequence or time") {
			t.Errorf("%s: ok %v, reason %q", name, c.OK, c.Reason)
		}
	}
}

// D-hosted-78: a --copy-anchor value that is not base64url, or not JSON:
// FAILED.
func TestCaseD_Hosted78_AnchorNotBase64URLOrJSON(t *testing.T) {
	header, token, record, keys, _, _ := dV2Copy(t)
	prev := copyStatementServedBeforeLog
	copyStatementServedBeforeLog = func(string) bool { return false }
	t.Cleanup(func() { copyStatementServedBeforeLog = prev })
	for anchor, want := range map[string]string{
		"not*base64url": "is not base64url",
		base64.RawURLEncoding.EncodeToString([]byte("not json")): "is not a public-log entry",
	} {
		c := checkCopyStatement(header, anchor, token, record, copySignOff{}, keys)
		if c.OK || !strings.Contains(c.Reason, want) {
			t.Errorf("anchor %q: ok %v, reason %q", anchor, c.OK, c.Reason)
		}
	}
}

// dV2Run runs a built verifier binary.
func dV2Run(t *testing.T, bin string, args ...string) (int, string) {
	t.Helper()
	cmd := exec.Command(bin, args...)
	var out bytes.Buffer
	cmd.Stdout, cmd.Stderr = &out, &out
	runErr := cmd.Run()
	var exitErr *exec.ExitError
	switch {
	case errors.As(runErr, &exitErr):
		return exitErr.ExitCode(), out.String()
	case runErr != nil:
		t.Fatal(runErr)
	}
	return 0, out.String()
}

// D-hosted-66: --copy-statement without --copy-token (or the reverse), and
// --copy-anchor or --copy-signoff without --copy-statement: exit 2 with a
// message.
// D-hosted-67: a --copy-signoff file that cannot be read: exit 2.
// D-hosted-87: on a receipt copy, --strict-signoff is exit 2 (it applies
// only to a bundle); a statement that fails gives FAILED and exit 1.
func TestCaseD_Hosted66_67_87_CopyFlagsOnTheCommandLine(t *testing.T) {
	if testing.Short() {
		t.Skip("builds the binary")
	}
	dir := t.TempDir()
	bin := filepath.Join(dir, "verdifax-verify")
	build := exec.Command("go", "build", "-o", bin, ".")
	build.Env = append(os.Environ(), "GOWORK=off")
	if out, err := build.CombinedOutput(); err != nil {
		t.Fatalf("build: %v\n%s", err, out)
	}
	receipt := filepath.Join("testdata", "round10", "deny-receipt-run242-production-v2.json")
	token := strings.Repeat("a", 32)
	for name, b := range map[string]struct {
		args []string
		want string
	}{
		"D-hosted-66 statement without token":     {[]string{"--copy-statement", "x.y", receipt}, "--copy-statement and --copy-token are given together"},
		"D-hosted-66 token without statement":     {[]string{"--copy-token", token, receipt}, "--copy-statement and --copy-token are given together"},
		"D-hosted-66 anchor alone":                {[]string{"--copy-anchor", "x", receipt}, "--copy-anchor applies only with --copy-statement"},
		"D-hosted-66 sign-off alone":              {[]string{"--copy-signoff", filepath.Join(dir, "s.json"), receipt}, "--copy-signoff applies only with --copy-statement"},
		"D-hosted-67 unreadable sign-off":         {[]string{"--copy-statement", "x.y", "--copy-token", token, "--copy-signoff", filepath.Join(dir, "missing.json"), receipt}, "read --copy-signoff"},
		"D-hosted-87 strict-signoff on a receipt": {[]string{"--strict-signoff", "--copy-statement", "x.y", "--copy-token", token, receipt}, "--strict-signoff applies only to an audit bundle"},
	} {
		code, out := dV2Run(t, bin, b.args...)
		if code != 2 || !strings.Contains(out, b.want) {
			t.Errorf("%s: exit %d, want 2 with %q; output:\n%s", name, code, b.want, out)
		}
	}
	// D-hosted-87: a receipt copy whose statement fails: FAILED, exit 1.
	code, out := dV2Run(t, bin, "--copy-statement", "abc", "--copy-token", token, receipt)
	if code != 1 || !strings.Contains(out, "FAILED") {
		t.Errorf("a failing statement on a receipt: exit %d, want 1 and FAILED; output:\n%s", code, out)
	}
}

// D-scaffold-12: a formal_verification record that is present has its hash
// recomputed and its manifest hash held to the bundle's, and the summary
// reads "bound ..."; an absent one reads "absent (no claim)" and is no
// failure.
func TestCaseD_Scaffold12_FormalVerificationRecord(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "round18", "run-249-production.json"))
	if err != nil {
		t.Fatal(err)
	}
	load := func() *artifacts.AuditBundle {
		b, err := decodeBundle(raw)
		if err != nil {
			t.Fatal(err)
		}
		return b
	}
	find := func(r *Report) (*HashCheck, *SealCheck) {
		var hc *HashCheck
		var sc *SealCheck
		for i := range r.Categories {
			if r.Categories[i].Name == "formal_verification" {
				hc = &r.Categories[i]
			}
		}
		for i := range r.Seals {
			if r.Seals[i].Field == "formal_verification" {
				sc = &r.Seals[i]
			}
		}
		return hc, sc
	}
	b := load()
	if b.FormalVerification.Kind == "" {
		t.Fatal("the genuine run 249 carries no formal_verification record")
	}
	r := verify(b)
	hc, sc := find(r)
	if hc == nil || !hc.Match || sc == nil || !sc.Match {
		t.Fatalf("genuine record: category %+v seal %+v", hc, sc)
	}
	if s := buildEvidenceSummary(b, r, false); !strings.HasPrefix(s.FormalVerification, "bound · ") {
		t.Fatalf("summary %q, want bound ...", s.FormalVerification)
	}
	edited := load()
	edited.FormalVerification.CommitSHA = strings.Repeat("0", 40)
	if hc, _ := find(verify(edited)); hc == nil || hc.Match {
		t.Fatalf("an edited record's hash still matches: %+v", hc)
	}
	moved := load()
	moved.FormalVerification.ManifestHash = strings.Repeat("1", 64)
	moved.FormalVerification.Hash = artifacts.RecomputeFormalVerificationHash(moved.FormalVerification)
	if _, sc := find(verify(moved)); sc == nil || sc.Match {
		t.Fatalf("a record of another run's manifest matches: %+v", sc)
	}
	absent := load()
	absent.FormalVerification = artifacts.FormalVerification{}
	ra := verify(absent)
	if hc, sc := find(ra); hc != nil || sc != nil {
		t.Fatalf("an absent record is checked: %+v %+v", hc, sc)
	}
	if s := buildEvidenceSummary(absent, ra, false); s.FormalVerification != "absent (no claim)" {
		t.Fatalf("absent summary %q", s.FormalVerification)
	}
}

// D-compliance-11: a receipt issued before run 241 (receipt anchoring
// started at 2026-10-16T23:11:17Z) with no entry is reported self-consistent
// only, not anchored.
func TestCaseD_Compliance11_ReceiptBeforeRun241HasNoEntry(t *testing.T) {
	for _, clock := range []string{"2026-10-15T09:00:00Z", "2026-10-16T23:11:17Z"} {
		d := run242Stripped(t, clock)
		r := verifyReceiptDocument(d)
		if r.VerdictTier != "SELF_CONSISTENT_NOT_ANCHORED" {
			t.Errorf("receipt of %s with no entry: %s (%s)", clock, r.VerdictTier, r.Reason)
		}
	}
}

// D-compliance-14: a deny receipt's decision_reason_code changed without
// recomputing its hash: FAILED.
func TestCaseD_Compliance14_DecisionReasonCodeChanged(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "round10", "deny-receipt-run242-production-v2.json"))
	if err != nil {
		t.Fatal(err)
	}
	d, err := artifacts.DecodeReceiptStrict(raw)
	if err != nil {
		t.Fatal(err)
	}
	if r := verifyReceiptDocument(d); r.VerdictTier != "VERIFIED_ANCHORED" {
		t.Fatalf("the genuine receipt: %s", r.VerdictTier)
	}
	d.DenyReceipt.DecisionReasonCode = "NO_MATCHING_RULE"
	if r := verifyReceiptDocument(d); r.VerdictTier != "FAILED" {
		t.Fatalf("decision_reason_code changed: %s (%s)", r.VerdictTier, r.Reason)
	}
}

// D-compliance-19: a CCV or MACC halt receipt with consumed_at_halt,
// cumulative_at_halt or budget_limit edited: FAILED. The receipts are built
// the way the server builds them, unanchored and dated before receipt
// anchoring began, so the untouched ones are self-consistent.
func TestCaseD_Compliance19_HaltReceiptFieldEdited(t *testing.T) {
	const clock = "2026-10-15T09:00:00Z"
	ccv := func() *artifacts.ReceiptDocument {
		r := &artifacts.CCVHaltReceipt{AllowTokenHash: strings.Repeat("a", 64), BudgetHash: strings.Repeat("b", 64), BudgetLimit: 1000,
			ConstraintType: "max_tokens", ConsumedAtHalt: 1200, EnvelopeID: "env-ccv", EvaluatorVersion: "ccv-1.0.0", HaltClock: clock,
			HaltReasonCode: "CCV_BUDGET_EXCEEDED", PartialExecutionHash: strings.Repeat("c", 64), Version: "vfa.ccv_halt.v1"}
		if _, err := artifacts.BuildCCVHaltReceiptHash(r); err != nil {
			t.Fatal(err)
		}
		return &artifacts.ReceiptDocument{OK: true, RunID: 200, CCVHaltReceipt: r}
	}
	macc := func() *artifacts.ReceiptDocument {
		r := &artifacts.MACCHaltReceipt{AllowTokenHash: strings.Repeat("a", 64), BudgetHash: strings.Repeat("b", 64), BudgetLimit: 5000,
			ConstraintType: "max_tokens", CumulativeAtHalt: 5100, EnvelopeID: "env-macc", EvaluatorVersion: "macc-1.0.0", HaltClock: clock,
			HaltReasonCode: "MACC_CUMULATIVE_EXCEEDED", PerRunConsumption: 300, TenantID: "account-7", Version: "vfa.macc_halt.v1",
			WindowStart: "2026-10-15T00:00:00Z"}
		if _, err := artifacts.BuildMACCHaltReceiptHash(r); err != nil {
			t.Fatal(err)
		}
		return &artifacts.ReceiptDocument{OK: true, RunID: 201, MACCHaltReceipt: r}
	}
	for name, d := range map[string]*artifacts.ReceiptDocument{"ccv": ccv(), "macc": macc()} {
		if r := verifyReceiptDocument(d); r.VerdictTier != "SELF_CONSISTENT_NOT_ANCHORED" {
			t.Fatalf("untouched %s halt receipt: %s (%s)", name, r.VerdictTier, r.Reason)
		}
	}
	for name, edit := range map[string]func() *artifacts.ReceiptDocument{
		"ccv consumed_at_halt":    func() *artifacts.ReceiptDocument { d := ccv(); d.CCVHaltReceipt.ConsumedAtHalt = 900; return d },
		"ccv budget_limit":        func() *artifacts.ReceiptDocument { d := ccv(); d.CCVHaltReceipt.BudgetLimit = 2000; return d },
		"macc cumulative_at_halt": func() *artifacts.ReceiptDocument { d := macc(); d.MACCHaltReceipt.CumulativeAtHalt = 4000; return d },
		"macc budget_limit":       func() *artifacts.ReceiptDocument { d := macc(); d.MACCHaltReceipt.BudgetLimit = 9000; return d },
	} {
		if r := verifyReceiptDocument(edit()); r.VerdictTier != "FAILED" {
			t.Errorf("%s edited: %s (%s)", name, r.VerdictTier, r.Reason)
		}
	}
}

// D-resptimes-67 (verifier half): a sign-off whose public-log time is
// exactly the deadline counts as in time, so a passed-target record over it
// fails; one second later it is after the deadline and the record passes.
func TestCaseD_RespTimes67_SignOffExactlyAtTheDeadline(t *testing.T) {
	build := func(t *testing.T, within int64) SignalFeedCheck {
		target := artifacts.SealedTarget{Within: within, Compare: artifacts.TargetCompareFirstSignOff, Notice: artifacts.TargetNoticeEvent}
		f := stopFeedStart(t, nil)
		result := dV2RunSealed(f, &target, true)
		// The result is logged at its time plus 20 s; the sign-off, one
		// event later, is logged 60 s after it.
		f.recordSignOff(f.runID, artifacts.SignOffApprove)
		dV2TargetPassed(f, result, target, nil, true)
		return checkStopFeed(t, f, nil)
	}
	if c := build(t, 60); c.OK || !strings.Contains(c.Reason, "a sign-off on that result, was on the public log at") {
		t.Fatalf("a sign-off exactly at the deadline: ok %v, reason %q", c.OK, c.Reason)
	}
	if c := build(t, 59); !c.OK {
		t.Fatalf("a sign-off one second after the deadline: %s", c.Reason)
	}
}
