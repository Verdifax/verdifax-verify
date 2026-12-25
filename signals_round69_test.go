package main

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// Round 69, N58: a run sealed after the owner changed the account's hardware
// or program rules while it was in flight states, in its run.sealed event, the
// rules in force when it was sealed (rules_at_seal). The feed check hashes the
// field with the record, checks its shape and shows it.

// runSealedWithRules adds a successful run's event; mutate may change the
// record after it is hashed and logged, as an edit after sealing would.
func (f *feedBuilder) runSealedWithRules(rules *artifacts.RulesAtSeal, mutate func(*artifacts.RunSealed)) {
	link, at := f.next()
	f.runID++
	r := artifacts.RunSealed{Format: artifacts.RunSealedFormat, RunID: f.runID, RecordHash: strings.Repeat("7", 64),
		SealedAt: at.Format(time.RFC3339Nano), Signal: link, RulesAtSeal: rules}
	r.RunSealedHash = r.ComputeHash()
	r.Anchor = f.anchor(artifacts.RunSealedKind, r.RunSealedHash, r.LeafHash(), at)
	if mutate != nil {
		mutate(&r)
	}
	f.add(artifacts.SignalRunSealed, link, r.RunSealedHash, f.runID, r)
}

func round69Rules(programRecord string) *artifacts.RulesAtSeal {
	return &artifacts.RulesAtSeal{
		Hardware:      artifacts.HardwareRequirement{Value: artifacts.HardwareRequired, Source: artifacts.HardwareSourceAccount},
		ProgramCheck:  artifacts.ProgramRequirement{Value: artifacts.ProgramCheckRequired, Source: artifacts.ProgramSourceDefault},
		ProgramRecord: programRecord}
}

func TestRulesAtSealVerifyAndShowInTheFeed(t *testing.T) {
	f := newFeedBuilder(t)
	f.runSealedWithRules(nil, nil)
	f.runSealedWithRules(round69Rules(""), nil)
	f.runSealedWithRules(round69Rules(artifacts.RulesProgramRecordRevoked), nil)
	c := checkSignalFeed(feedBody(t, f.events), nil)
	if !c.OK || len(c.Entries) != 3 {
		t.Fatalf("a feed whose run.sealed events state the rules at the seal must verify: %+v", c)
	}
	if c.Entries[0].RulesAtSeal != nil {
		t.Fatalf("an event without the field shows none: %+v", c.Entries[0])
	}
	if got := c.Entries[1].RulesAtSeal; got == nil || *got != *round69Rules("") {
		t.Fatalf("the second event's rules read %+v", got)
	}
	if got := c.Entries[2].RulesAtSeal; got == nil || got.ProgramRecord != artifacts.RulesProgramRecordRevoked {
		t.Fatalf("the third event's rules read %+v", got)
	}
	encoded, marshalErr := json.Marshal(c)
	if marshalErr != nil {
		t.Fatal(marshalErr)
	}
	for _, want := range []string{
		`"rules_at_seal":{"hardware":{"value":"required","source":"account"},"program_check":{"value":"required","source":"default"}}`,
		`"rules_at_seal":{"hardware":{"value":"required","source":"account"},"program_check":{"value":"required","source":"default"},"program_record":"revoked"}`,
	} {
		if !strings.Contains(string(encoded), want) {
			t.Errorf("the JSON report lacks %s:\n%s", want, encoded)
		}
	}
	if strings.Count(string(encoded), `"rules_at_seal"`) != 2 {
		t.Errorf("the JSON report shows the field on an event that does not carry it:\n%s", encoded)
	}
	out := captureStdout(t, func() { printSignalFeed(&c) })
	const rules = ": the rules or the program list of the account changed while this run was in flight; in force when it was sealed: " +
		"hardware required (source account), program check required (source default)"
	for _, want := range []string{
		"1. 2026-11-08T12:01:00Z  run.sealed run 901\n",
		"2. 2026-11-08T12:02:00Z  run.sealed run 902" + rules + "\n",
		"3. 2026-11-08T12:03:00Z  run.sealed run 903" + rules + "; the program record this run named had been revoked by then\n",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("the report lacks %q:\n%s", want, out)
		}
	}
}

// The rules are inside the record's hash: a value changed, added or removed
// after the record was sealed fails the feed.
func TestRulesAtSealChangedAfterSealingFailTheFeed(t *testing.T) {
	for name, c := range map[string]struct {
		sealed *artifacts.RulesAtSeal
		edit   func(*artifacts.RunSealed)
	}{
		"hardware value changed": {round69Rules(""), func(r *artifacts.RunSealed) {
			r.RulesAtSeal.Hardware.Value = artifacts.HardwareNotRequired
		}},
		"program check source changed": {round69Rules(""), func(r *artifacts.RunSealed) {
			r.RulesAtSeal.ProgramCheck.Source = artifacts.ProgramSourceAccount
		}},
		"revoked program record removed": {round69Rules(artifacts.RulesProgramRecordRevoked), func(r *artifacts.RunSealed) {
			r.RulesAtSeal.ProgramRecord = ""
		}},
		"field removed": {round69Rules(""), func(r *artifacts.RunSealed) { r.RulesAtSeal = nil }},
		"field added":   {nil, func(r *artifacts.RunSealed) { r.RulesAtSeal = round69Rules("") }},
	} {
		f := newFeedBuilder(t)
		f.runSealedWithRules(c.sealed, c.edit)
		got := checkSignalFeed(feedBody(t, f.events), nil)
		if got.OK || !strings.Contains(got.Reason, "its run-sealed record: its hash recomputes to") {
			t.Errorf("%s: %+v", name, got)
		}
	}
}

// A field whose shape the server never seals fails the feed by the field's
// name, even when the record's hash was computed over it.
func TestRulesAtSealOfAnUnknownShapeFailTheFeed(t *testing.T) {
	for name, edit := range map[string]func(*artifacts.RulesAtSeal){
		"unknown hardware value":     func(r *artifacts.RulesAtSeal) { r.Hardware.Value = "maybe" },
		"no program check":           func(r *artifacts.RulesAtSeal) { r.ProgramCheck = artifacts.ProgramRequirement{} },
		"program record not revoked": func(r *artifacts.RulesAtSeal) { r.ProgramRecord = "active" },
	} {
		rules := round69Rules("")
		edit(rules)
		f := newFeedBuilder(t)
		f.runSealedWithRules(rules, nil)
		got := checkSignalFeed(feedBody(t, f.events), nil)
		if got.OK || !strings.Contains(got.Reason, "its run-sealed record: run sealed: rules_at_seal") {
			t.Errorf("%s: %+v", name, got)
		}
	}
	// A key inside the field that this verifier does not know is refused,
	// as an unknown key anywhere in an entry is.
	f := newFeedBuilder(t)
	f.runSealedWithRules(round69Rules(""), nil)
	entry := string(f.events[0].Data.Entry)
	changed := strings.Replace(entry, `"rules_at_seal":{`, `"rules_at_seal":{"note":"x",`, 1)
	if changed == entry {
		t.Fatalf("setup: the entry does not carry the field: %s", entry)
	}
	f.events[0].Data.Entry = json.RawMessage(changed)
	if got := checkSignalFeed(feedBody(t, f.events), nil); got.OK || !strings.Contains(got.Reason, "its entry is not a run-sealed record") {
		t.Errorf("an unknown key inside rules_at_seal: %+v", got)
	}
}
