package main

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
)

// Round 70, N72: a feed entry that writes out an optional field as null or
// empty was changed after Verdifax wrote it, so the feed fails, by the
// field's name. Before, such a value decoded as an absent field and passed.
func TestAnEmptyOptionalFieldAddedToAnEntryFailsTheFeed(t *testing.T) {
	for field, value := range map[string]string{
		"rules_at_seal": "null", "signoff_target": "null", "setup_hash": `""`, "job_id": `""`, "signoff_required": "false", "RULES_AT_SEAL": "null"} {
		f := newFeedBuilder(t)
		f.runSealedWithRules(nil, nil)
		if c := checkSignalFeed(feedBody(t, f.events), nil); !c.OK {
			t.Fatalf("the feed as sealed: %+v", c)
		}
		entry := strings.TrimSpace(string(f.events[0].Data.Entry))
		f.events[0].Data.Entry = json.RawMessage(strings.TrimSuffix(entry, "}") + `,"` + field + `":` + value + "}")
		c := checkSignalFeed(feedBody(t, f.events), nil)
		if c.OK || !strings.Contains(c.Reason, field+" is written out as "+value) {
			t.Errorf("%s added as %s: %+v", field, value, c)
		}
	}
}

// A stated false or 0 behind a pointer is a value, a required field may be
// empty, and a nested or listed optional field is checked like any other.
func TestOnlyWhatTheWriterLeavesOutIsRefused(t *testing.T) {
	type inner struct {
		Note string `json:"note,omitempty"`
	}
	type doc struct {
		Need  string           `json:"need"`
		Flag  *bool            `json:"flag,omitempty"`
		Score *float64         `json:"score,omitempty"`
		Count int              `json:"count,omitempty"`
		List  []inner          `json:"list,omitempty"`
		Named map[string]inner `json:"named,omitempty"`
		Held  inner            `json:"held,omitempty"`
		Any   any              `json:"any,omitempty"`
	}
	for text, field := range map[string]string{
		`{"need":""}`:                               "",
		`{"need":"a","flag":false,"score":0}`:       "",
		`{"need":"a","held":{},"any":""}`:           "",
		`{"need":"a","list":[{}],"named":{"x":{}}}`: "",
		`{"need":"a","unknown":null}`:               "",
		`{"need":"a","flag":null}`:                  "$.flag",
		`{"need":"a","count":0}`:                    "$.count",
		`{"need":"a","list":[]}`:                    "$.list",
		`{"need":"a","list":[{},{"note":""}]}`:      "$.list[1].note",
		`{"need":"a","named":{"x":{"note":null}}}`:  "$.named.x.note",
		`{"need":"a","held":{"note":""}}`:           "$.held.note",
	} {
		err := artifacts.CheckNoEmptyOptional([]byte(text), reflect.TypeOf(&doc{}))
		if (err == nil) != (field == "") || (err != nil && !strings.HasPrefix(err.Error(), field+" is written out")) {
			t.Errorf("%s: %v, want a refusal of %q", text, err, field)
		}
	}
}

// Round 70, N71: the rules a receipt's context states are checked for shape
// and shown.
func TestRulesAtSealInAReceiptContext(t *testing.T) {
	c := &artifacts.ReceiptContext{RulesAtSeal: round69Rules(artifacts.RulesProgramRecordRevoked)}
	if err := round64ReceiptProblem(c); err != nil {
		t.Fatal(err)
	}
	out := captureStdout(t, func() { printDeclared(declaredOfReceipt(c)) })
	if !strings.Contains(out, "Rules at seal:") || !strings.Contains(out, "had been revoked by then") {
		t.Errorf("the receipt's report does not state the rules: %q", out)
	}
	c.RulesAtSeal.Hardware.Value = "maybe"
	if err := round64ReceiptProblem(c); err == nil || !strings.Contains(err.Error(), "the rules in force when the receipt was sealed") {
		t.Errorf("a shape the server never seals: %v", err)
	}
}
