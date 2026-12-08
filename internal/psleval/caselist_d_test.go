package psleval

// Case list group d (business-records/case-list/D-accounts-reports.md): the
// data_use and attested_setup conditions, and a setup watch with no rule.
// This file is kept byte for byte the same in verdifax-verify/internal/psleval,
// because the directory is a claimed identical copy (R163).

import (
	"encoding/json"
	"testing"
)

func dOthExact(v string) Matcher { return Matcher{Operator: MatchExact, Value: v} }

// D-datause-28: categories_allowed set and no categories declared: the
// condition holds.
func TestCaseD_DataUse28_NoCategoriesDeclaredMeetsCategoriesAllowed(t *testing.T) {
	cond := Condition{Type: ConditionDataUse, CategoriesAllowed: []string{"health", "finance"}}
	for _, c := range []struct {
		name string
		du   *DataUse
		want bool
	}{
		{"no categories declared", &DataUse{Purpose: "claims.review", Basis: "contract"}, true},
		{"an allowed category", &DataUse{Purpose: "claims.review", Categories: []string{"health"}}, true},
		{"a category not allowed", &DataUse{Purpose: "claims.review", Categories: []string{"health", "biometric"}}, false},
		{"nothing declared at all", nil, false},
	} {
		if got := matchOneCondition("r", cond, &EvaluationContext{DataUse: c.du}); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// D-datause-29: a data_use condition with no settings holds whenever a data
// use was declared, and not when none was.
func TestCaseD_DataUse29_BareConditionNeedsOnlyADeclaration(t *testing.T) {
	cond := Condition{Type: ConditionDataUse}
	for _, c := range []struct {
		name string
		du   *DataUse
		want bool
	}{
		{"purpose and basis", &DataUse{Purpose: "claims.review", Basis: "contract"}, true},
		{"purpose only", &DataUse{Purpose: "claims.review"}, true},
		{"everything", &DataUse{Purpose: "p", Basis: "b", Categories: []string{"c"}, Reference: "hmac-sha256:00"}, true},
		{"none declared", nil, false},
	} {
		if got := matchOneCondition("r", cond, &EvaluationContext{DataUse: c.du}); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// D-setupwatch-59: an attested_setup condition naming a fact the caller did
// not declare does not hold.
func TestCaseD_SetupWatch59_UndeclaredFactDoesNotHold(t *testing.T) {
	cond := Condition{Type: ConditionAttestedSetup, Facts: []SetupFactMatch{{Fact: "model_name", Match: Matcher{Operator: MatchAny}}}}
	for _, c := range []struct {
		name  string
		setup *Setup
		want  bool
	}{
		{"declared", &Setup{DeclaredByCaller: &DeclaredSetup{ModelName: "claude-opus-5-5"}}, true},
		{"another fact declared", &Setup{DeclaredByCaller: &DeclaredSetup{ModelProvider: "anthropic"}}, false},
		{"no setup", nil, false},
	} {
		if got := matchOneCondition("r", cond, &EvaluationContext{Setup: c.setup}); got != c.want {
			t.Errorf("%s: %v, want %v", c.name, got, c.want)
		}
	}
}

// D-setupwatch-60: model_temperature is compared as text, so "0.7" and
// "0.70" differ: no match.
func TestCaseD_SetupWatch60_TemperatureIsComparedAsText(t *testing.T) {
	cond := Condition{Type: ConditionAttestedSetup, Facts: []SetupFactMatch{{Fact: "model_temperature", Match: dOthExact("0.7")}}}
	for value, want := range map[string]bool{"0.7": true, "0.70": false, ".7": false} {
		ctx := &EvaluationContext{Setup: &Setup{DeclaredByCaller: &DeclaredSetup{ModelTemperature: value}}}
		if got := matchOneCondition("r", cond, ctx); got != want {
			t.Errorf("declared %q against exact 0.7: %v, want %v", value, got, want)
		}
	}
}

// D-setupwatch-67: a setup watch with no refusing rule refuses nothing on
// its own: the decision never reads watch_setup, so any setup is allowed.
func TestCaseD_SetupWatch67_AWatchAloneRefusesNothing(t *testing.T) {
	doc := []byte(`{"schema":"psl.v1","policy_id":"w","default_effect":"deny",
"watch_setup":{"fields":["model_name","model_temperature"],"scope":"account","include_refused":true},
"rules":[{"rule_id":"r","effect":"allow","subject":{"type":"any","id_match":{"operator":"any"}},
"verb":{"match":{"operator":"any"}},"object":{"type":"any","id_match":{"operator":"any"}}}]}`)
	d, err := ReadDocument(doc)
	if err != nil {
		t.Fatal(err)
	}
	var in Inputs
	if err := json.Unmarshal([]byte(`{"subject_id":"agent-7","subject_type":"agent","verb":"tool.x","object_type":"data","object_id":"o",
"classification":"INTERNAL","evaluated_at":"2026-11-17T00:00:00Z"}`), &in); err != nil {
		t.Fatal(err)
	}
	for _, setup := range []*Setup{nil, {DeclaredByCaller: &DeclaredSetup{ModelName: "a", ModelTemperature: "0.1"}},
		{DeclaredByCaller: &DeclaredSetup{ModelName: "b", ModelTemperature: "0.9"}}} {
		ctx := in.Context()
		ctx.Setup = setup
		got, err := DecideDocument(d, ctx)
		if err != nil || got.Outcome != EffectAllow || got.FiredRuleID != "r" {
			t.Errorf("setup %+v: %+v %v, want allowed by r", setup, got, err)
		}
	}
}
