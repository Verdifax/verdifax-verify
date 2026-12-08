package main

// Case list of December 7, 2026, group e_mcp: the one MCP-group row that is
// checked with the verifier command line, E-int-28 (the Bedrock page's eras).
// It uses the helpers of caselist_v_test.go and caselist_e_cli_test.go.

import (
	"encoding/json"
	"testing"
)

// E-int-28 (Bedrock page, integrations/bedrock:55-57): a leaf v5 record
// sealed before run 238 anchors its identity and pre-anchor values, with its descriptive
// sections sealed inside the bundle only: ANCHORED, PARTIAL COVERAGE.
func TestCaseE_Int28_BedrockPageEras(t *testing.T) {
	got := caseVRun(t, nil, "--json", "testdata/round6/run-237-intact.json")
	var rep struct {
		Tier     string `json:"verdict_tier"`
		Coverage string `json:"record_coverage"`
	}
	if err := json.Unmarshal([]byte(got.stdout), &rep); err != nil {
		t.Fatal(err)
	}
	t.Logf("run 237: exit %d tier %s coverage %s", got.code, rep.Tier, rep.Coverage)
	if got.code != 3 || rep.Tier != "ANCHORED_PARTIAL_COVERAGE" {
		t.Errorf("E-int-28: run 237 (leaf v5, before run 238) must read partial coverage: exit %d %s %s", got.code, rep.Tier, rep.Coverage)
	}
	// Run 238 without its complete-record entry: partial coverage (the
	// same strip as E-cli-era-03).
	raw := readTestRecord(t, "testdata/round7/run-238-intact.json")
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	delete(doc, "bundle_anchor")
	stripped, _ := json.Marshal(doc)
	if got := caseVRun(t, nil, caseVWrite(t, "run-238.json", stripped)); got.code != 3 {
		t.Errorf("E-int-28: run 238 without its complete-record entry must read partial coverage, exit 3: exit %d", got.code)
	}
	// Run 239 onward: every section anchored (run 249 is complete).
	got = caseVRun(t, nil, "--json", caseERun249)
	if err := json.Unmarshal([]byte(got.stdout), &rep); err != nil || got.code != 0 || rep.Coverage != "complete_record_anchored" {
		t.Errorf("E-int-28: run 249 must read complete: exit %d %s", got.code, rep.Coverage)
	}
}
