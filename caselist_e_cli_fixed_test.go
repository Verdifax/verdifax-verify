package main

// Case list group e_cli findings fixed in the fix batch of December 8,
// 2026. Each test was a guarded (caselist_open) new finding and now runs
// by default.

import (
	"os"
	"strings"
	"testing"
)

// E-cli-exit-09: a feed, a response-time report or a summary also exits 3
// when an event is committed only by a later entry (signals.go,
// responsetimes.go, summary.go: CommittedLater > 0 && !allowPartial), as
// the --allow-partial flag text says. The help's EXIT list and the README
// exit table used to describe exit 3 only for partial records and jobs;
// both now name the feed case.
func TestCaseE_CliOpen_Exit09_HelpAndReadmeNameTheFeedExit3(t *testing.T) {
	help := caseVRun(t, []byte{}, "--help").stderr
	i := strings.Index(help, "\nEXIT")
	if i < 0 {
		t.Fatal("no EXIT section in --help")
	}
	exit := help[i:]
	three := exit[strings.Index(exit, "  3  "):strings.Index(exit, "  4  ")]
	for _, want := range []string{"-signals", "feed", "response-time report", "summary", "later event's entry"} {
		if !strings.Contains(three, want) {
			t.Errorf("E-cli-exit-09: the help's exit 3 entry does not name %q:\n%s", want, three)
		}
	}
	readme, err := os.ReadFile("README.md")
	if err != nil {
		t.Fatal(err)
	}
	rows := 0
	for _, line := range strings.Split(string(readme), "\n") {
		if !strings.HasPrefix(line, "| 3 |") {
			continue
		}
		rows++
		for _, want := range []string{"--signals", "--response-times", "--summary", "later event's entry"} {
			if !strings.Contains(line, want) {
				t.Errorf("E-cli-exit-09: the README exit table's row 3 does not name %q:\n%s", want, line)
			}
		}
	}
	if rows != 1 {
		t.Errorf("E-cli-exit-09: the README has %d exit table rows for code 3, want 1", rows)
	}
}
