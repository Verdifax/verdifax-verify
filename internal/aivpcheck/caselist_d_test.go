package aivpcheck

import "testing"

// D-aireview-39: when two word pairs clash in the same node pair, the pair
// earliest in the fixed list of ten wins (true/false is second, safe/unsafe
// fourth), whatever order the words come in the text.
func TestCaseD_AiReview39_EarliestPairInTheListWins(t *testing.T) {
	for _, text := range []string{
		"The claim is true and safe.\n\nThe claim is false and unsafe.",
		"The claim is safe and true.\n\nThe claim is unsafe and false.",
		"The claim is unsafe and true.\n\nThe claim is safe and false.",
	} {
		got := KeywordV1(ParseTrace(text))
		if got == nil || got.Term != "true" || got.Opposite != "false" || got.NodeA != "node-0001" || got.NodeB != "node-0002" {
			t.Errorf("%q: %+v, want true/false in node-0001 and node-0002", text, got)
		}
	}
}
