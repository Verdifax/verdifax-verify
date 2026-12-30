package artifacts

import (
	"reflect"
	"strings"
	"testing"
)

// Round 71, N77 (Robert, December 30, 2026: "Server seals the link itself").
// The refusal a step was sent again after is sealed in the job block: it joins
// the record's and the receipt context's hash, and a tombstone's, under its
// own label, and never the form a request signature signs.
func TestTheBlockedAttemptIsSealedAndNeverSigned(t *testing.T) {
	refusal := strings.Repeat("b", 64)
	plain := &JobLink{JobID: "loan", StepID: "read", PreviousRecordHashes: []string{strings.Repeat("a", 64)}}
	stated := *plain
	stated.BlockedAttemptHash = refusal
	if !reflect.DeepEqual(plain.fields(), stated.fields()) {
		t.Fatal("the signed form of a job block changed with what the server stated")
	}
	if got := stated.SealedFields(); len(got) != len(plain.fields())+2 || got[len(got)-2] != blockedAttemptLabel || got[len(got)-1] != refusal {
		t.Fatalf("sealed form %v", got)
	}
	if !reflect.DeepEqual(plain.SealedFields(), plain.fields()) {
		t.Fatal("a job block with no refusal stated does not hash as before")
	}
	if err := stated.Validate(); err != nil {
		t.Fatal(err)
	}
	bad := stated
	bad.BlockedAttemptHash = "not-a-hash"
	if bad.Validate() == nil {
		t.Fatal("a blocked_attempt_hash that is no hash passes")
	}

	// A record's section and a receipt's context both bind it.
	section := NrepSection{ActorID: "actor", Job: plain}
	withRefusal := section
	withRefusal.Job = &stated
	other := stated
	other.BlockedAttemptHash = strings.Repeat("c", 64)
	swapped := section
	swapped.Job = &other
	if section.SectionHash() == withRefusal.SectionHash() || withRefusal.SectionHash() == swapped.SectionHash() {
		t.Fatal("a record's section hash does not bind the refusal its step was sent again after")
	}
	context := ReceiptContext{Job: plain}
	contextWith := ReceiptContext{Job: &stated}
	contextSwapped := ReceiptContext{Job: &other}
	if context.Hash() == contextWith.Hash() || contextWith.Hash() == contextSwapped.Hash() {
		t.Fatal("a receipt context's hash does not bind the refusal its step was sent again after")
	}

	// A deleted step keeps it, bound by the tombstone's hash.
	links := &DeletedJobLinks{PreviousRecordHashes: plain.PreviousRecordHashes, Ends: RunEndsRecord}
	before := append([]string(nil), links.fields()...)
	links.BlockedAttemptHash = refusal
	after := links.fields()
	if len(after) != len(before)+2 || !reflect.DeepEqual(after[:len(before)], before) || after[len(after)-1] != refusal {
		t.Fatalf("tombstone links %v, before %v", after, before)
	}
}
