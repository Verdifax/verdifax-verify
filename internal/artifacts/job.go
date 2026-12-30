package artifacts

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// A job is a map of sealed steps. Each step names the records it directly
// follows, so a missing, swapped or duplicated step is visible and work can
// split into branches and join again. The recipe is byte-identical in the
// producing orchestrator and the public verifier.

const (
	// JobFormat tags the job fields wherever they are hashed or signed.
	JobFormat = "verdifax.job.v1"
	// MaxJobPrevious bounds how many records one step can follow.
	MaxJobPrevious = 64
	// MaxJobExternal bounds links to records from another account.
	MaxJobExternal = 16
)

var (
	jobNamePattern = regexp.MustCompile(`^[A-Za-z0-9._:-]{1,128}$`)
	jobHashPattern = regexp.MustCompile(`^[0-9a-f]{64}$`)
)

// JobLink places one record in a job. A record hash is the manifest hash of a
// completed run, or the receipt hash of a refused or halted run.
type JobLink struct {
	JobID                string   `json:"job_id"`
	StepID               string   `json:"step_id"`
	PreviousRecordHashes []string `json:"previous_record_hashes,omitempty"`
	ExternalPrevious     []string `json:"external_previous,omitempty"`
	Final                bool     `json:"final,omitempty"`
	// BlockedAttemptHash (round 71, N77) is the receipt hash of the program
	// refusal this step was sent again after. The server states it when it
	// admits the step; a request never carries it. It is no part of fields(),
	// which a request signature signs, and joins a record's and a receipt
	// context's hash under its own label, only when present, so every other
	// record hashes as before. A job folder that lacks the refusal a record
	// names is incomplete, so a refusal cannot be left out of its job.
	BlockedAttemptHash string `json:"blocked_attempt_hash,omitempty"`
}

func validateHashList(name string, hashes []string, limit int) error {
	if len(hashes) > limit {
		return fmt.Errorf("job: %s holds %d hashes, the limit is %d", name, len(hashes), limit)
	}
	for i, hash := range hashes {
		if !jobHashPattern.MatchString(hash) {
			return fmt.Errorf("job: %s[%d] is not a 64 character lowercase hex hash", name, i)
		}
		if i > 0 && hashes[i-1] >= hash {
			return fmt.Errorf("job: %s must be sorted with no repeats", name)
		}
	}
	return nil
}

// Validate checks the shape of a job block. Lists must be sorted, so one job
// block has exactly one signed and hashed form.
func (j *JobLink) Validate() error {
	if j == nil {
		return errors.New("job: empty")
	}
	if !jobNamePattern.MatchString(j.JobID) {
		return errors.New("job: job_id must be 1 to 128 letters, digits, dots, dashes, underscores or colons")
	}
	if !jobNamePattern.MatchString(j.StepID) {
		return errors.New("job: step_id must be 1 to 128 letters, digits, dots, dashes, underscores or colons")
	}
	if err := validateHashList("previous_record_hashes", j.PreviousRecordHashes, MaxJobPrevious); err != nil {
		return err
	}
	if j.BlockedAttemptHash != "" && !jobHashPattern.MatchString(j.BlockedAttemptHash) {
		return errors.New("job: blocked_attempt_hash is not a 64 character lowercase hex hash")
	}
	return validateHashList("external_previous", j.ExternalPrevious, MaxJobExternal)
}

// SortJobHashes returns a sorted copy, for a client building a job block.
func SortJobHashes(hashes []string) []string {
	sorted := append([]string(nil), hashes...)
	sort.Strings(sorted)
	return sorted
}

// fields is the job block's fixed form. A nil job has all fields empty, and
// the empty job_id cannot occur in a real one.
func (j *JobLink) fields() []string {
	if j == nil {
		return []string{JobFormat, "", "", "", "", "false"}
	}
	final := "false"
	if j.Final {
		final = "true"
	}
	return []string{JobFormat, j.JobID, j.StepID, strings.Join(j.PreviousRecordHashes, ","),
		strings.Join(j.ExternalPrevious, ","), final}
}

// blockedAttemptLabel marks the refusal a step was sent again after wherever
// a job block is hashed.
const blockedAttemptLabel = "blocked_attempt"

// SealedFields are the job block's values as a record or a receipt context
// hashes them: the fixed form a request signature signs, then the refusal the
// step was sent again after, under its label, only when the server stated one.
func (j *JobLink) SealedFields() []string {
	out := j.fields()
	if j != nil && j.BlockedAttemptHash != "" {
		out = append(out, blockedAttemptLabel, j.BlockedAttemptHash)
	}
	return out
}

// SealedRequestFields are the request values a signature names directly, so
// the verifier can compare them with the record with nothing else in hand.
type SealedRequestFields struct {
	PayloadHash        string `json:"payload_hash"`
	ProgramID          string `json:"program_id"`
	RouteID            string `json:"route_id"`
	RegistryRecordHash string `json:"registry_record_hash"`
	AiOutputHash       string `json:"ai_output_hash,omitempty"`
}

// RequestSignatureVersion2 marks a signature over the exact signed bytes.
const RequestSignatureVersion2 = "2"

// RequestSignaturePreimageV2 is what a version 2 request signature signs.
// bodyHash is the SHA-256 of the exact signed_request bytes, which covers the
// whole request. The other values repeat fields the record can show.
func RequestSignaturePreimageV2(bodyHash string, f SealedRequestFields, job *JobLink, signedAt, nonce string) []byte {
	parts := []string{"verdifax.request.v2", bodyHash, f.PayloadHash, f.ProgramID, f.RouteID,
		f.RegistryRecordHash, f.AiOutputHash}
	parts = append(parts, job.fields()...)
	parts = append(parts, signedAt, nonce)
	return []byte(strings.Join(parts, "\x00"))
}

// RequestKeyChangePreimage is what the current key signs to replace or clear
// itself. newKey is empty when clearing.
func RequestKeyChangePreimage(newKey, signedAt, nonce string) []byte {
	return []byte(strings.Join([]string{"verdifax.request-key-change.v1", newKey, signedAt, nonce}, "\x00"))
}

// ReceiptContext is what a refused or halted run seals beside its receipt. A
// receipt's own fields are fixed by its kind, so the job and the signature
// live here and bind to the receipt through its public-log entry.
type ReceiptContext struct {
	Request          SealedRequestFields `json:"request"`
	RequestSignature *RequestSignature   `json:"request_signature,omitempty"`
	Job              *JobLink            `json:"job,omitempty"`
	Policy           *PolicyBinding      `json:"policy,omitempty"`
	// AccountID and AccountPolicy are the account's, as on an allowed run's
	// record; each joins the hash under its own label, only when present.
	AccountID     string         `json:"account_id,omitempty"`
	AccountPolicy *PolicyBinding `json:"account_policy,omitempty"`
	// Signal is the receipt's place in the account's signal feed; it joins
	// the hash under its own label, only when present.
	Signal *SignalLink `json:"signal,omitempty"`
	// DataUse is the request's data-use declaration in its own field
	// (round 64), sealed on every receipt, a refusal before the rules ran
	// included; where a decision was made its inputs hold the same value.
	// SetupHash is the run's setup fingerprint, present only when the
	// policy in force watches the setup and counts refused runs. Each joins
	// the hash under its own label, only when present.
	DataUse   *DataUse `json:"data_use,omitempty"`
	SetupHash string   `json:"setup_hash,omitempty"`
	// ResponseTarget is the policy's response target for refusals or for
	// stops (round 64, response times), present only when that target sets
	// seal_in_result: a refused run's receipt carries response_targets
	// .refusals, a halted run's response_targets.stops. It joins the hash
	// under its own label, only when present.
	ResponseTarget *SealedTarget `json:"response_target,omitempty"`
	// RulesAtSeal is the account's hardware requirement and program check in
	// force when the receipt was sealed (round 70, N71), present only when
	// they changed, or the program record the run named was revoked, while
	// the run was in flight, as on a completed run's run-sealed record. It
	// joins the hash under its own labels, only when present.
	RulesAtSeal *RulesAtSeal `json:"rules_at_seal,omitempty"`
}

// Hash digests the context for the receipt leaf.
func (c ReceiptContext) Hash() string {
	parts := []string{"verdifax.receipt-context.v1", c.Request.PayloadHash, c.Request.ProgramID, c.Request.RouteID,
		c.Request.RegistryRecordHash, c.Request.AiOutputHash}
	if s := c.RequestSignature; s != nil {
		parts = append(parts, "request_signature")
		parts = append(parts, s.fields()...)
	}
	if c.Job != nil {
		parts = append(parts, c.Job.SealedFields()...)
	}
	if c.Policy != nil {
		parts = append(parts, c.Policy.fields()...)
	}
	if c.AccountID != "" {
		parts = append(parts, "account", c.AccountID)
	}
	if c.AccountPolicy != nil {
		parts = append(parts, c.AccountPolicy.labeledFields("account_policy")...)
	}
	if c.Signal != nil {
		parts = append(parts, c.Signal.fields()...)
	}
	if c.DataUse != nil {
		parts = append(parts, "data_use", DataUseDigest(c.DataUse))
	}
	if c.SetupHash != "" {
		parts = append(parts, "setup_hash", c.SetupHash)
	}
	if c.ResponseTarget != nil {
		parts = append(parts, c.ResponseTarget.fields("response_target")...)
	}
	if c.RulesAtSeal != nil {
		parts = append(parts, c.RulesAtSeal.fields()...)
	}
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:])
}

const (
	// ReceiptAnchorKindV3 is receipt_anchor.kind for a receipt with a context.
	ReceiptAnchorKindV3 = "verdifax.receipt_anchor.v3"
	// ReceiptLeafDomainV3 is the domain tag of that leaf.
	ReceiptLeafDomainV3 = "verdifax.ledger.receipt.v3"
)

// ReceiptLeafPreimageV3 binds the v2 values and the context hash.
func ReceiptLeafPreimageV3(kind, envelopeID, receiptHash string, runID int64, contextHash string) string {
	return strings.Join([]string{ReceiptLeafDomainV3, kind, envelopeID, receiptHash, fmt.Sprint(runID), contextHash}, ".")
}

// ComputeReceiptLeafHashV3 returns hex(sha256(ReceiptLeafPreimageV3(...))).
func ComputeReceiptLeafHashV3(kind, envelopeID, receiptHash string, runID int64, contextHash string) string {
	sum := sha256.Sum256([]byte(ReceiptLeafPreimageV3(kind, envelopeID, receiptHash, runID, contextHash)))
	return hex.EncodeToString(sum[:])
}

// ValidateReceiptLeafFieldsV3 adds the context hash to the v2 checks.
func ValidateReceiptLeafFieldsV3(kind, envelopeID, receiptHash string, runID int64, contextHash string) error {
	if err := ValidateReceiptLeafFieldsV2(kind, envelopeID, receiptHash, runID); err != nil {
		return err
	}
	if !jobHashPattern.MatchString(contextHash) {
		return errors.New("receipt leaf: context hash must be 64 lowercase hex characters")
	}
	return nil
}
