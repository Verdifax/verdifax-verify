// Command verdifax-verify is the standalone independent verifier for
// Verdifax audit bundles.
//
// It is the offline-verification path for Verdifax bundles: given just
// a bundle JSON file, this binary recomputes every section hash, the
// bundle hash, the pre-anchor digest, the anchored leaf, and (from
// v0.10.0) the anchored record digest and bundle leaf of the
// complete-record anchor from the bundle's content (and, from v0.11.0,
// fails a record sealed with the v6 leaf whose anchored values require
// that complete-record anchor when it is missing), confirms that each
// logged entry body names the leaf it is claimed for, confirms every
// section binds the same manifest hash, and reports whether the
// recorded values match. The manifest
// hash itself is not recomputed: its preimage lives in the
// orchestrator's stored manifest.
// Verification makes no network calls, needs no Verdifax credentials,
// and places no trust in the API server; the Rekor inclusion proof is
// checked against an embedded public key. The one network operation is
// optional input retrieval: an http:// or https:// argument is fetched
// with a single GET before being verified exactly like a local file.
//
// USAGE
//
//	verdifax-verify bundle.json           # verify a file, print human report
//	cat bundle.json | verdifax-verify     # verify from stdin
//	verdifax-verify --json bundle.json    # machine-readable output
//	verdifax-verify --strict bundle.json  # also fail on any scaffold-flagged value
//	verdifax-verify --version
//
// EXIT CODES
//
//	0   All hashes verified, no failures.
//	1   One or more verification checks failed (or --strict + scaffold).
//	2   Could not parse the bundle.
//
// # LICENSE
//
// The Clear BSD License (BSD-3-Clause-Clear, see LICENSE) from v0.5.0;
// releases through v0.4.0 were MIT. The verifier is intentionally
// open-source so auditors can read the code that adjudicates evidence.
// The verifier produces no attestations of its own; it only checks that
// a received bundle is internally consistent.
package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/Verdifax/verdifax-verify/internal/artifacts"
	"github.com/Verdifax/verdifax-verify/internal/rekorverify"
	"github.com/Verdifax/verdifax-verify/internal/sevsnp"
)

// Version of the verifier binary. Independent of the orchestrator
// version because the verifier ships separately and a single verifier
// version may verify bundles produced by multiple orchestrator versions
// (within a single bundle schema major version).
const Version = "0.53.0"

// buildFlavor is empty in every release build. The stand-in test build
// (go build -tags standinlog, standinlog.go) sets it, so every version line
// and report names that build and no one mistakes it for a release (R284).
var buildFlavor string

// toolVersion is the version this binary reports: the release number, with
// the build flavor after a plus sign when it is a test build.
func toolVersion() string {
	if buildFlavor == "" {
		return Version
	}
	return Version + "+" + buildFlavor
}

// HashCheck records one recompute-and-compare verdict.
type HashCheck struct {
	Name     string `json:"name"`
	Recorded string `json:"recorded_hash"`
	Computed string `json:"computed_hash"`
	Match    bool   `json:"match"`
	Scaffold bool   `json:"is_scaffold,omitempty"`
}

// SealCheck records one seal-reference verdict. Each artifact's seal
// must point to the bundle's manifest_hash; a mismatch here indicates
// the artifact was lifted from a different bundle.
type SealCheck struct {
	Field            string `json:"seal_field"`
	ExpectedManifest string `json:"expected_manifest_hash"`
	SealManifest     string `json:"seal_manifest_hash"`
	Match            bool   `json:"match"`
}

// RekorAnchorCheck records the verdict of an offline Sigstore Rekor
// inclusion-proof verification. Present only when the bundle's
// RekorAnchor.Backend is "rekor"; absent (zero value) for mock or
// missing anchors. A failed RekorAnchorCheck flips AllPassed to false.
type RekorAnchorCheck struct {
	Performed bool   `json:"performed"`
	Backend   string `json:"backend"`
	LogIndex  int64  `json:"log_index"`
	Match     bool   `json:"match"`
	Reason    string `json:"reason,omitempty"`
	// Unverifiable is true for a rekor-backend anchor that carries no
	// entry body: nothing binds its leaf to the Merkle proof, so it is
	// reported as not anchored (Performed=false) rather than verified.
	Unverifiable bool `json:"unverifiable,omitempty"`
	// StaleEntryNumber is true when the failure is a copy that stores
	// the shard position as its entry number (see staleIndexReason).
	StaleEntryNumber bool `json:"stale_entry_number,omitempty"`
}

// Report is the structured verdict emitted by --json mode.
type Report struct {
	Tool         string      `json:"tool"`
	ToolVersion  string      `json:"tool_version"`
	BundleSchema string      `json:"bundle_schema"`
	BundleHashOK bool        `json:"bundle_hash_ok"`
	Artifacts    []HashCheck `json:"artifacts"`
	Categories   []HashCheck `json:"categories"`
	BundleHash   HashCheck   `json:"bundle_hash"`
	// BundleHashRecipe names an earlier recipe when the record was sealed
	// with one; empty for the current recipe.
	BundleHashRecipe string           `json:"bundle_hash_recipe,omitempty"`
	Seals            []SealCheck      `json:"seal_references"`
	RekorAnchor      RekorAnchorCheck `json:"rekor_anchor"`
	LeafBinding      LeafBindingCheck `json:"leaf_binding"`
	NrepSignature    NrepCheck        `json:"nrep_signature"`
	// RequestSignature is the key holder's own signature over the
	// request (v0.18.0), checked here and pinned by --signer-key.
	RequestSignature RequestSignatureCheck `json:"request_signature"`
	RuntimeTiming    TimingCheck           `json:"runtime_timing"`
	PreAnchor        PreAnchorCheck        `json:"pre_anchor"`
	// BundleAnchor is the complete-record anchor (v0.10.0).
	BundleAnchor BundleAnchorCheck `json:"bundle_anchor"`
	// CompleteRecordRequirement is the leaf v6 guarantee (v0.11.0):
	// whether the record's anchored values require a complete-record
	// anchor, and whether that requirement holds.
	CompleteRecordRequirement CompleteRecordRequirementCheck `json:"complete_record_requirement"`
	// EntryAuth is who logged the run's public-log entries and when
	// (v0.12.0): pinned signer, signed entry timestamps, and the sealed
	// anchoring window on table v3 records.
	EntryAuth EntryAuthCheck `json:"entry_authentication"`
	// RecordIdentity is whether the anchored record can be a run's at
	// all (v0.15.2): a run envelope identifier, and a leaf form current
	// when its entry was logged.
	RecordIdentity RecordIdentityCheck `json:"record_identity"`
	// PolicyGate is the policy gate's sealed decision and, with
	// --policy, the document check (v0.15.0).
	PolicyGate PolicyGateCheck `json:"policy_gate"`
	// PolicyHistory is the --policy-history check, when one was asked for.
	PolicyHistory *PolicyHistoryCheck `json:"policy_history,omitempty"`
	// AccountID is the account whose key requested the run (v0.21.0): a
	// label Verdifax assigned, not a verified company identity.
	AccountID string `json:"account_id,omitempty"`
	// BlockedAttemptHash (v0.53.0) is the receipt hash of the program
	// refusal this record's job step was sent again after, as the server
	// sealed it in the record's job block. --job fails the job's folder
	// when that refusal is not in it.
	BlockedAttemptHash string `json:"blocked_attempt_hash,omitempty"`
	// AccountPolicyGate is the account policy's sealed decision and, with
	// --account-policy, the document check.
	AccountPolicyGate *PolicyGateCheck `json:"account_policy_gate,omitempty"`
	// AIReview is what this tool found about the record's AI review
	// (v0.27.0), or nil when the record seals none.
	AIReview *AIReviewCheck `json:"ai_review,omitempty"`
	// Declared (v0.38.0) is what the record seals as declared: the
	// customer's data-use declaration and the AI assistant's declared
	// client, each sealed as declared and not checked by Verdifax.
	Declared *DeclaredReport `json:"declared,omitempty"`
	// AccountPolicyHistory is the --account-policy-history check.
	AccountPolicyHistory *PolicyHistoryCheck `json:"account_policy_history,omitempty"`
	// SignOffs is the --signoff check (v0.22.0): the approvers' decisions on
	// this record. SignOffHistory is the account's whole chain.
	SignOffs *SignOffCheck `json:"signoffs,omitempty"`
	// CopyStatement is the --copy-statement check (round 65, N40).
	CopyStatement  *CopyStatementCheck `json:"copy_statement,omitempty"`
	SignOffHistory *SignOffCheck       `json:"signoff_history,omitempty"`
	// SignOffRequirement is the check of a sign-off the policy rule that
	// allowed the run requires (round 58, B7): present only when the rules,
	// run again from --policy or --account-policy, show such a rule fired.
	SignOffRequirement *SignOffRequirementCheck `json:"signoff_requirement,omitempty"`
	// SignOffNotShown says the rule that allowed the run requires a person's
	// sign-off and no sign-offs were given (round 59, owner decision of
	// November 12, 2026): every other check passed, so the record is intact,
	// and the verdict is ANCHORED, SIGN-OFF NOT SHOWN with exit code 4, never
	// VERIFIED and never 0. --strict-signoff makes it FAILED, exit code 1.
	SignOffNotShown bool `json:"signoff_not_shown,omitempty"`
	// RecordValues are the decision-bearing values as checked (v0.12.1).
	RecordValues RecordValues `json:"record_values"`
	CrossChecks  []string     `json:"cross_check_failures,omitempty"`
	AllPassed    bool         `json:"all_passed"`
	Anchored     bool         `json:"anchored"`
	VerdictTier  string       `json:"verdict_tier"`
	// RecordCoverage says how much of the record the public log binds:
	// "complete_record_anchored", "partial_descriptive_sections_bundle_sealed",
	// "partial_pre_v5_identity_only", "not_anchored" or "failed".
	RecordCoverage string `json:"record_coverage"`
	// UncoveredFields lists, for a record without a complete-record
	// anchor, the fields no hash covers: changing one still verifies.
	UncoveredFields []string `json:"uncovered_fields,omitempty"`
	HasScaffold     bool     `json:"has_scaffold"`
	ScaffoldList    []string `json:"scaffold_list,omitempty"`

	// passedExceptRequirement is the roll-up before the complete-record
	// requirement is applied, so the verdict can name the requirement
	// as the reason when it is the only failure.
	passedExceptRequirement bool
	// strictScaffoldExit says a record whose required sign-off was not
	// shown exits 1 because --strict fails its scaffold flags, so the
	// report does not promise exit code 4.
	strictScaffoldExit bool
}

// options are the command-line flags. They are defined on a FlagSet so
// a test can enumerate them (TestEveryFlagNamesItsInputKinds).
type options struct {
	jsonOutput      *bool
	strictMode      *bool
	allowPartial    *bool
	allowUnanchored *bool
	showVersion     *bool
	showLogKeys     *bool
	selfHosted      *bool
	policyFile      *string
	signerKeyFile   *string
	requestFile     *string
	jobFolder       *string
	policyHistory   *string
	accountPolicy   *string
	aivpTrace       *string
	aivpTraces      *string
	accountHistory  *string
	signOff         *string
	approverKey     *string
	signOffHistory  *string
	strictSignOff   *bool
	strictHardware  *bool
	// copyStatement and copyToken (round 65, N40): a hosted copy's signed
	// statement and the token of the link it was served at.
	copyStatement   *string
	copyToken       *string
	copySignOff     *string // round 66, N48
	copyAnchor      *string // round 67, N53
	showKeys        *bool   // round 66, N49
	signals         *string
	signalsAfter    *string
	ownerRequestKey *string
	signalsPolicy   *string
	// Round 64, part 2: the response-time report and the board summary,
	// each checked with --signals.
	responseTimes *bool
	target        *string
	from          *string
	to            *string
	summary       *string
	summaryHead   *string
	// signOffHeadMaxAge and feedHeadMaxAge are the oldest a head statement
	// may be (round 61, N24).
	signOffHeadMaxAge *string
	feedHeadMaxAge    *string
	tamperTest        *bool
	recomputeHashes   *bool
	showEvidence      *bool
}

func defineFlags(fs *flag.FlagSet) options {
	return options{
		jsonOutput:        fs.Bool("json", false, "emit machine-readable JSON instead of human report"),
		strictMode:        fs.Bool("strict", false, "fail (exit 1) on any scaffold-flagged value"),
		allowPartial:      fs.Bool("allow-partial", false, "exit 0 for a record whose public-log anchor binds only part of it (a record sealed before leaf v5, or one without a verified complete-record anchor); without this flag such a record exits 3, because its unanchored sections could have been rewritten together with their hashes. With --signals, exit 0 for a feed in which some events carry no public-log entry of their own and a later event's entry commits them; without this flag such a feed exits 3, because their time is proven only by the later entry"),
		allowUnanchored:   fs.Bool("allow-unanchored", false, "exit 0 for a bundle with no public-log anchor; without this flag, unanchored bundles fail, because every sealing property this tool checks hangs off the anchor and an attacker can strip an anchor claim by editing one unprotected field (the documented downgrade attack)"),
		showVersion:       fs.Bool("version", false, "print version and exit"),
		showLogKeys:       fs.Bool("log-keys", false, "the same as --keys: print every key this verifier trusts, then exit"),
		showKeys:          fs.Bool("keys", false, "print every key this verifier trusts, one per line: the log-signing keys and the copy-statement key, each with its fingerprint, name, when it is accepted, custody, purpose and first use, then exit"),
		selfHosted:        fs.Bool("self-hosted-receipt", false, "the receipt was issued by a test or self-hosted deployment that does not anchor receipts on the public log, not by the Verdifax API; exempts it from the rules that receipts dated from run 241 on must carry a public-log anchor and receipts dated from run 242 on must seal anchor_required; with --job, it also exempts a deleted step's tombstone from the rule that one written since the Verdifax API began writing verdifax.run-deletion.v2 must be v2"),
		policyFile:        fs.String("policy", "", "a policy document (JSON) to check against the policy decision the record or receipt seals: its hashes and sealed identity must match, and where the run sealed the inputs the rules read, this tool runs the rules itself and must reach the same rule and outcome, or verification fails"),
		signerKeyFile:     fs.String("signer-key", "", "a file holding the base64 Ed25519 public key you expect signed the request; fails unless the record carries a valid request signature from that key"),
		requestFile:       fs.String("request", "", "a file holding the exact signed request; passes only if the record's version 2 signature covers those bytes"),
		policyHistory:     fs.String("policy-history", "", "a JSON list of a key's policy changes, oldest first: every change and link must verify, and a record given with it must name a change in the list"),
		accountPolicy:     fs.String("account-policy", "", "the account's policy document (JSON), for a record from a key in an account with a policy: checked as --policy checks the key's, and the account's rules run on the sealed inputs must reach the sealed decision, or verification fails"),
		aivpTraces:        fs.String("aivp-traces", "", "with --job, a folder holding the trace of every step whose AI review ran, as <step>.txt for the step's <step>.json; each must re-check as --aivp-trace checks one"),
		aivpTrace:         fs.String("aivp-trace", "", "the trace the record's AI review checked, as the run's response returned it (aivp_trace_text): its SHA-256 must be the sealed trace hash, and the contradiction check run again on it must reach the sealed finding, or verification fails"),
		accountHistory:    fs.String("account-policy-history", "", "a JSON list of the account's policy changes, oldest first: every change and link must verify, every change must belong to the account the record names, and the record must name a change in the list"),
		signOff:           fs.String("signoff", "", "a JSON list of sign-offs for the record or receipt, as GET /runs/{id}/signoffs returns: each must verify, belong to the record's account and name this exact result; the latest is the decision in force"),
		approverKey:       fs.String("approver-key", "", "with --signoff, a file holding the base64 Ed25519 public key you expect signed the decision in force; fails unless it did"),
		signals:           fs.String("signals", "", "an account's signal feed, the body of GET /signals: every event's entry must verify as its kind on the public log, seal its place in the feed, belong to one account, and link to the event before it without a gap; each key's request keys are followed from their registration, and a page that ends with Verdifax's head statement must reach the head's event; runs alone with no record"),
		signalsAfter:      fs.String("signals-after", "", "with --signals, N:hash, the last event a system already read: the feed must continue from it"),
		signalsPolicy:     fs.String("signals-policy", "", "with --signals, the policy documents (JSON) of the feed's policy changes, as files separated by commas: each is matched to the changes that put it in force by the hash of its exact text, the review date it declares is recomputed for each, every review.due event must match it, and a feed whose head statement is past a declared review date with no review.due for that change fails"),
		ownerRequestKey:   fs.String("owner-request-key", "", "with --signals, a file holding the base64 Ed25519 public key of the owner key's request key, or several such files separated by commas (the keys it has had): fails unless every change the owner decided in the feed is signed by one of them and every request key registered or set for the owner key is one of them"),
		responseTimes:     fs.Bool("response-times", false, "with --signals, the feed is a response-time report (GET /account/signoffs/response-times?pack=1): its feed is checked as --signals checks one, every stated figure is recounted from that feed with the counting rules the server uses, and any figure that differs fails; given a plain feed page instead, the period --from to --to is measured and stated. A result unsigned as of the head, or longer than its target, fails unless the head is within --feed-head-max-age. Waits are stated as measured, never judged"),
		target:            fs.String("target", "", "with --response-times, the request target, as whole seconds or a duration such as 4h, applied to each result that seals no target of its own; a report must have been asked with the same target"),
		from:              fs.String("from", "", "with --response-times, the period's start (RFC 3339, included); a report must cover the same period"),
		to:                fs.String("to", "", "with --response-times, the period's end (RFC 3339, excluded); a report must cover the same period"),
		summary:           fs.String("summary", "", "with --signals, a period summary (GET /account/summaries/{id}): its hash, leaf and public-log entry are checked, its head must be the feed's event and stated after the period, no event after the head may be sealed before the period's end, and every figure and events digest is recounted from the feed; --feed-head-max-age does not apply to the summary's own head"),
		summaryHead:       fs.String("summary-head", "", "with --summary, the summary's feed head statement (GET /account/summaries/{id}/head), when the feed page given does not end with it"),
		signOffHeadMaxAge: fs.String("signoff-head-max-age", "24h", "with --signoff-history, the oldest the history's head statement may be, as a duration such as 24h or 72h: its time on the public log is shown with its age, and a head older than this fails, since a later sign-off has had that long to exist unseen; fetch the history again, or raise the limit"),
		feedHeadMaxAge:    fs.String("feed-head-max-age", "24h", "with --signals, the oldest the feed's head statement may be, as a duration such as 24h or 72h: its time on the public log is shown with its age, and a head older than this fails, since a later event has had that long to exist unseen; fetch the feed again, or raise the limit"),
		signOffHistory:    fs.String("signoff-history", "", "a JSON list of an account's sign-offs, oldest first: every sign-off and link must verify, in one account; runs alone with no record; with --job, each step whose rule requires a sign-off is checked against the sign-offs on its own result the history holds"),
		copyStatement:     fs.String("copy-statement", "", "with --copy-token, the X-Verdifax-Hosted-Copy-Statement header a hosted copy of a hardware-attested record was served with: its signature must verify with the copy-statement key this verifier pins, within that key's period, it must keep a copy under that token, the record's SHA-256 and run must be the ones it states, and the record must be of the kind it names (a receipt or a bundle)"),
		copySignOff:       fs.String("copy-signoff", "", "with --copy-statement, the sign-off file served at the same link (signoff.json): its SHA-256 must be the one the statement names, or verification fails; when the statement names one and this is not given, --strict-signoff fails the record and without it the report says the file was not checked"),
		copyAnchor:        fs.String("copy-anchor", "", "with --copy-statement, the X-Verdifax-Hosted-Copy-Anchor header served beside it: the statement's own public-log entry, which must verify offline, name the statement's SHA-256 and be signed by the same copy-statement key; the key's period is judged by that entry's log time. Required for every statement except the 279 served before statements were logged"),
		copyToken:         fs.String("copy-token", "", "with --copy-statement, the token of the public link the record was fetched from (the part after /public/runs/)"),
		strictHardware:    fs.Bool("strict-hardware", false, "fail a hardware-attested record whose AMD SEV-SNP report has debug on (the host could read the machine's memory) or whose launch measurement is not guest firmware Verdifax pins; without this flag both are stated on the record's hardware line and do not fail it"),
		strictSignOff:     fs.Bool("strict-signoff", false, "fail (exit 1) a record whose rule requires a person's sign-off when no sign-offs are given; without this flag such a record, if every other check passes, reads ANCHORED, SIGN-OFF NOT SHOWN and exits 4"),
		jobFolder:         fs.String("job", "", "a folder of one job's records: check each record, then the map of links between them; a step whose record was deleted is given as its tombstone (the run.deleted event's entry), which stands for the record hash it seals and whose sealed job links are checked as a present step's, and the job then reads complete except the deleted steps; a refusal of the account's program check whose step was sent again is listed as a blocked attempt, and a folder that lacks a refusal one of its records names fails"),
		tamperTest:        fs.Bool("tamper-test", false, "change every value one at a time, delete every key holding a value, remove and append list items and add unknown keys, and report any change the verifier accepts and which checks caught the rest; exit 0 only if every change fails; takes only --recompute-hashes and --json"),
		recomputeHashes:   fs.Bool("recompute-hashes", false, "with --tamper-test, play a forger who rewrites the whole record: after each change, recompute every hash the record itself determines, and count a change as stopped only when a check no rewrite can satisfy catches it (the public-log entries, their signer and timestamps, the actor signature or AMD's report signature)"),
		showEvidence:      fs.Bool("show-evidence-summary", false, "run every check, then print a one-glance maturity summary (real vs scaffold counts, Rekor anchor status, PoTE preimage version, strict-mode gate disposition) in place of the full report, with the exit code the full report would give; combine with --json for machine-readable form"),
	}
}

func main() {
	o := defineFlags(flag.CommandLine)
	jsonOutput, strictMode, allowPartial, allowUnanchored, showVersion, selfHosted, policyFile, tamperTest, recomputeHashes, showEvidence := o.jsonOutput, o.strictMode, o.allowPartial, o.allowUnanchored, o.showVersion, o.selfHosted, o.policyFile, o.tamperTest, o.recomputeHashes, o.showEvidence
	flag.Usage = printUsage
	flag.Parse()
	strictHardware = *o.strictHardware
	if buildFlavor != "" {
		fmt.Fprintf(os.Stderr, "verdifax-verify: TEST BUILD (%s): it also trusts the stand-in public log, whose keys are public; never use it to check a real record\n", buildFlavor)
	}

	// Go's flag package stops at the first argument that is not a flag,
	// so a flag written after the record path would be read as a second
	// path and silently ignored; "--policy" after the path would check
	// nothing. Refuse instead of guessing.
	if flag.NArg() > 1 {
		fmt.Fprintf(os.Stderr, "verdifax-verify: unexpected argument %q after the record path; flags such as --policy go before the path\n", flag.Arg(1))
		os.Exit(2)
	}

	if *showVersion {
		fmt.Println("verdifax-verify version", toolVersion())
		return
	}
	if *o.showLogKeys || *o.showKeys {
		printLogKeys(os.Stdout)
		return
	}

	if *o.jobFolder != "" {
		os.Exit(runJobMode(o, *jsonOutput, *allowPartial, *allowUnanchored, *selfHosted))
	}
	if flagSet("aivp-traces") {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --aivp-traces applies only with --job; to check one record's AI review trace, use --aivp-trace")
		os.Exit(2)
	}
	if flagSet("signoff-head-max-age") && *o.signOffHistory == "" {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --signoff-head-max-age applies only with --signoff-history")
		os.Exit(2)
	}
	// The modes that run alone take only their own flags: any other flag
	// is refused, never ignored. A feed runs alone; a history runs alone
	// only when no record is given, as a path or piped on stdin.
	if *o.signals != "" {
		if refused := flagsOutside(signalsModeFlags...); len(refused) > 0 {
			fmt.Fprintf(os.Stderr, "verdifax-verify: --signals checks a feed file and runs alone; %s %s not apply to it\n", strings.Join(refused, " and "), doVerb(refused))
			os.Exit(2)
		}
	}
	historyAlone := ""
	if *o.signals == "" && (*o.policyHistory != "" || *o.accountHistory != "" || *o.signOffHistory != "") && !recordGiven() {
		var given []string
		for _, name := range []string{"policy-history", "account-policy-history", "signoff-history"} {
			if flagSet(name) {
				given = append(given, "--"+name)
			}
		}
		allowed := []string{"json", "policy-history", "account-policy-history", "signoff-history", "signoff-head-max-age"}
		if refused := flagsOutside(allowed...); len(given) > 1 || len(refused) > 0 {
			if len(given) > 1 {
				refused = given
			}
			fmt.Fprintf(os.Stderr, "verdifax-verify: with no record, each history runs alone with only --json (and --signoff-head-max-age for --signoff-history); %s %s not apply, so give the record they are checked against or leave them out\n", strings.Join(refused, " and "), doVerb(refused))
			os.Exit(2)
		}
		historyAlone = strings.TrimPrefix(given[0], "--")
	}
	if historyAlone == "policy-history" {
		os.Exit(runPolicyHistoryMode(*o.policyHistory, *jsonOutput))
	}
	if historyAlone == "account-policy-history" {
		os.Exit(runAccountHistoryMode(*o.accountHistory, *jsonOutput))
	}
	if (*o.signalsAfter != "" || *o.ownerRequestKey != "" || *o.signalsPolicy != "" || flagSet("feed-head-max-age")) && *o.signals == "" {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --signals-after, --owner-request-key, --signals-policy and --feed-head-max-age apply only with --signals")
		os.Exit(2)
	}
	if *o.copyAnchor != "" && *o.copyStatement == "" {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --copy-anchor applies only with --copy-statement")
		os.Exit(2)
	}
	if *o.copySignOff != "" && *o.copyStatement == "" {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --copy-signoff applies only with --copy-statement")
		os.Exit(2)
	}
	if (*o.copyStatement == "") != (*o.copyToken == "") {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --copy-statement and --copy-token are given together")
		os.Exit(2)
	}
	for _, limit := range []struct {
		name  string
		value string
		into  *time.Duration
	}{{"signoff-head-max-age", *o.signOffHeadMaxAge, &signOffHeadMaxAge}, {"feed-head-max-age", *o.feedHeadMaxAge, &feedHeadMaxAge}} {
		d, limitErr := parseHeadMaxAge(limit.name, limit.value)
		if limitErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify:", limitErr)
			os.Exit(2)
		}
		*limit.into = d
	}
	if *o.signals != "" && flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --signals checks a feed file and runs alone, with no record")
		os.Exit(2)
	}
	if msg := round64FlagsMisused(o); msg != "" {
		fmt.Fprintln(os.Stderr, "verdifax-verify:", msg)
		os.Exit(2)
	}
	switch {
	case *o.signals != "" && *o.summary != "":
		os.Exit(runSummaryMode(*o.summary, *o.summaryHead, *o.signals, *o.signalsAfter, *o.ownerRequestKey, *o.signalsPolicy, *jsonOutput, *allowPartial))
	case *o.signals != "" && *o.responseTimes:
		os.Exit(runResponseTimesMode(*o.signals, *o.signalsAfter, *o.ownerRequestKey, *o.signalsPolicy, *o.target, *o.from, *o.to, *jsonOutput, *allowPartial))
	case *o.signals != "":
		os.Exit(runSignalsMode(*o.signals, *o.signalsAfter, *o.ownerRequestKey, *o.signalsPolicy, *jsonOutput, *allowPartial))
	}
	if historyAlone == "signoff-history" {
		os.Exit(runSignOffHistoryMode(*o.signOffHistory, *jsonOutput))
	}

	// Error model of this binary: a CLI with no logger; an unreadable
	// input is reported on stderr with exit code 2.
	data, inputErr := readInput()
	if inputErr != nil {
		fmt.Fprintln(os.Stderr, "verdifax-verify:", inputErr)
		os.Exit(2)
	}
	if bytes.HasPrefix(data, []byte{0xEF, 0xBB, 0xBF}) {
		fmt.Fprintln(os.Stderr, "verdifax-verify: the file starts with a byte-order mark, which is not part of the record; save it as UTF-8 without one and check it again")
		os.Exit(2)
	}
	if *recomputeHashes && !*tamperTest {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --recompute-hashes only applies with --tamper-test")
		os.Exit(2)
	}
	// The tamper test judges every change with the default checks, so a
	// flag that would change the verdict is refused, never ignored.
	if *tamperTest {
		if refused := flagsOutside("tamper-test", "recompute-hashes", "json"); len(refused) > 0 {
			fmt.Fprintf(os.Stderr, "verdifax-verify: --tamper-test takes only --recompute-hashes and --json; %s %s not apply to it\n", strings.Join(refused, " and "), doVerb(refused))
			os.Exit(2)
		}
	}
	// Round 45 (R82): a flag that does not apply to this kind of input
	// is refused, never ignored.
	inputKind := inputBundle
	if isReceiptDocument(data) {
		inputKind = inputReceipt
	}
	if refused := flagsRefusedFor(inputKind); len(refused) > 0 {
		fmt.Fprintln(os.Stderr, "verdifax-verify:", refusedFlagsMessage(refused, inputKind))
		os.Exit(2)
	}
	// A refused or halted run's receipt document (v0.13.0).
	if inputKind == inputReceipt {
		if *tamperTest {
			os.Exit(runTamperTestOutput(os.Stdout, data, judgeReceiptForTamper, *recomputeHashes, *jsonOutput))
		}
		doc, docErr := artifacts.DecodeReceiptStrict(data)
		if errors.Is(docErr, artifacts.ErrNotStrictJSON) {
			if malformed := malformedJSON(data); malformed != nil {
				docErr = malformed
			}
			reportAmbiguousJSON(docErr, "receipt", *jsonOutput)
			os.Exit(1)
		}
		if docErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify: invalid receipt JSON:", docErr)
			os.Exit(2)
		}
		rr := verifyReceiptDocumentWith(doc, receiptOptions{selfHosted: *selfHosted})
		if *o.signerKeyFile != "" {
			key, readErr := os.ReadFile(*o.signerKeyFile)
			if readErr != nil {
				fmt.Fprintln(os.Stderr, "verdifax-verify: read --signer-key:", readErr)
				os.Exit(2)
			}
			applyReceiptSignerKey(rr, strings.TrimSpace(string(key)))
		}
		if *o.requestFile != "" {
			signed, readErr := os.ReadFile(*o.requestFile)
			if readErr != nil {
				fmt.Fprintln(os.Stderr, "verdifax-verify: read --request:", readErr)
				os.Exit(2)
			}
			applyRequestFile(&rr.RequestSignature, signed)
			if !rr.RequestSignature.RequestMatched {
				rr.VerdictTier, rr.AllPassed, rr.Reason = "FAILED", false, rr.RequestSignature.Reason
			}
		}
		if *policyFile != "" {
			policyDoc, readErr := os.ReadFile(*policyFile)
			if readErr != nil {
				fmt.Fprintln(os.Stderr, "verdifax-verify: read --policy:", readErr)
				os.Exit(2)
			}
			applyReceiptPolicyDocument(rr, policyDoc)
		}
		if *o.policyHistory != "" {
			rr.PolicyHistory = loadPolicyHistory(*o.policyHistory, rr.PolicyGate.ActivationHash)
			applyGapRuleInForce(rr, rr.PolicyHistory)
			if !rr.PolicyHistory.OK {
				rr.VerdictTier, rr.AllPassed, rr.Reason = "FAILED", false, rr.PolicyHistory.Reason
			}
		}
		applyReceiptAccountFlags(rr, *o.accountPolicy, *o.accountHistory)
		rr.AIReview = applyAIReviewTrace(rr.AIReview, *o.aivpTrace)
		if *o.accountPolicy != "" {
			rr.AIReview = applyAIReviewMode(rr.AIReview, readAccountPolicy(*o.accountPolicy), rr.AccountPolicyGate)
		}
		if aiReviewFailed(rr.AIReview) {
			rr.VerdictTier, rr.AllPassed, rr.Reason = "FAILED", false, rr.AIReview.Reason
		}
		applyReceiptSignOffFlags(rr, doc, *o.signOff, *o.approverKey, *o.signOffHistory)
		if *o.copyStatement != "" {
			rr.CopyStatement = checkCopyStatement(*o.copyStatement, *o.copyAnchor, *o.copyToken, data, readCopySignOff(*o.copySignOff, false), copyStatementKeys)
			if !rr.CopyStatement.OK {
				rr.VerdictTier, rr.AllPassed, rr.Reason = "FAILED", false, rr.CopyStatement.Reason
			}
		}
		applyReviewRequiredHalt(rr)
		applyReviewSetupHalt(rr)
		if *jsonOutput {
			emitReceiptJSON(rr)
		} else {
			printReceiptReport(rr)
		}
		if receiptExitShouldFail(rr, *allowUnanchored) {
			os.Exit(1)
		}
		return
	}
	bundle, err := decodeBundle(data)
	if errors.Is(err, artifacts.ErrNotStrictJSON) {
		// An ambiguous bundle is a failed verification, not unreadable
		// input: other readers would see different values than this
		// tool checks. Report it as FAILED, exit 1, like any forgery.
		// JSON that is not well-formed fails the same way, and says so.
		if malformed := malformedJSON(data); malformed != nil {
			err = malformed
		}
		reportAmbiguousJSON(err, "bundle", *jsonOutput)
		os.Exit(1)
	}
	if err != nil {
		fmt.Fprintln(os.Stderr, "verdifax-verify:", err)
		os.Exit(2)
	}

	if *tamperTest {
		os.Exit(runTamperTestOutput(os.Stdout, data, judgeForTamper, *recomputeHashes, *jsonOutput))
	}
	report := verify(bundle)
	report.UncoveredFields = uncoveredFields(data, report)
	if *policyFile != "" {
		doc, readErr := os.ReadFile(*policyFile)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify: read --policy:", readErr)
			os.Exit(2)
		}
		applyPolicyDocument(report, doc)
	}
	if *o.policyHistory != "" {
		report.PolicyHistory = loadPolicyHistory(*o.policyHistory, report.PolicyGate.ActivationHash)
		if !report.PolicyHistory.OK {
			report.AllPassed = false
			report.VerdictTier = "FAILED"
			report.RecordCoverage = "failed"
		}
	}
	applyAccountFlags(report, *o.accountPolicy, *o.accountHistory)
	report.AIReview = applyAIReviewTrace(report.AIReview, *o.aivpTrace)
	if *o.accountPolicy != "" {
		report.AIReview = applyAIReviewMode(report.AIReview, readAccountPolicy(*o.accountPolicy), report.AccountPolicyGate)
	}
	if aiReviewFailed(report.AIReview) {
		report.AllPassed, report.VerdictTier, report.RecordCoverage = false, "FAILED", "failed"
	}
	applySignOffFlags(report, bundle, *o.signOff, *o.approverKey, *o.signOffHistory)
	if *o.signerKeyFile != "" {
		key, readErr := os.ReadFile(*o.signerKeyFile)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify: read --signer-key:", readErr)
			os.Exit(2)
		}
		applySignerKey(report, strings.TrimSpace(string(key)))
	}
	if *o.requestFile != "" {
		signed, readErr := os.ReadFile(*o.requestFile)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify: read --request:", readErr)
			os.Exit(2)
		}
		applyRequestFile(&report.RequestSignature, signed)
		if !report.RequestSignature.RequestMatched {
			failRecord(report)
		}
	}

	if *o.copyStatement != "" {
		report.CopyStatement = checkCopyStatement(*o.copyStatement, *o.copyAnchor, *o.copyToken, data, readCopySignOff(*o.copySignOff, *o.strictSignOff), copyStatementKeys)
		if !report.CopyStatement.OK {
			report.AllPassed, report.VerdictTier, report.RecordCoverage = false, "FAILED", "failed"
		}
	}

	passedBeforeSignOff := report.AllPassed
	notShown := finishSignOffNotShown(report, *o.strictSignOff)
	code := recordExitCode(report, notShown, *strictMode, *allowUnanchored, *allowPartial)
	report.strictScaffoldExit = notShown && code == 1

	// --show-evidence-summary short-circuits the normal output paths so
	// CPTOs / reviewers / CI scripts can get a one-glance read on the
	// bundle's maturity posture without parsing the full hash-by-hash
	// report. Exit code semantics still apply (non-zero on failed
	// verification, or on --strict + scaffold) so the flag composes
	// naturally with CI pipelines that already gate on verdifax-verify,
	// and the summary's verdict line says what the exit code says.
	if *showEvidence {
		summary := buildEvidenceSummary(bundle, report, *strictMode)
		settleEvidenceSummary(&summary, report, code, passedBeforeSignOff, *allowUnanchored, *allowPartial)
		if *jsonOutput {
			_ = json.NewEncoder(os.Stdout).Encode(summary)
		} else {
			printEvidenceSummary(summary)
		}
		os.Exit(code)
	}

	if *jsonOutput {
		_ = json.NewEncoder(os.Stdout).Encode(report)
	} else {
		printHumanReport(bundle, report)
	}
	os.Exit(code)
}

// recordExitCode is the exit code of a record's check, in the order the
// rules apply: a required sign-off not shown exits 4 (1 under --strict with
// scaffold flags), then any failure or an unanchored record without
// --allow-unanchored exits 1, then partial coverage without --allow-partial
// exits 3.
func recordExitCode(r *Report, notShown, strict, allowUnanchored, allowPartial bool) int {
	switch {
	case notShown && strict && r.HasScaffold:
		return 1
	case notShown:
		return exitSignOffNotShown
	case exitShouldFail(r, strict, allowUnanchored):
		return 1
	case partialCoverageExit(r, allowPartial):
		return exitPartialCoverage
	}
	return 0
}

// exitPartialCoverage is the exit code of a record that passes every
// check but whose public-log anchor binds only part of it (v0.16.0).
// Until v0.15.3 such a record exited 0, so a script gating on exit
// status accepted a record whose decision, approvals and effects had
// been rewritten together with their hashes. It is distinct from 1
// (a check failed) and 2 (unreadable input).
const exitPartialCoverage = 3

// exitSignOffNotShown is the exit code of a completely anchored record that
// passes every check, whose rule requires a person's sign-off when none was
// given.
const exitSignOffNotShown = 4

// finishSignOffNotShown settles the verdict of a record whose required
// sign-off was not shown, once every other check has run. It reports whether
// the run exits exitSignOffNotShown: only when every other check passed and
// the complete record is anchored, and --strict-signoff was not given; in
// every other case the record is FAILED.
func finishSignOffNotShown(r *Report, strict bool) bool {
	if !r.SignOffNotShown {
		return false
	}
	if strict || !r.AllPassed || !completeRecordAnchored(r) {
		r.AllPassed, r.VerdictTier, r.RecordCoverage = false, "FAILED", "failed"
		return false
	}
	r.AllPassed, r.VerdictTier = false, "ANCHORED_SIGNOFF_NOT_SHOWN"
	return true
}

// partialCoverageExit reports whether a record that did not fail must
// still exit exitPartialCoverage: it passed and is anchored, but the
// anchor does not cover the complete record, and --allow-partial was
// not given.
func partialCoverageExit(r *Report, allowPartial bool) bool {
	return r.AllPassed && r.Anchored && !completeRecordAnchored(r) && !allowPartial
}

// exitShouldFail is the single exit-code policy (v0.8.1). Unanchored
// bundles fail without --allow-unanchored: production never seals in
// mock mode, so an unanchored bundle in the wild is either a dev
// artifact (pass the flag) or a stripped anchor (the point).
func exitShouldFail(r *Report, strict, allowUnanchored bool) bool {
	if !r.AllPassed {
		return true
	}
	if strict && r.HasScaffold {
		return true
	}
	if !r.Anchored && !allowUnanchored {
		return true
	}
	return false
}

// EvidenceSummary is the structured one-glance view emitted by
// --show-evidence-summary. Designed to read well as both a 10-line
// human report and as a tiny JSON blob for CI scripts.
type EvidenceSummary struct {
	BundleSchema   string   `json:"bundle_schema"`
	ManifestHash   string   `json:"manifest_hash"`
	RunStatus      string   `json:"run_status"`
	TotalArtifacts int      `json:"total_artifacts"`
	RealArtifacts  int      `json:"real_artifacts"`
	ScaffoldCount  int      `json:"scaffold_count"`
	ScaffoldList   []string `json:"scaffold_list,omitempty"`
	RekorAnchored  bool     `json:"rekor_anchored"`
	RekorLogIndex  int64    `json:"rekor_log_index,omitempty"`
	// RekorLogEntryID is the global index search.sigstore.dev resolves;
	// RekorLogIndex is the shard-local position the inclusion proof uses.
	RekorLogEntryID string `json:"rekor_log_entry_id,omitempty"`
	RekorVerified   string `json:"rekor_verified"` // "verified" | "failed" | "not_verifiable" | "not_anchored"

	// LeafBound answers the question rekor_verified does NOT answer:
	// whether the anchored entry belongs to this run. "bound" | "foreign"
	// | "not_checked".
	//
	// Both are needed and neither substitutes for the other. An entry can
	// be genuinely in Rekor's tree and belong to somebody else, so a
	// consumer reading only rekor_verified=verified would conclude more
	// than the evidence supports. This field was absent from the summary
	// in both the public and the private verifier, which meant the
	// strongest check either tool performs was invisible to any tooling
	// reading the machine output.
	LeafBound string `json:"leaf_bound"`
	// RecordAnchor is the complete-record anchor state (v0.10.0):
	// "complete" when the second public-log entry verifies over this
	// record, "failed" when present but not holding, "not_public" when
	// present on a non-public backend, "absent" otherwise (descriptive
	// sections bundle-sealed, not anchored).
	RecordAnchor   string `json:"record_anchor"`
	RecordCoverage string `json:"record_coverage"`
	// RecordAnchorRequirement is "satisfied", "failed" or "not_sealed"
	// (v0.11.0): whether the record's anchored values require a
	// complete-record anchor and whether it holds.
	RecordAnchorRequirement string `json:"record_anchor_requirement"`
	PoteHashVersion         string `json:"pote_hash_version"`
	// FormalVerification summarizes the bundle's formal-verification
	// binding: "bound" with repo and commit when the record is present
	// and belongs to this run, or "absent (no claim)" for bundles
	// produced before the section shipped. Model-level scope is
	// carried verbatim in the bundle's formal_verification.scope.
	FormalVerification string `json:"formal_verification"`
	// HardwareAttest summarizes the L8 hardware-attestation state:
	// "sev_snp re-verified · <measurement12> · pinned AMD Milan root"
	// when this tool independently re-checked the embedded quote,
	// "sev_snp claimed but FAILED re-verification" when the claim did
	// not hold, or "policy scaffold (honest disclosure)" otherwise.
	HardwareAttest   string `json:"hardware_attestation"`
	HashesAllMatch   bool   `json:"hashes_all_match"`
	StrictModeWanted bool   `json:"strict_mode_wanted"`
	StrictModeGate   string `json:"strict_mode_gate"` // "pass" | "fail"
	// ExitCode is the exit code of this run, and Verdict the verdict line
	// that explains it, so the summary never reads pass beside a failing
	// exit code or calls a sign-off not shown a cryptographic mismatch.
	ExitCode int    `json:"exit_code"`
	Verdict  string `json:"verdict,omitempty"`
}

// settleEvidenceSummary fills in what the run's exit code decides. A record
// whose only shortfall is a required sign-off not shown has every hash
// matching; its verdict says so, never a cryptographic mismatch.
func settleEvidenceSummary(s *EvidenceSummary, r *Report, code int, passedBeforeSignOff, allowUnanchored, allowPartial bool) {
	s.ExitCode = code
	signOffOnly := r.SignOffNotShown && passedBeforeSignOff
	if signOffOnly {
		s.HashesAllMatch = true
	}
	checksPassed := r.AllPassed || signOffOnly
	switch {
	case code == 0 && !r.Anchored && allowUnanchored:
		s.Verdict = "pass (every check passed; the record is not anchored on the public log, accepted by --allow-unanchored)"
	case code == 0 && r.RecordCoverage != "complete_record_anchored" && allowPartial:
		s.Verdict = "pass (every check passed; the anchor covers only part of the record, accepted by --allow-partial)"
	case code == 0:
		s.Verdict = "pass (all cryptographic checks verified)"
	case code == exitPartialCoverage:
		s.Verdict = "pass (every check passed, but the anchor covers only part of the record; exit 3 without --allow-partial)"
	case code == exitSignOffNotShown:
		s.Verdict = "sign-off not shown (every check passed and the complete record is anchored, but its rule requires a person's sign-off and no sign-offs were given; exit 4, or 1 with --strict-signoff)"
	case s.StrictModeWanted && r.HasScaffold && checksPassed:
		s.Verdict = "fail (--strict requested; cryptography passed, scaffold flags trip the strict gate by design)"
	case signOffOnly:
		s.Verdict = "fail (every other check passed, but its rule requires a person's sign-off and no sign-offs were given)"
	case r.AllPassed && !r.Anchored:
		s.Verdict = "fail (every check passed, but the record is not anchored on the public log; exit 1 without --allow-unanchored)"
	default:
		s.Verdict = "fail (a check failed; the bundle did not verify)"
	}
}

func buildEvidenceSummary(b *artifacts.AuditBundle, r *Report, strictWanted bool) EvidenceSummary {
	s := EvidenceSummary{
		BundleSchema:     b.Kind,
		ManifestHash:     b.ManifestHash,
		TotalArtifacts:   len(r.Artifacts),
		ScaffoldCount:    len(r.ScaffoldList),
		ScaffoldList:     append([]string(nil), r.ScaffoldList...),
		RekorAnchored:    r.RekorAnchor.Performed,
		HashesAllMatch:   r.AllPassed,
		StrictModeWanted: strictWanted,
	}
	s.RealArtifacts = s.TotalArtifacts - s.ScaffoldCount
	if b.Status != "" {
		s.RunStatus = b.Status
	}
	switch {
	case r.RekorAnchor.Performed && r.RekorAnchor.Match:
		s.RekorVerified = "verified"
		s.RekorLogIndex = b.RekorAnchor.LogIndex
		s.RekorLogEntryID = b.RekorAnchor.LogEntryID
	case r.RekorAnchor.Performed && !r.RekorAnchor.Match:
		s.RekorVerified = "failed"
		s.RekorLogIndex = b.RekorAnchor.LogIndex
		s.RekorLogEntryID = b.RekorAnchor.LogEntryID
	case r.RekorAnchor.Unverifiable:
		s.RekorVerified = "not_verifiable"
		s.RekorLogIndex = b.RekorAnchor.LogIndex
		s.RekorLogEntryID = b.RekorAnchor.LogEntryID
	default:
		s.RekorVerified = "not_anchored"
	}
	switch {
	case r.LeafBinding.Performed && r.LeafBinding.Match:
		s.LeafBound = "bound"
	case r.LeafBinding.Performed && !r.LeafBinding.Match:
		s.LeafBound = "foreign"
	default:
		s.LeafBound = "not_checked"
	}
	switch c := r.BundleAnchor; {
	case !c.Present:
		s.RecordAnchor = "absent"
	case !c.Match:
		s.RecordAnchor = "failed"
	case !c.Performed:
		s.RecordAnchor = "not_public"
	default:
		s.RecordAnchor = "complete"
	}
	s.RecordCoverage = r.RecordCoverage
	switch c := r.CompleteRecordRequirement; {
	case c.Sealed && c.Satisfied:
		s.RecordAnchorRequirement = "satisfied"
	case c.Sealed:
		s.RecordAnchorRequirement = "failed"
	default:
		s.RecordAnchorRequirement = "not_sealed"
	}
	switch b.PoteProof.Kind {
	case "verdifax.artifact.pote.v2":
		s.PoteHashVersion = "v2 (binds Rekor temporal claim)"
	case "verdifax.artifact.pote.v1", "":
		s.PoteHashVersion = "v1 (legacy / mock)"
	default:
		s.PoteHashVersion = b.PoteProof.Kind
	}
	if b.FormalVerification.Kind != "" {
		commit := b.FormalVerification.CommitSHA
		if len(commit) > 12 {
			commit = commit[:12]
		}
		s.FormalVerification = fmt.Sprintf("bound · %s @ %s · model-level (see formal_verification.scope)",
			b.FormalVerification.Repo, commit)
	} else {
		s.FormalVerification = "absent (no claim)"
	}
	switch {
	case b.HardwareAttestation.AttestationMode == "sev_snp":
		s.HardwareAttest = "sev_snp claimed but FAILED re-verification"
		for _, c := range r.Categories {
			if c.Name == "hardware_attestation_sevsnp_quote" && c.Match {
				meas := b.HardwareAttestation.EnclaveMeasurement
				if len(meas) > 12 {
					meas = meas[:12]
				}
				s.HardwareAttest = "sev_snp re-verified · measurement " + meas + "… · pinned AMD Milan root"
				if statement := strings.TrimPrefix(c.Computed, "verified; "); statement != c.Computed {
					s.HardwareAttest += " · " + statement
				}
			}
		}
	case b.HardwareAttestation.Kind != "":
		s.HardwareAttest = "policy scaffold (honest disclosure)"
	default:
		s.HardwareAttest = "absent (no claim)"
	}
	if !r.AllPassed || (strictWanted && r.HasScaffold) {
		s.StrictModeGate = "fail"
	} else {
		s.StrictModeGate = "pass"
	}
	return s
}

func printEvidenceSummary(s EvidenceSummary) {
	fmt.Println("EVIDENCE MATURITY SUMMARY")
	fmt.Printf("  Bundle schema:    %s\n", s.BundleSchema)
	fmt.Printf("  Manifest hash:    %s\n", s.ManifestHash)
	if s.RunStatus != "" {
		fmt.Printf("  Run status:       %s\n", s.RunStatus)
	}
	fmt.Printf("  Artifacts:        %d total · %d real · %d scaffold\n",
		s.TotalArtifacts, s.RealArtifacts, s.ScaffoldCount)
	if s.ScaffoldCount > 0 {
		fmt.Printf("  Scaffolded:       %s\n", strings.Join(s.ScaffoldList, ", "))
	}
	switch s.RekorVerified {
	case "verified":
		fmt.Printf("  Rekor anchor:     verified · %s\n", rekorIndexText(s))
	case "failed":
		fmt.Printf("  Rekor anchor:     FAILED · %s\n", rekorIndexText(s))
	case "not_verifiable":
		fmt.Printf("  Rekor anchor:     NOT VERIFIABLE · no entry_body binds the leaf to the proof\n")
	default:
		fmt.Printf("  Rekor anchor:     not anchored (mock-ledger run)\n")
	}
	// Printed on its own line rather than folded into the anchor line,
	// because a reader skimming for one tick must not be able to take
	// "anchor verified" as also meaning "anchor is mine".
	switch s.LeafBound {
	case "bound":
		fmt.Printf("  Anchored leaf:    is this run's\n")
	case "foreign":
		fmt.Printf("  Anchored leaf:    NOT this run's\n")
	default:
		fmt.Printf("  Anchored leaf:    not checked (no public-log claim)\n")
	}
	switch s.RecordAnchor {
	case "complete":
		fmt.Printf("  Record anchor:    complete record anchored (second entry)\n")
	case "failed":
		fmt.Printf("  Record anchor:    FAILED · record changed after anchoring or entry invalid\n")
	case "not_public":
		fmt.Printf("  Record anchor:    present, not on a public log\n")
	default:
		fmt.Printf("  Record anchor:    absent · descriptive sections bundle-sealed, not anchored\n")
	}
	switch s.RecordAnchorRequirement {
	case "satisfied":
		fmt.Printf("  Anchor required:  sealed (leaf v6) and satisfied\n")
	case "failed":
		fmt.Printf("  Anchor required:  FAILED · sealed (leaf v6), record anchor missing or invalid\n")
	default:
		fmt.Printf("  Anchor required:  not sealed (pre-v6 record; deletion not detectable)\n")
	}
	fmt.Printf("  PoTE hash:        %s\n", s.PoteHashVersion)
	fmt.Printf("  Formal verify:    %s\n", s.FormalVerification)
	fmt.Printf("  Hardware attest:  %s\n", s.HardwareAttest)
	// Verdict line carries an explicit reason so a reader who is not
	// familiar with the verifier's gating semantics does not mistake a
	// scaffold-driven strict failure for a cryptographic failure.
	//
	// Three outcomes:
	//   1. pass: every hash recomputed and matched, and either no
	//      scaffolds were present or --strict was not requested.
	//   2. fail (strict + scaffold): every hash matched, but --strict
	//      was set and the bundle carries at least one scaffold flag.
	//      This is by-design CI-gating behavior, not a cryptographic
	//      failure. The bundle is still cryptographically valid.
	//   3. fail (hash mismatch): a recomputed hash did not match the
	//      stored value. This IS a cryptographic failure.
	if s.Verdict != "" {
		fmt.Printf("  Verdict:          %s\n", s.Verdict)
		return
	}
	gate := s.StrictModeGate
	switch {
	case s.StrictModeGate == "pass" && s.RecordCoverage != "complete_record_anchored":
		gate = gate + " (every check passed, but the anchor covers only part of the record; exit 3 without --allow-partial)"
	case s.StrictModeGate == "pass":
		gate = gate + " (all cryptographic checks verified)"
	case s.StrictModeWanted && s.HashesAllMatch:
		gate = gate + " (--strict requested; cryptography passed, scaffold flags trip the strict gate by design)"
	case !s.HashesAllMatch:
		gate = gate + " (cryptographic mismatch detected; bundle did not verify)"
	default:
		// Fallback: should not normally land here, but cover it.
		if s.StrictModeWanted {
			gate = gate + " (--strict requested)"
		} else {
			gate = gate + " (--strict not requested; scaffolds tolerated)"
		}
	}
	fmt.Printf("  Verdict:          %s\n", gate)
}

// readInput returns the raw bytes of the file, URL or stdin argument.
func readInput() ([]byte, error) {
	if flag.NArg() > 0 {
		arg := flag.Arg(0)
		if isHTTPURL(arg) {
			return fetchBundleHTTP(arg)
		}
		data, readErr := os.ReadFile(arg)
		if readErr != nil {
			return nil, fmt.Errorf("read failed: %w", readErr)
		}
		if len(bytes.TrimSpace(data)) == 0 {
			return nil, fmt.Errorf("%s is empty, so there is no bundle or receipt to check", arg)
		}
		return data, nil
	}
	data, readErr := piped.data, piped.err
	if !piped.read {
		data, readErr = io.ReadAll(os.Stdin)
	}
	if readErr != nil {
		return nil, fmt.Errorf("stdin read failed: %w", readErr)
	}
	if len(bytes.TrimSpace(data)) == 0 {
		return nil, fmt.Errorf("no bundle provided (pass a file path, an https:// URL, or pipe to stdin; --help for usage)")
	}
	return data, nil
}

// isReceiptDocument reports whether the input's top level names a
// receipt the way the Verdifax API serves one. Keys are compared
// exactly, and only the first JSON value is read, so data after it is
// refused by the strict decoder of the right kind rather than routing
// the input elsewhere; the strict decoder then judges the whole document.
// The kinds of input the verifier reads, and which flags apply to each.
// A flag listed for one kind is refused with exit 2 on the other, never
// ignored (round 45: --policy, --strict, --allow-partial,
// --show-evidence-summary and --tamper-test were ignored on a receipt,
// and --self-hosted-receipt on a bundle). Every flag the binary defines
// must appear here (TestEveryFlagNamesItsInputKinds).
const (
	inputBundle  = "an audit bundle"
	inputReceipt = "a receipt document"
	inputBoth    = "both"
)

var flagInputKinds = map[string]string{
	"json": inputBoth, "version": inputBoth, "log-keys": inputBoth, "allow-unanchored": inputBoth,
	"tamper-test": inputBoth, "recompute-hashes": inputBoth,
	"strict": inputBundle, "allow-partial": inputBundle, "policy": inputBoth, "policy-history": inputBoth, "account-policy": inputBoth, "aivp-trace": inputBoth, "aivp-traces": inputBoth, "account-policy-history": inputBoth, "signoff": inputBoth, "approver-key": inputBoth, "signoff-history": inputBoth, "strict-signoff": inputBundle, "strict-hardware": inputBundle, "copy-statement": inputBoth, "copy-token": inputBoth, "copy-signoff": inputBoth, "copy-anchor": inputBoth, "keys": inputBoth, "signals": inputBoth, "signals-after": inputBoth, "owner-request-key": inputBoth, "signals-policy": inputBoth, "signoff-head-max-age": inputBoth, "feed-head-max-age": inputBoth,
	"response-times": inputBoth, "target": inputBoth, "from": inputBoth, "to": inputBoth, "summary": inputBoth, "summary-head": inputBoth, "signer-key": inputBoth, "request": inputBoth, "job": inputBoth, "show-evidence-summary": inputBundle,
	"self-hosted-receipt": inputReceipt,
}

// flagsRefusedFor returns the flags set on the command line that do not
// apply to the input kind, sorted. A flag this table does not know is
// refused too, so a new flag cannot ship unclassified.
// runJobMode checks a folder of one job's records.
func runJobMode(o options, asJSON, allowPartial, allowUnanchored, selfHosted bool) int {
	allowed := map[string]bool{"job": true, "json": true, "allow-partial": true, "allow-unanchored": true,
		"self-hosted-receipt": true, "signer-key": true, "aivp-traces": true, "signoff-history": true, "signoff-head-max-age": true}
	var refused bool
	flag.Visit(func(f *flag.Flag) { refused = refused || !allowed[f.Name] })
	if refused || flag.NArg() > 0 {
		fmt.Fprintln(os.Stderr, "verdifax-verify:", errJobFlags)
		return 2
	}
	opts := jobOptions{allowUnanchored: allowUnanchored, selfHosted: selfHosted, traceDir: *o.aivpTraces, tombstoneV2Since: runDeletionV2Since}
	if flagSet("signoff-head-max-age") && *o.signOffHistory == "" {
		fmt.Fprintln(os.Stderr, "verdifax-verify: --signoff-head-max-age applies only with --signoff-history")
		return 2
	}
	if *o.signOffHistory != "" {
		limit, limitErr := parseHeadMaxAge("signoff-head-max-age", *o.signOffHeadMaxAge)
		if limitErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify:", limitErr)
			return 2
		}
		signOffHeadMaxAge = limit
		history := checkSignOffHistory(readFlagFile("signoff-history", *o.signOffHistory))
		opts.signOffHistory = &history
	}
	if *o.signerKeyFile != "" {
		key, readErr := os.ReadFile(*o.signerKeyFile)
		if readErr != nil {
			fmt.Fprintln(os.Stderr, "verdifax-verify: read --signer-key:", readErr)
			return 2
		}
		opts.signerKey = strings.TrimSpace(string(key))
	}
	return runJobCheck(*o.jobFolder, opts, asJSON, allowPartial)
}

// signalsModeFlags are the flags --signals takes: its own, the report modes
// it runs (--response-times and --summary) and theirs, --json and
// --allow-partial.
var signalsModeFlags = []string{"signals", "signals-after", "owner-request-key", "signals-policy", "feed-head-max-age",
	"response-times", "target", "from", "to", "summary", "summary-head", "json", "allow-partial"}

// flagsOutside returns the flags given on the command line that are not in
// allowed, sorted, each with its dashes.
func flagsOutside(allowed ...string) []string {
	ok := map[string]bool{}
	for _, name := range allowed {
		ok[name] = true
	}
	var refused []string
	flag.Visit(func(f *flag.Flag) {
		if !ok[f.Name] {
			refused = append(refused, "--"+f.Name)
		}
	})
	sort.Strings(refused)
	return refused
}

// doVerb is "does" for one flag and "do" for several.
func doVerb(flags []string) string {
	if len(flags) == 1 {
		return "does"
	}
	return "do"
}

// The record piped on stdin, read at most once: a history flag runs alone
// only when no record is given, and a record piped in is given.
var piped struct {
	checked, read bool
	data          []byte
	err           error
}

// pipedRecord reads standard input when it is a pipe or a file, never a
// terminal, and returns what it holds; readInput then uses the same bytes.
func pipedRecord() []byte {
	if !piped.checked {
		piped.checked = true
		if info, statErr := os.Stdin.Stat(); statErr == nil && info.Mode()&os.ModeCharDevice == 0 {
			piped.read = true
			piped.data, piped.err = io.ReadAll(os.Stdin)
		}
	}
	return piped.data
}

// recordGiven reports a record given as a path or piped on stdin.
func recordGiven() bool {
	return flag.NArg() > 0 || len(bytes.TrimSpace(pipedRecord())) > 0
}

// flagSet reports a flag given on the command line.
func flagSet(name string) bool {
	set := false
	flag.Visit(func(f *flag.Flag) { set = set || f.Name == name })
	return set
}

func flagsRefusedFor(kind string) []string {
	var refused []string
	flag.Visit(func(f *flag.Flag) {
		if applies, known := flagInputKinds[f.Name]; !known || (applies != inputBoth && applies != kind) {
			refused = append(refused, "--"+f.Name)
		}
	})
	sort.Strings(refused)
	return refused
}

func refusedFlagsMessage(refused []string, kind string) string {
	other := inputReceipt
	if kind == inputReceipt {
		other = inputBundle
	}
	verb := "applies"
	if len(refused) > 1 {
		verb = "apply"
	}
	return fmt.Sprintf("%s %s only to %s; this input is %s", strings.Join(refused, " and "), verb, other, kind)
}

func isReceiptDocument(data []byte) bool {
	var top map[string]json.RawMessage
	if json.NewDecoder(bytes.NewReader(data)).Decode(&top) != nil {
		return false
	}
	if _, isBundle := top["manifest_hash"]; isBundle {
		return false
	}
	for _, kind := range artifacts.ReceiptKinds {
		if _, ok := top[kind]; ok {
			return true
		}
	}
	return false
}

func decodeBundle(data []byte) (*artifacts.AuditBundle, error) {
	// Strict decoding (v0.12.1): a key that is ambiguous across JSON
	// readers, or not modeled here, is refused before any hash is
	// computed, so the record this tool verifies is the record every
	// other reader sees (round eight of the external review).
	b, decodeErr := artifacts.DecodeBundleStrict(data)
	if decodeErr != nil {
		return nil, fmt.Errorf("invalid bundle JSON: %w", decodeErr)
	}
	if b.Kind == "" || b.ManifestHash == "" {
		return nil, fmt.Errorf("not a Verdifax audit bundle or receipt document (missing kind or manifest_hash)")
	}
	return b, nil
}

// hardwareRequirementSince and programRequirementSince are the cutovers of
// the two requirements an execution record discloses (round 69, N59), in
// Unix seconds: from each on, the Verdifax API seals that requirement into
// the execution record of every run. A record its log-signing key (key 3)
// logged at or after a cutover, by the public-log time of the run's entry,
// that carries no such field fails: read as "built before the field
// existed", as an earlier record is, it would let a record sealed without
// the requirement it ran under pass for an older one. A record another key
// logged, or one on no public log, came from another deployment and is not
// held to them. 0 means no cutover, which turns the check off. Each is ten
// minutes or more after the deploy of the release that first sealed its
// field finished (2026-12-17T22:11:19Z and 2026-12-21T01:18:58Z), which
// covers the 600 seconds an earlier server had to log a record it sealed,
// and each is checked against every record production stores.
const (
	hardwareRequirementSince int64 = 1797546600 // 2026-12-17T22:30:00Z
	programRequirementSince  int64 = 1797816600 // 2026-12-21T01:30:00Z
)

// recordOptions are the cutovers a record is held to and the log-signing key
// whose entries they apply to. verify gives the ones this build pins; a test
// gives its own.
type recordOptions struct {
	// hardwareRequirementSince and programRequirementSince are the
	// cutovers after which a record the hosted key logged must carry each
	// requirement (Unix seconds, 0 for none).
	hardwareRequirementSince int64
	programRequirementSince  int64
	// hostedLogKey is the fingerprint of the log-signing key of the
	// Verdifax API, whose records the cutovers apply to.
	hostedLogKey string
}

// verify checks one record as the Verdifax API or another deployment sealed
// it, under the cutovers this build pins.
func verify(b *artifacts.AuditBundle) *Report {
	return verifyWith(b, recordOptions{hardwareRequirementSince: hardwareRequirementSince,
		programRequirementSince: programRequirementSince, hostedLogKey: verdifaxLogSigningKey3Fingerprint})
}

// verifyWith checks one record under opts.
func verifyWith(b *artifacts.AuditBundle, opts recordOptions) *Report {
	r := &Report{
		Tool:         "verdifax-verify",
		ToolVersion:  toolVersion(),
		BundleSchema: b.Kind,
	}

	// Pipeline artifacts
	r.Artifacts = []HashCheck{
		mk("payload", b.Payload.Hash, artifacts.RecomputePayloadHash(b.Payload), false),
		mk("envelope", b.Envelope.Hash, artifacts.RecomputeEnvelopeHash(b.Envelope), false),
		mk("transport", b.Transport.Hash, artifacts.RecomputeTransportHash(b.Transport), false),
		mk("epa", b.EPA.Hash, artifacts.RecomputeEPAHash(b.EPA), false),
		mk("efa", b.EFA.Hash, artifacts.RecomputeEFAHash(b.EFA), false),
		mk("aer", b.AER.Hash, artifacts.RecomputeAERHash(b.AER), false),
		mk("transcript", b.Transcript.Hash, artifacts.RecomputeTranscriptHash(b.Transcript), b.Transcript.Scaffold.IsScaffold),
		mk("hardware_attestation", b.HardwareAttestation.Hash, artifacts.RecomputeHardwareAttestationHash(b.HardwareAttestation), b.HardwareAttestation.Scaffold.IsScaffold),
		mk("leakage_bundle", b.LeakageBundle.Hash, artifacts.RecomputeLeakageBundleHash(b.LeakageBundle), b.LeakageBundle.Scaffold.IsScaffold),
		mk("zksp_binding", b.ZkspBinding.Hash, artifacts.RecomputeZkspBindingHash(b.ZkspBinding), b.ZkspBinding.Scaffold.IsScaffold),
		mk("migration_token", b.MigrationToken.Hash, artifacts.RecomputeMigrationTokenHash(b.MigrationToken), false),
		mk("replay_fingerprint", b.ReplayFingerprint.Hash, artifacts.RecomputeReplayFingerprintHash(b.ReplayFingerprint), false),
		mk("pote_proof", b.PoteProof.Hash, artifacts.RecomputePoteProofHash(b.PoteProof), b.PoteProof.Scaffold.IsScaffold),
		mk("final_vfa", b.FinalVFA.Hash, artifacts.RecomputeFinalVFAHash(b.FinalVFA), false),
	}

	// Categories
	r.Categories = []HashCheck{
		mk("request_substance", b.RequestSubstance.Hash, artifacts.RecomputeRequestSubstanceHash(b.RequestSubstance), false),
		mk("authorization_chain", b.AuthorizationChain.Hash, artifacts.RecomputeAuthorizationChainHash(b.AuthorizationChain), false),
		mk("regulatory_scaffolding", b.RegulatoryScaffolding.Hash, artifacts.RecomputeRegulatoryScaffoldingHash(b.RegulatoryScaffolding), false),
		mk("causal_graph", b.CausalGraph.Hash, artifacts.RecomputeCausalGraphHash(b.CausalGraph), false),
		mk("system_provenance", b.SystemProvenance.Hash, artifacts.RecomputeSystemProvenanceHash(b.SystemProvenance), false),
	}
	// Category 6 is inside bundle_hash but went unrecomputed until
	// v0.10.0, so its stored hash vouched for content no check read. A
	// record sealed before category 6 existed has no section and an
	// earlier bundle hash recipe (v0.30.0).
	if sealedBeforeReproducibilityContext(b) {
		r.BundleHash = mk("bundle", b.BundleHash, artifacts.RecomputeBundleHashWithoutReproducibilityContext(b), false)
		r.BundleHashRecipe = bundleRecipeBeforeReproducibility
	} else {
		r.Categories = append(r.Categories,
			mk("reproducibility_context", b.ReproducibilityContext.Hash, artifacts.RecomputeReproducibilityContextHash(b.ReproducibilityContext), false))
		r.BundleHash = mk("bundle", b.BundleHash, artifacts.RecomputeBundleHash(b), false)
	}
	r.BundleHashOK = r.BundleHash.Match

	// Seal references, every artifact's seal must point to the bundle's
	// manifest_hash. A mismatch indicates the artifact was lifted from
	// another bundle, or the bundle's manifest_hash was edited after seal.
	type sealed struct {
		field string
		seal  artifacts.SealReference
	}
	allSeals := []sealed{
		{"envelope", b.Envelope.Seal},
		{"transport", b.Transport.Seal},
		{"epa", b.EPA.Seal},
		{"efa", b.EFA.Seal},
		{"aer", b.AER.Seal},
		{"transcript", b.Transcript.Seal},
		{"hardware_attestation", b.HardwareAttestation.Seal},
		{"leakage_bundle", b.LeakageBundle.Seal},
		{"zksp_binding", b.ZkspBinding.Seal},
		{"migration_token", b.MigrationToken.Seal},
		{"replay_fingerprint", b.ReplayFingerprint.Seal},
		{"pote_proof", b.PoteProof.Seal},
		{"final_vfa", b.FinalVFA.Seal},
		{"request_substance", b.RequestSubstance.Seal},
		{"authorization_chain", b.AuthorizationChain.Seal},
		{"regulatory_scaffolding", b.RegulatoryScaffolding.Seal},
		{"causal_graph", b.CausalGraph.Seal},
		{"system_provenance", b.SystemProvenance.Seal},
	}
	for _, s := range allSeals {
		r.Seals = append(r.Seals, SealCheck{
			Field:            s.field,
			ExpectedManifest: b.ManifestHash,
			SealManifest:     s.seal.ManifestHash,
			Match:            s.seal.ManifestHash == b.ManifestHash,
		})
	}

	// Formal-verification binding (extension section). Bundles
	// produced before the section shipped carry no record: absence
	// means "no formal-verification claim made for this run", not a
	// failure. When present, the record's hash must recompute from
	// its contents and its manifest_hash must match this bundle's,
	// proving the record is intact and belongs to this run.
	if b.FormalVerification.Kind != "" {
		r.Categories = append(r.Categories,
			mk("formal_verification", b.FormalVerification.Hash,
				artifacts.RecomputeFormalVerificationHash(b.FormalVerification), false))
		r.Seals = append(r.Seals, SealCheck{
			Field:            "formal_verification",
			ExpectedManifest: b.ManifestHash,
			SealManifest:     b.FormalVerification.ManifestHash,
			Match:            b.FormalVerification.ManifestHash == b.ManifestHash,
		})
	}

	// Execution record (extension section). Bundles sealed before the
	// record shipped carry none: absence means no record claim is made,
	// not a failure. When present, every row must match.
	if b.ExecutionRecord != nil {
		r.Categories = append(r.Categories, verifyExecutionRecord(b)...)
	}
	// Round 69, N59: a record the hosted service logged at or after a
	// requirement's cutover must carry that requirement.
	r.Categories = append(r.Categories, requirementCutoverChecks(b, opts)...)

	// SEV-SNP hardware attestation, INDEPENDENT re-verification.
	// When the bundle claims a real "sev_snp" quote, this tool never
	// takes the orchestrator's word for it: the raw report, VLEK leaf,
	// and AMD chain embedded in the bundle are re-verified here against
	// this binary's OWN pinned ARK-Milan root, and the report_data
	// binding is recomputed from the bundle's envelope + AER hashes.
	// A bundle claiming "sev_snp" whose quote fails any check is a
	// verification FAILURE (surfaced as a mismatching category row),
	// not a soft note: the claim was checkable and false. Bundles in
	// policy_scaffold mode skip this entirely (absent = no claim).
	if b.HardwareAttestation.AttestationMode == "sev_snp" {
		r.Categories = append(r.Categories, verifySevSnpQuote(b))
	}

	// Day-3+ Rekor anchor verification, runs only when the bundle was
	// sealed under VERDIFAX_LEDGER_MODE=rekor (Backend == "rekor").
	// Mock-ledger bundles skip this check; the report surfaces
	// Performed=false so a reader can see the run wasn't anchored on
	// a public log.
	r.RekorAnchor = verifyRekorAnchor(b.RekorAnchor)

	// The anchor check above proves a leaf sits under a Rekor-signed
	// root. It does not prove the leaf is THIS run's. Without the next
	// line a bundle naming a genuine but unrelated Rekor entry passes
	// every check in this tool.
	r.LeafBinding = verifyLeafBinding(b)
	r.RecordIdentity = verifyRecordIdentity(b, r.LeafBinding)
	r.NrepSignature = verifyNrepSignature(b, r.LeafBinding)
	r.RequestSignature = verifyRequestSignature(b)
	r.RuntimeTiming = verifyRuntimeTiming(b)
	r.PreAnchor = verifyPreAnchor(b)
	r.NrepSignature = sealedByPreAnchor(r.NrepSignature, r.LeafBinding, r.PreAnchor)
	r.CrossChecks = append(verifyCrossGeneration(b), verifyBoundCopies(b)...)
	r.BundleAnchor = verifyBundleAnchor(b)
	r.CompleteRecordRequirement = verifyCompleteRecordRequirement(b, r.BundleAnchor)
	r.EntryAuth = verifyEntryAuthentication(b, r)
	r.NrepSignature = sealedOnlyWhenLogged(r.NrepSignature, r.RekorAnchor, r.EntryAuth)
	r.RecordValues = recordValuesOf(b)
	r.PolicyGate = checkBuiltIn(policyGateOf(b))
	r.AccountID = b.Nrep.AccountID
	if b.Nrep.Job != nil {
		r.BlockedAttemptHash = b.Nrep.Job.BlockedAttemptHash
	}
	r.AccountPolicyGate = accountGateOfBundle(b)
	if idErr := checkAccountID(b.Nrep.AccountID); idErr != nil {
		r.CrossChecks = append(r.CrossChecks, idErr.Error())
	}
	// Round 64 (v0.38.0): the data-use copies are one value, the setup
	// facts a decision sealed repeat the attested context, and every new
	// sealed fact has the form the server seals.
	r.CrossChecks = append(r.CrossChecks, round64BundleProblems(b)...)
	// A formal-verification label this verifier does not know names a
	// layout it cannot check, so it refuses the record rather than guessing
	// which layout was meant (spec 2.1.1). Every record Verdifax has sealed
	// carries verdifax.formal_verification.v1 or no section.
	if kind := b.FormalVerification.Kind; kind != "" && kind != artifacts.FormalVerificationKind {
		r.CrossChecks = append(r.CrossChecks, fmt.Sprintf("formal_verification.kind is %q, a label this verifier does not know, so it refuses the record rather than guess its layout", truncate(kind, 80)))
	}
	r.Declared = declaredOfBundle(b)

	// Roll-up.
	allPassed := r.BundleHashOK
	for _, c := range r.Artifacts {
		if !c.Match {
			allPassed = false
		}
		if c.Scaffold {
			r.HasScaffold = true
			r.ScaffoldList = append(r.ScaffoldList, c.Name)
		}
	}
	for _, c := range r.Categories {
		if !c.Match {
			allPassed = false
		}
	}
	for _, s := range r.Seals {
		if !s.Match {
			allPassed = false
		}
	}
	if r.RekorAnchor.Performed && !r.RekorAnchor.Match {
		allPassed = false
	}
	if r.RecordIdentity.Performed && !r.RecordIdentity.Match {
		allPassed = false
	}
	// A failed binding is a FAILURE, not an advisory note. An anchored
	// bundle whose leaf belongs to some other run is precisely the
	// forgery this tool exists to catch, and reporting it as a warning
	// beside a passing verdict would be the same defect as filing a
	// finding under "what this report does not show".
	if r.LeafBinding.Performed && !r.LeafBinding.Match {
		allPassed = false
	}
	// A claimed actor binding that does not validate is a forgery
	// signal of the same rank as a mismatched leaf: a failure, never
	// an advisory note.
	if r.NrepSignature.Performed && !r.NrepSignature.Match {
		allPassed = false
	}
	if job := b.Nrep.Job; job != nil {
		if jobErr := job.Validate(); jobErr != nil {
			// A job block that fails its own shape check fails the record,
			// as a failed cross-check does, and the report says why.
			r.CrossChecks = append(r.CrossChecks, jobErr.Error())
		}
	}
	if r.RequestSignature.Performed && !r.RequestSignature.Match {
		allPassed = false
	}
	// A timing digest that does not match the durations it claims to
	// seal is tampering or corruption, a failure either way.
	if r.RuntimeTiming.Performed && !r.RuntimeTiming.Match {
		allPassed = false
	}
	// A table that disagrees with the record, or a cross-generation
	// consistency failure, is tampering: a failure, never a note.
	if r.PreAnchor.Performed && !r.PreAnchor.Match {
		allPassed = false
	}
	if len(r.CrossChecks) > 0 {
		allPassed = false
	}
	// A complete-record anchor that is present but does not hold is a
	// rewrite of the record after anchoring: a failure, never a note.
	if r.BundleAnchor.Present && !r.BundleAnchor.Match {
		allPassed = false
	}
	// An entry logged by a key that is not a pinned Verdifax key, two
	// entries with different signers, or an entry outside the sealed
	// anchoring window is a re-logged record: a failure, never a note.
	if r.EntryAuth.Performed && !r.EntryAuth.Match {
		allPassed = false
	}
	// A record whose own anchored values require a complete-record
	// anchor, and that does not carry one which holds, is a record
	// whose second entry was deleted or swapped: a failure, never the
	// partial verdict an older record honestly earns.
	// A record naming a built-in policy this verifier does not carry, or
	// whose rules run again do not reach the sealed decision, fails.
	if policyFailed(r.PolicyGate) || accountFailed(r.AccountPolicyGate, nil) {
		allPassed = false
	}
	// The AI review block (v0.27.0) must be consistent with itself and with
	// the step having been released.
	r.AIReview = aiReviewOf(b.AivpT4.Review, true)
	if aiReviewFailed(r.AIReview) {
		allPassed = false
	}
	r.passedExceptRequirement = allPassed
	if r.CompleteRecordRequirement.Sealed && !r.CompleteRecordRequirement.Satisfied {
		allPassed = false
	}
	r.AllPassed = allPassed

	// Verdict tiering (v0.8.1), the answer to the demonstrated
	// downgrade attack: the v3 sealing only runs for anchored
	// bundles, and the backend field that declares anchoring is
	// itself unprotected, so flipping it to "mock" switched every
	// seal off while the verdict still read VERIFIED. An offline
	// tool cannot cryptographically distinguish an honestly
	// mock-sealed bundle from an anchored one with its anchor
	// stripped; what it CAN do is refuse to give them the same
	// verdict. An unanchored bundle is at most SELF-CONSISTENT:
	// every hash in it can be rewritten together offline, and the
	// report and exit code now say so instead of printing the same
	// checkmark an anchored bundle earns.
	r.Anchored = r.RekorAnchor.Performed && r.RekorAnchor.Match &&
		r.LeafBinding.Performed && r.LeafBinding.Match
	switch {
	case !allPassed:
		r.VerdictTier = "FAILED"
	case r.Anchored:
		r.VerdictTier = "VERIFIED_ANCHORED"
	default:
		r.VerdictTier = "SELF_CONSISTENT_NOT_ANCHORED"
	}
	r.RecordCoverage = recordCoverage(r)
	// A record the anchor covers only in part is not reported as
	// verified (v0.16.0): the unanchored sections could have been
	// rewritten together with their hashes.
	if r.VerdictTier == "VERIFIED_ANCHORED" && r.RecordCoverage != "complete_record_anchored" {
		r.VerdictTier = "ANCHORED_PARTIAL_COVERAGE"
	}
	return r
}

// verifyRekorAnchor runs offline Sigstore Rekor inclusion proof
// verification against the bundle's RekorAnchor field. Returns a
// RekorAnchorCheck describing the outcome:
//
//   - Performed=false when the bundle is mock-anchored (Backend
//     other than "rekor"). No claim made; not a failure.
//   - Performed=true, Match=true when the inclusion proof recomputes
//     to the claimed Merkle root AND the signed checkpoint verifies
//     against the embedded Rekor public key.
//   - Performed=true, Match=false when any check fails. Reason names
//     which check failed.
func verifyRekorAnchor(a artifacts.RekorAnchor) RekorAnchorCheck {
	if a.Backend != "rekor" {
		return RekorAnchorCheck{Performed: false, Backend: a.Backend}
	}
	err := rekorAnchorVerifier(rekorverify.AnchorInput{
		LeafHashHex:   a.LeafHashHex,
		EntryBody:     a.EntryBody,
		LogIndex:      a.LogIndex,
		TreeSize:      a.TreeSize,
		RootHashHex:   a.RootHashHex,
		InclusionPath: a.InclusionPath,
		Checkpoint:    a.Checkpoint,
		LogID:         a.LogID,

		LogEntryID:           a.LogEntryID,
		IntegratedTime:       a.IntegratedTime,
		SignedEntryTimestamp: a.SignedEntryTimestamp,
	})
	if isNoEntryBody(err) {
		// Not a forgery signal by itself, and not evidence either:
		// without the body nothing binds leaf_hash to the proof, so
		// the anchor is reported as not verifiable and the bundle
		// cannot reach the anchored tier.
		return RekorAnchorCheck{
			Performed:    false,
			Backend:      a.Backend,
			LogIndex:     a.LogIndex,
			Unverifiable: true,
			Reason:       err.Error(),
		}
	}
	if err != nil {
		reason := err.Error()
		stale, isStale := staleIndexReason(err, a.LogEntryID, a.LogIndex)
		if isStale {
			reason = stale
		}
		return RekorAnchorCheck{
			Performed:        true,
			Backend:          a.Backend,
			LogIndex:         a.LogIndex,
			Match:            false,
			Reason:           reason,
			StaleEntryNumber: isStale,
		}
	}
	return RekorAnchorCheck{
		Performed: true,
		Backend:   a.Backend,
		LogIndex:  a.LogIndex,
		Match:     true,
	}
}

// verifySevSnpQuote re-verifies a claimed sev_snp hardware quote from
// the raw evidence in the bundle. Returns a HashCheck whose
// recorded/computed pair encodes the outcome: both "verified" on
// success (Match=true), or "verified" vs "FAILED: <reason>" on any
// failure (Match=false, which fails the whole verification).
func verifySevSnpQuote(b *artifacts.AuditBundle) HashCheck {
	const name = "hardware_attestation_sevsnp_quote"
	fail := func(reason string) HashCheck {
		return HashCheck{Name: name, Recorded: "verified", Computed: "FAILED: " + reason, Match: false}
	}
	hwa := b.HardwareAttestation
	if hwa.QuoteB64 == "" || hwa.VLEKCertPEM == "" || hwa.CertChainPEM == "" {
		return fail("sev_snp mode claimed but quote evidence missing from bundle")
	}
	raw, err := base64.StdEncoding.DecodeString(hwa.QuoteB64)
	if err != nil {
		return fail("quote_b64 undecodable: " + err.Error())
	}
	// A record that carries the hardware measurement had its quote taken
	// before the record existed, so the quote binds the record's other
	// preimage fields. Older bundles bound the quote after the run, to
	// the envelope and record hashes.
	var binding [64]byte
	if rec := b.ExecutionRecord; rec != nil && rec.HardwareAttested {
		binding = sevsnp.PreRecordReportData(rec.InputHash, rec.TransportHash,
			rec.ExecutionControlHash, rec.ProgramHash, rec.KernelOutputIDs)
	} else {
		envHash := b.FinalVFA.EnvelopeHash
		aerHash := b.FinalVFA.AerHash
		if envHash == "" || aerHash == "" {
			return fail("bundle missing envelope/aer hashes for binding recompute")
		}
		binding = sevsnp.BindingReportData(envHash, aerHash)
	}
	res, err := sevsnp.Verify(raw, []byte(hwa.VLEKCertPEM), []byte(hwa.CertChainPEM), binding[:])
	if err != nil {
		return fail(err.Error())
	}
	// Round 44: the record's verification block and its measurement and
	// report-data fields were read by nothing, so a rewrite could show any
	// measurement while the raw report said another. Each stated value
	// must equal what the report itself carries.
	v := hwa.Verification
	if v == nil {
		return fail("sev_snp mode claimed but the record carries no verification block to compare with the report")
	}
	var differs []string
	same := func(field, recorded, fromReport string) {
		if recorded != fromReport {
			differs = append(differs, field)
		}
	}
	same("verification.report_version", strconv.FormatUint(uint64(v.ReportVersion), 10), strconv.FormatUint(uint64(res.ReportVersion), 10))
	same("verification.measurement_hex", v.MeasurementHex, res.MeasurementHex)
	same("verification.report_id_hex", v.ReportIDHex, res.ReportIDHex)
	same("verification.current_tcb_hex", v.CurrentTCBHex, res.CurrentTCBHex)
	same("verification.reported_tcb_hex", v.ReportedTCBHex, res.ReportedTCBHex)
	same("verification.report_data_hex", v.ReportDataHex, res.ReportDataHex)
	same("verification.signing_key_type", v.SigningKeyType, res.SigningKeyType)
	same("verification.root_fingerprint_sha256", v.RootFingerprintSHA256, res.RootFingerprintSHA256)
	same("verification.vlek_leaf_sha256", v.VLEKLeafSHA256, res.VLEKLeafSHA256)
	same("enclave_measurement", hwa.EnclaveMeasurement, res.MeasurementHex)
	same("report_data_hex", hwa.ReportDataHex, res.ReportDataHex)
	// Round 62, N29: a record that seals its guest policy must state the
	// report's own.
	if v.PolicyHex != "" {
		same("verification.policy_hex", v.PolicyHex, res.PolicyHex)
	}
	if v.VMPL != nil {
		same("verification.vmpl", strconv.FormatUint(uint64(*v.VMPL), 10), strconv.FormatUint(uint64(res.VMPL), 10))
	}
	if !v.ChainVerified || !v.SignatureVerified || !v.ReportDataBound {
		differs = append(differs, "verification.chain_verified, signature_verified and report_data_bound (the report verifies, the record says it does not)")
	}
	if len(differs) > 0 {
		return fail("the record's hardware_attestation fields do not match the AMD report: " + strings.Join(differs, ", "))
	}
	// Round 62, N29: state the debug setting and the firmware on every
	// hardware record; --strict-hardware fails debug on or unpinned firmware.
	statement, strictFailure := hardwareStatement(res.Debug, res.MeasurementHex)
	if strictHardware && strictFailure != "" {
		return fail(statement + " (" + strictFailure + ")")
	}
	return HashCheck{Name: name, Recorded: "verified", Computed: "verified; " + statement, Match: true}
}

// verifyExecutionRecord recomputes the run's attestation execution
// record (aer.v1) and its proof (proof.v1) from the bundle's disclosed
// preimage fields, then confirms the section belongs to this bundle:
// its record hash must equal the one the final VFA seals, and its
// kernel ids must equal the AER artifact's. The hardware row: a record
// that claims hardware must hold exactly the hash of the bundle's
// SEV-SNP quote; a record built without hardware is honest about it,
// so that row is a scaffold note, never a failure, unless the
// section's own claim is false.
func verifyExecutionRecord(b *artifacts.AuditBundle) []HashCheck {
	rec := *b.ExecutionRecord
	aer, proof, err := artifacts.RecomputeExecutionRecord(rec)
	if err != nil {
		aer = "error: " + err.Error()
		proof = aer
	}
	noHardware := rec.HardwareAttestationHash == artifacts.NoHardwareAttestationHash
	hardware := mk("execution_record_hardware",
		fmt.Sprintf("hardware_attested=%t", rec.HardwareAttested),
		fmt.Sprintf("hardware_attested=%t", !noHardware), noHardware)
	if rec.HardwareAttested {
		quoteHash, err := artifacts.ExecutionRecordHardwareHash(b)
		if err != nil {
			quoteHash = "error: " + err.Error()
		}
		hardware = mk("execution_record_hardware", rec.HardwareAttestationHash, quoteHash, false)
	}
	checks := []HashCheck{
		mk("execution_record", rec.AerHash, aer, false),
		mk("execution_record_proof", rec.ProofHash, proof, false),
		mk("execution_record_binding", b.FinalVFA.AerHash, rec.AerHash, false),
		mk("execution_record_kernel_ids",
			strings.Join(b.AER.ExecutionIDs, ","), strings.Join(rec.KernelOutputIDs, ","), false),
		hardware,
	}
	// exec.control.v2: the admission artifact and the nine run state
	// machine transitions recompute execution_control_hash, and kernel
	// slot 2 is the execute_kernels seal. Records without control_formula
	// predate it (exec.control.v1) and disclose no transitions.
	switch rec.ControlFormula {
	case "":
		if rec.Admission != nil || len(rec.ControlTransitions) > 0 {
			checks = append(checks, mk("execution_record_control", "exec.control.v2 fields without control_formula", "", false))
		}
	case artifacts.ControlFormulaV2:
		got := rec.ExecutionControlHash
		adm := artifacts.Admission{}
		if rec.Admission != nil {
			adm = *rec.Admission
		}
		if err := artifacts.CheckControlV2(rec.InputHash, rec.ExecutionControlHash, rec.KernelOutputIDs, adm, rec.ControlTransitions); err != nil {
			got = "error: " + err.Error()
		} else if clock := recordClock(b); rec.ControlTransitions[0].Clock != clock {
			// One clock for the whole run: the transitions' clock (one
			// value, CheckControlV2) is the anchored clock_epoch row.
			got = "error: transition clock " + rec.ControlTransitions[0].Clock + " is not the record clock " + clock
		}
		checks = append(checks, mk("execution_record_control", rec.ExecutionControlHash, got, false))
	default:
		checks = append(checks, mk("execution_record_control", rec.ControlFormula, "error: unknown control formula", false))
	}
	// Since v0.48.0: the hardware requirement the run ran under. A record
	// whose requirement is "required" carries a verified hardware report of
	// a platform the requirement accepts; the report itself is checked
	// against the pinned AMD root by hardware_attestation_sevsnp_quote.
	if req := rec.HardwareRequirement; req != nil {
		platform := ""
		if rec.HardwareAttested {
			platform = b.HardwareAttestation.Platform
		}
		stated := req.Value + " (" + req.Source + ")"
		got := stated
		if err := req.Check(rec.HardwareAttested, platform); err != nil {
			got = "error: " + err.Error()
		}
		checks = append(checks, mk("execution_record_hardware_requirement", stated, got, false))
	}
	// Since v0.50.0: the program requirement the run ran under. "required"
	// means the server authorized the run against a program record before
	// transport: the account owner's own list (source account or default),
	// or Verdifax's staff list (source server: for every run when the server
	// enforces it, and for a Verdifax admin key's run). The
	// record hash in program_hash is the record that authorized it; for an
	// owner's list, the account's feed holds the owner's signed
	// program.registered for it.
	if req := rec.ProgramRequirement; req != nil {
		stated := req.Value + " (" + req.Source + ")"
		got := stated
		if err := req.Check(); err != nil {
			got = "error: " + err.Error()
		}
		checks = append(checks, mk("execution_record_program_requirement", stated, got, false))
	}
	return checks
}

// requirementCutoverProblem reports a record that carries no field
// (hardware_requirement or program_requirement) though the Verdifax API
// logged it at or after the field's cutover since (Unix seconds, 0 for
// none). hosted says the log-signing key of the Verdifax API signed the
// run's public-log entry, and loggedAt is that entry's time on the log; a
// record of another deployment is not held to the cutover.
func requirementCutoverProblem(label, field string, present bool, since int64, hosted bool, loggedAt int64) string {
	if since == 0 || present || !hosted || loggedAt < since {
		return ""
	}
	return fmt.Sprintf("%s: this record was logged by the Verdifax API at %s, at or after %s, since when the Verdifax API seals %s "+
		"into the execution record of every run, and it carries none: it was rewritten, or it was sealed without the requirement it ran under",
		label, utc(loggedAt), utc(since), field)
}

// requirementCutoverChecks returns a failed row for each requirement a
// record lacks after its cutover (round 69, N59), under the name of that
// requirement's own check, and nothing otherwise. With both cutovers at 0 it
// reads nothing and returns nothing.
func requirementCutoverChecks(b *artifacts.AuditBundle, opts recordOptions) []HashCheck {
	if opts.hardwareRequirementSince == 0 && opts.programRequirementSince == 0 {
		return nil
	}
	hosted := false
	if b.RekorAnchor.Backend == "rekor" {
		signer, signerErr := entrySignerOf(b.RekorAnchor.EntryBody)
		hosted = signerErr == nil && signer == opts.hostedLogKey
	}
	rec := b.ExecutionRecord
	var checks []HashCheck
	if problem := requirementCutoverProblem("hardware requirement", "hardware_requirement", rec != nil && rec.HardwareRequirement != nil,
		opts.hardwareRequirementSince, hosted, b.RekorAnchor.IntegratedTime); problem != "" {
		checks = append(checks, mk("execution_record_hardware_requirement", "absent", "error: "+problem, false))
	}
	if problem := requirementCutoverProblem("program requirement", "program_requirement", rec != nil && rec.ProgramRequirement != nil,
		opts.programRequirementSince, hosted, b.RekorAnchor.IntegratedTime); problem != "" {
		checks = append(checks, mk("execution_record_program_requirement", "absent", "error: "+problem, false))
	}
	return checks
}

// bundleRecipeBeforeReproducibility describes the earlier recipe.
const bundleRecipeBeforeReproducibility = "a record sealed before 2026-05-11T02:02:16Z, which has no reproducibility_context section; its bundle hash leaves that hash out"

// sealedBeforeReproducibilityContext reports whether the record was sealed
// before category 6 existed: it carries no reproducibility_context key at
// all, its envelope timestamp (inside the envelope hash, and equal to every
// other copy of the record clock, which the copy check enforces) is before
// then, and, when it is on the public log, the log integrated its entry
// before then. The log's time is signed by the log, so a later record with
// its section removed cannot pass for an earlier one; a record on no public
// log proves only its own consistency.
func sealedBeforeReproducibilityContext(b *artifacts.AuditBundle) bool {
	if !b.ReproducibilityContextAbsent {
		return false
	}
	sealed, parseErr := time.Parse(time.RFC3339Nano, b.Envelope.Timestamp)
	if parseErr != nil || !sealed.Before(artifacts.ReproducibilityContextAdded) {
		return false
	}
	if b.RekorAnchor.Backend == "rekor" {
		logged := time.Unix(b.RekorAnchor.IntegratedTime, 0).UTC()
		return b.RekorAnchor.IntegratedTime != 0 && logged.Before(artifacts.ReproducibilityContextAdded)
	}
	return true
}

func mk(name, recorded, computed string, scaffold bool) HashCheck {
	return HashCheck{
		Name:     name,
		Recorded: recorded,
		Computed: computed,
		Match:    recorded == computed,
		Scaffold: scaffold,
	}
}

func printHumanReport(b *artifacts.AuditBundle, r *Report) {
	fmt.Println()
	fmt.Println("verdifax-verify", toolVersion(), ", ", b.Kind)
	fmt.Println()
	fmt.Println("Manifest hash:", b.ManifestHash)
	fmt.Println("Bundle hash:  ", b.BundleHash)
	if b.RunID != 0 {
		fmt.Printf("Run id:        #%d\n", b.RunID)
	}
	fmt.Println()

	fmt.Println("PIPELINE ARTIFACTS")
	for _, c := range r.Artifacts {
		printCheck(c)
	}
	fmt.Println()

	fmt.Println("AUDIT PROJECTION CATEGORIES")
	for _, c := range r.Categories {
		printCheck(c)
	}
	fmt.Println()

	fmt.Println("SEAL REFERENCES")
	for _, s := range r.Seals {
		mark := "✓"
		if !s.Match {
			mark = "✗"
		}
		fmt.Printf("  %s  %-25s seal points to %s\n", mark, s.Field, truncate(s.SealManifest, 16))
	}
	fmt.Println()

	fmt.Println("BUNDLE HASH")
	printCheck(r.BundleHash)
	if r.BundleHashRecipe != "" {
		fmt.Printf("  Recipe:  %s\n", r.BundleHashRecipe)
	}
	fmt.Println()

	fmt.Println("SIGSTORE REKOR ANCHOR")
	printRekorAnchor(r.RekorAnchor, b.RekorAnchor.LogEntryID)
	printLeafBinding(r.LeafBinding)
	printRecordIdentity(r.RecordIdentity)
	printNrepCheck(r.NrepSignature)
	printRequestSignature(r.RequestSignature)
	printTimingCheck(r.RuntimeTiming)
	printPreAnchor(r.PreAnchor)
	printBundleAnchor(r.BundleAnchor)
	printUncoveredFields(r.UncoveredFields)
	printCompleteRecordRequirement(r.CompleteRecordRequirement, len(b.PreAnchor) > 0)
	printEntryAuth(r.EntryAuth)
	printRecordValues(r.RecordValues)
	printAIReview(r.AIReview)
	printPolicyGate(r.PolicyGate)
	if r.PolicyHistory != nil {
		printPolicyHistory(*r.PolicyHistory)
	}
	printAccount(r.AccountID, r.AccountPolicyGate, r.AccountPolicyHistory)
	printBlockedAttempt(r.BlockedAttemptHash)
	printDeclared(r.Declared)
	printSignOffs(r.SignOffs, r.SignOffHistory)
	printCopyStatement(r.CopyStatement)
	printSignOffRequirement(r.SignOffRequirement)
	for _, f := range r.CrossChecks {
		fmt.Printf("  Cross-check:      ✗ FAILED · %s\n", f)
	}
	fmt.Println()

	switch {
	case r.VerdictTier == "ANCHORED_SIGNOFF_NOT_SHOWN":
		fmt.Printf("VERDICT: ⚠ ANCHORED, SIGN-OFF NOT SHOWN%s\n", scaffoldSuffix(r))
		fmt.Println("  Every check of the record passed and the complete record is anchored, but")
		fmt.Printf("  its rule %q requires a sign-off by a person, and no sign-offs were given.\n", r.SignOffRequirement.Rule)
		fmt.Println("  Pass --signoff with the run's sign-offs and --signoff-history with the")
		fmt.Println("  account's whole history to show whether an approval is in force.")
		if r.strictScaffoldExit {
			fmt.Println("  Exit code 1, since --strict fails a record with scaffold flags; without")
			fmt.Println("  --strict, exit code 4, and --strict-signoff fails it instead.")
		} else {
			fmt.Println("  Exit code 4; --strict-signoff fails it instead.")
		}
		printScaffoldList(r)
	case r.AllPassed && !r.Anchored && r.RekorAnchor.Unverifiable:
		fmt.Println("VERDICT: ⚠ SELF-CONSISTENT ONLY, NOT ANCHORED.")
		fmt.Println("  Every hash recomputes, and the bundle claims a Rekor anchor, but it")
		fmt.Println("  carries no entry_body, so nothing binds its leaf hash to the inclusion")
		fmt.Println("  proof and the anchor cannot be verified offline. Every hash in it could")
		fmt.Println("  have been rewritten together. Exit code fails without --allow-unanchored.")
	case r.AllPassed && !r.Anchored:
		fmt.Println("VERDICT: ⚠ SELF-CONSISTENT ONLY, NOT ANCHORED.")
		fmt.Println("  Every hash recomputes, but this bundle claims no public-log anchor,")
		fmt.Println("  so every hash in it could have been rewritten together offline,")
		fmt.Println("  including this bundle's own statement that it was never anchored.")
		fmt.Println("  Production seals are always anchored: treat an unanchored bundle as")
		fmt.Println("  a dev artifact or a stripped anchor. Exit code fails without")
		fmt.Println("  --allow-unanchored.")
	case completeRecordAnchored(r):
		fmt.Printf("VERDICT: ✓ VERIFIED AND ANCHORED, COMPLETE RECORD ANCHORED%s\n", scaffoldSuffix(r))
		fmt.Println("  The run identity and pre-anchor table are bound by the first public-log")
		fmt.Println("  entry and every section of the record by the second.")
		printScaffoldList(r)
	case r.AllPassed && r.PreAnchor.Performed:
		fmt.Printf("VERDICT: ⚠ ANCHORED, PARTIAL COVERAGE%s\n", scaffoldSuffix(r))
		fmt.Println("  The run identity and the pre-anchor table are anchored. The descriptive")
		fmt.Println("  sections (decision record, request substance, authorization chain,")
		fmt.Println("  causal graph, system provenance and the rest) are bundle-sealed, NOT")
		fmt.Println("  anchored: this record has no verified complete-record anchor, so those")
		fmt.Println("  sections could have been rewritten together with their hashes.")
		fmt.Println("  Do not rely on those sections. Exit code 3 without --allow-partial.")
		printScaffoldList(r)
	case r.AllPassed:
		note := ""
		if r.HasScaffold {
			note = "; with scaffold flags"
		}
		fmt.Printf("VERDICT: ⚠ ANCHORED, PARTIAL COVERAGE (pre-v5 record; the anchor binds the run identity, not every field%s)\n", note)
		fmt.Println("  Every other section, including the decision, approvals and effects, is")
		fmt.Println("  bundle-sealed, NOT anchored, and could have been rewritten together with")
		fmt.Println("  its hashes. Do not rely on those sections. Exit code 3 without --allow-partial.")
		printScaffoldList(r)
	case r.CompleteRecordRequirement.Sealed && !r.CompleteRecordRequirement.Satisfied &&
		r.passedExceptRequirement:
		if !r.BundleAnchor.Present {
			fmt.Println("VERDICT: ✗ FAILED, this record's own anchored values require a complete-record")
			fmt.Println("  anchor, and it is missing.")
		} else {
			fmt.Println("VERDICT: ✗ FAILED, this record's own anchored values require a complete-record")
			fmt.Println("  anchor, and the one it carries does not satisfy that requirement.")
		}
		fmt.Println("  Records sealed with leaf v6 state, inside the values their first public-log")
		fmt.Println("  entry anchors, that a second entry anchoring the complete record must exist.")
		fmt.Println("  Without it, the descriptive sections could have been rewritten together with")
		fmt.Println("  their hashes and the second entry deleted. Do not rely on this record.")
	case r.RekorAnchor.StaleEntryNumber || r.BundleAnchor.StaleEntryNumber:
		fmt.Println("VERDICT: ✗ FAILED, this copy carries an outdated entry number, so its")
		fmt.Println("  public-log timestamp cannot be checked. Copies of some records downloaded")
		fmt.Println("  before 2026-10-16 look like this: download the record again from its")
		fmt.Println("  public link and verify that copy.")
	default:
		fmt.Println("VERDICT: ✗ FAILED, at least one check did not pass (the ✗ lines above say which).")
		fmt.Println("  This bundle has been tampered with, or was produced by a tool that is")
		fmt.Println("  out of sync with this verifier's schema. Investigate before relying on it.")
	}
	fmt.Println()
}

// scaffoldSuffix is the verdict-line tail naming scaffold state.
func scaffoldSuffix(r *Report) string {
	if r.HasScaffold {
		return " (with scaffold flags)"
	}
	return ", no scaffold values flagged."
}

// printScaffoldList names the scaffold-flagged artifacts under any
// passing verdict that has them.
func printScaffoldList(r *Report) {
	if !r.HasScaffold {
		return
	}
	fmt.Println("  Scaffold artifacts (closing paths at docs.verdifax.com/concepts/scaffold-gaps/):")
	for _, s := range r.ScaffoldList {
		fmt.Println("    ·", s)
	}
	fmt.Println("  These are honestly self-declared by the orchestrator. Use --strict to fail on them.")
}

func printCheck(c HashCheck) {
	mark := "✓"
	if !c.Match {
		mark = "✗"
	}
	tag := ""
	if c.Scaffold {
		tag = "  [scaffold]"
	}
	fmt.Printf("  %s  %-25s %s%s\n", mark, c.Name, truncate(c.Recorded, 16), tag)
	// Round 62, N29: the hardware check states the report's debug setting
	// and firmware in full.
	if c.Match && c.Name == "hardware_attestation_sevsnp_quote" && strings.HasPrefix(c.Computed, "verified; ") {
		fmt.Printf("       %s\n", strings.TrimPrefix(c.Computed, "verified; "))
	}
	if !c.Match {
		fmt.Printf("       recorded: %s\n", c.Recorded)
		fmt.Printf("       computed: %s\n", c.Computed)
	}
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

// printRekorAnchor renders the Rekor verification verdict in the
// human-readable report. Three states:
//
//   - Performed=false: the bundle was sealed in mock-ledger mode. The
//     report names the backend explicitly so the reader knows no
//     public-log claim is being made.
//   - Performed=true, Match=true: offline verification passed; the
//     leaf is provably committed under a Rekor-signed root.
//   - Performed=true, Match=false: at least one check (Merkle proof
//     or signed checkpoint) failed. Reason names which.
func printRekorAnchor(a RekorAnchorCheck, logEntryID string) {
	if a.Unverifiable {
		fmt.Println("  ·  rekor anchor NOT VERIFIABLE offline: the bundle carries no entry_body")
		fmt.Println("     Without the logged entry body nothing binds the claimed leaf hash")
		fmt.Println("     to the inclusion proof, so this anchor is not counted. Fetch the")
		fmt.Println("     bundle from the API, which backfills entry_body, and verify again.")
		return
	}
	if !a.Performed {
		backend := a.Backend
		if backend == "" {
			backend = "(none)"
		}
		fmt.Printf("  ·  no public-log anchor (backend = %s)\n", backend)
		fmt.Println("     Run was not anchored on the Sigstore Rekor transparency log.")
		return
	}

	if a.Match {
		fmt.Printf("  ✓  rekor anchor verified offline, log index %d\n", a.LogIndex)
		fmt.Printf("     Inclusion proof and signed checkpoint both verify under the\n")
		// The two index fields are BOTH correct and mean different
		// things, because rekor.sigstore.dev is sharded. log_entry_id is
		// the global index across all shards, which is what
		// search.sigstore.dev resolves. log_index is the position inside
		// the current shard's tree, which is what the inclusion proof is
		// verified against. For run 208 they are 1703229140 and
		// 1581324878; the difference is the size of the prior shards.
		//
		// This comment exists because a change on 2026-09-08 "fixed" the
		// link to use log_index, on the reasoning that the entry id
		// exceeded the shard's tree size and so could not be a position
		// in it. True, and irrelevant: it was never a shard position.
		// The mistaken fix was published for under an hour and caught by
		// fetching the entry from the live log, whose hashedrekord at
		// the global index carries this bundle's exact leaf hash. Verify
		// semantics against the system, not only arithmetic against the
		// data in hand.
		fmt.Printf("     embedded Rekor public key. View on https://search.sigstore.dev/?logIndex=%s\n", logEntryID)
		if logEntryID != "" && logEntryID != strconv.FormatInt(a.LogIndex, 10) {
			fmt.Printf("     (%s is the global index across shards; %d is the position of this entry\n", logEntryID, a.LogIndex)
			fmt.Printf("     inside the tree of the current shard, used by the proof.)\n")
		}
		return
	}

	fmt.Printf("  ✗  rekor anchor FAILED, log index %d\n", a.LogIndex)
	fmt.Printf("     Reason: %s\n", a.Reason)
	fmt.Println("     This bundle's public-log claim does not verify. Either the")
	fmt.Println("     anchor was tampered with, the embedded Rekor public key is")
	fmt.Println("     stale (rotation announced via the Sigstore TUF root), or the")
	fmt.Println("     bundle was produced by a non-canonical orchestrator.")
}

// printLeafBinding renders whether the anchored leaf belongs to THIS
// run. Printed directly beneath the anchor result because the two are
// only meaningful together: the anchor says a leaf is in the log, this
// says the leaf is yours. A reader who sees one tick and assumes the
// other has been misled, so neither is shown alone.
//
// Omitting this printer was the first thing found when the public and
// private verifiers were diffed. The check ran, and correctly failed the
// verdict, while saying nothing in the human report. A result the reader
// cannot see is the same defect as filing a finding under "what this
// report does not show".
func printLeafBinding(c LeafBindingCheck) {
	if !c.Performed {
		return
	}
	if c.Match {
		// The v1 preimage has no nonce. Naming one anyway, as the
		// orchestrator's copy of this printer does, tells an auditor the
		// tool checked an input that does not exist in that form. Small,
		// and exactly the kind of inaccuracy that costs a reader's trust
		// in the lines they cannot check themselves.
		inputs := "envelope_id, aer_hash and binding_hash"
		if c.Form == leafDomainV2 {
			inputs = "envelope_id, aer_hash, binding_hash and input_nonce"
		}
		fmt.Println("  ✓  the anchored leaf is this run's")
		fmt.Printf("     Recomputed from the %s of this bundle\n", inputs)
		fmt.Printf("     under %s; matches the anchored leaf hash.\n", c.Form)
		return
	}
	fmt.Println("  ✗  the anchored leaf is NOT this run's")
	fmt.Printf("     Reason: %s\n", c.Reason)
	if c.Computed != "" {
		fmt.Printf("     The inputs of this run produce %s\n", truncate(c.Computed, 24))
		fmt.Printf("     The bundle claims the anchor is %s\n", truncate(c.Recorded, 24))
	}
}

// isHTTPURL reports whether s parses as an absolute http or https URL.
// The verifier accepts URL arguments so an auditor can run
//
//	verdifax-verify --strict https://api.verdifax.com/runs/N/bundle.json
//
// directly, without first piping curl into stdin. The corollary is
// that an argument starting with "http://" or "https://" is never
// interpreted as a local file path.
func isHTTPURL(s string) bool {
	u, err := url.Parse(s)
	if err != nil {
		return false
	}
	return u.IsAbs() && (u.Scheme == "http" || u.Scheme == "https")
}

// fetchBundleHTTP retrieves the bundle JSON from the given URL with a
// modest timeout and a size cap. The timeout prevents the verifier
// from hanging on a slow endpoint; the size cap (32 MiB) prevents a
// pathological response from consuming all memory. The returned
// bytes are passed unchanged into the existing JSON parser.
func fetchBundleHTTP(rawURL string) ([]byte, error) {
	const maxBundleBytes = 32 * 1024 * 1024 // 32 MiB
	client := &http.Client{Timeout: 30 * time.Second}
	req, err := http.NewRequest("GET", rawURL, nil)
	if err != nil {
		return nil, fmt.Errorf("http request build failed: %w", err)
	}
	req.Header.Set("Accept", "application/json")
	req.Header.Set("User-Agent", "verdifax-verify/"+toolVersion())
	resp, err := client.Do(req)
	if err != nil {
		return nil, fmt.Errorf("http fetch failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("http fetch returned %s (expected 2xx) for %s",
			resp.Status, rawURL)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxBundleBytes+1))
	if err != nil {
		return nil, fmt.Errorf("http body read failed: %w", err)
	}
	if int64(len(body)) > maxBundleBytes {
		return nil, fmt.Errorf("bundle exceeds %d byte size limit", maxBundleBytes)
	}
	return body, nil
}

// rekorIndexText names the global index (what search.sigstore.dev and
// the audit PDF cite) first, and the shard position only when it differs.
func rekorIndexText(s EvidenceSummary) string {
	shard := strconv.FormatInt(s.RekorLogIndex, 10)
	if s.RekorLogEntryID == "" || s.RekorLogEntryID == shard {
		return "log index " + shard
	}
	return "log entry " + s.RekorLogEntryID + " (shard index " + shard + ")"
}

// reportAmbiguousJSON prints the FAILED verdict for a bundle or receipt
// document refused by strict decoding, in the requested output form.
// what is "bundle" or "receipt", so the message names what was read.
func reportAmbiguousJSON(err error, what string, jsonOut bool) {
	if jsonOut {
		enc := json.NewEncoder(os.Stdout)
		enc.SetIndent("", "  ")
		_ = enc.Encode(map[string]any{
			"tool":            "verdifax-verify",
			"tool_version":    toolVersion(),
			"all_passed":      false,
			"anchored":        false,
			"verdict_tier":    "FAILED",
			"record_coverage": "failed",
			"reason":          err.Error(),
		})
		return
	}
	label := "  Bundle JSON:      "
	if what == "receipt" {
		label = "  Receipt JSON:     "
	}
	fmt.Println(label + "✗ FAILED · " + strings.TrimPrefix(err.Error(), "invalid bundle JSON: "))
	if errors.Is(err, errMalformedJSON) {
		fmt.Println("VERDICT: ✗ FAILED, the " + what + " is not well-formed JSON, so it cannot be checked.")
		return
	}
	fmt.Println("VERDICT: ✗ FAILED, the " + what + "'s JSON is ambiguous or carries unmodeled fields, so")
	fmt.Println("         other readers would see values this tool did not check.")
}

// errMalformedJSON marks input that is not well-formed JSON at all, as
// distinct from JSON that strict reading refuses as ambiguous.
var errMalformedJSON = errors.New("the input is not well-formed JSON")

// malformedJSON names input that is not one well-formed JSON value (a
// cut-off file, a stray character), so its report says so rather than
// calling it ambiguous. It still fails with exit 1, as the README states.
func malformedJSON(data []byte) error {
	if json.Valid(data) {
		return nil
	}
	var v any
	if err := json.Unmarshal(data, &v); err != nil {
		return fmt.Errorf("%w: %v", errMalformedJSON, err)
	}
	return errMalformedJSON
}

// round64FlagsMisused says why the round 64 report flags were given where
// they do not apply, or "": --response-times and --summary each check a
// feed given with --signals, and never both at once; --target, --from and
// --to belong to --response-times and --summary-head to --summary.
func round64FlagsMisused(o options) string {
	switch {
	case (*o.responseTimes || *o.summary != "") && *o.signals == "":
		return "--response-times and --summary check a feed given with --signals"
	case *o.responseTimes && *o.summary != "":
		return "--response-times and --summary are separate checks; give one"
	case (*o.target != "" || *o.from != "" || *o.to != "") && !*o.responseTimes:
		return "--target, --from and --to apply only with --response-times"
	case *o.summaryHead != "" && *o.summary == "":
		return "--summary-head applies only with --summary"
	}
	return ""
}
