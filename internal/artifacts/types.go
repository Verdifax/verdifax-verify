package artifacts

import (
	"fmt"
	"strconv"
	"strings"
)

// AttestedContext is the caller-supplied "what was happening when this
// run was triggered" block. Verdifax does not call an AI or evaluate a
// business policy, it produces a sealed manifest of what the caller
// did. The caller passes this block in the /execute request; Verdifax
// records it verbatim into the EPA artifact.
//
// Every field is optional. When the caller supplies nothing, the bundle
// records `attested: false` and the EPA's actor / model fields read as
// "self_attested_deterministic", meaning "the caller did not declare a
// human actor or AI model; the run is the deterministic pipeline alone."
type AttestedContext struct {
	// Attested is true when the caller supplied at least one field.
	Attested bool `json:"attested"`

	// Actor, who initiated the action.
	ActorID             string `json:"actor_id,omitempty"`
	ActorRole           string `json:"actor_role,omitempty"`
	AuthorizationPolicy string `json:"authorization_policy,omitempty"`
	ActorSignature      string `json:"actor_signature,omitempty"` // base64

	// Model, which AI (if any) the caller invoked before /execute.
	ModelProvider    string   `json:"model_provider,omitempty"`
	ModelName        string   `json:"model_name,omitempty"`
	ModelVersion     string   `json:"model_version,omitempty"`
	ModelTemperature *float64 `json:"model_temperature,omitempty"`
	PromptHash       string   `json:"prompt_hash,omitempty"` // sha256 of the prompt

	// Client, the AI assistant's own declared name and version (round 64),
	// as an MCP client gives them: declared, not verified. Absent unless
	// declared, so every record sealed without them hashes as before.
	ClientName    string `json:"client_name,omitempty"`
	ClientVersion string `json:"client_version,omitempty"`

	// Decision, the caller's interpretation of the result.
	DecisionKind   string `json:"decision_kind,omitempty"`   // e.g. "approve", "deny", "advise"
	DecisionResult string `json:"decision_result,omitempty"` // e.g. "approved"
	DecisionNote   string `json:"decision_note,omitempty"`   // free-form
}

// ─────────────────────────────────────────────────────────────────────────────
// 1. PAYLOAD
// ─────────────────────────────────────────────────────────────────────────────

// Payload is the canonical record of the input bytes that entered the
// pipeline. Verdifax stores the SHA-256 of the payload and metadata
// about its origin; for confidentiality, the raw bytes are NOT stored
// in the audit bundle by default (the caller can opt in).
type Payload struct {
	Kind          string `json:"kind"`                     // "verdifax.artifact.payload.v1"
	PayloadID     string `json:"payload_id"`               // matches envelope payload field
	ContentHash   string `json:"content_hash"`             // sha256 of raw payload bytes
	ContentLength int    `json:"content_length"`           // bytes
	ContentInline string `json:"content_inline,omitempty"` // base64; only when caller opts in
	OriginType    string `json:"origin_type"`              // "api" | "user" | "system"
	SchemaVersion string `json:"schema_version"`           // "v1"
	Hash          string `json:"hash"`                     // canonical hash of this object (filled by Build)
}

// ─────────────────────────────────────────────────────────────────────────────
// 2. ENVELOPE
// ─────────────────────────────────────────────────────────────────────────────

// Envelope describes the sealed envelope produced by the DOG kernel.
// It binds the payload to the program and route, and is the first
// link in the deterministic execution chain.
type Envelope struct {
	Kind               string        `json:"kind"` // "verdifax.artifact.envelope.v1"
	EnvelopeID         string        `json:"envelope_id"`
	PayloadHash        string        `json:"payload_hash"`
	ProgramID          string        `json:"program_id"`
	RouteID            string        `json:"route_id"`
	RegistryRecordHash string        `json:"registry_record_hash"`
	Timestamp          string        `json:"timestamp"` // RFC3339
	Hash               string        `json:"hash"`
	Seal               SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 3. TRANSPORT
// ─────────────────────────────────────────────────────────────────────────────

// Transport describes the deterministic transport-layer record. It
// binds the envelope to a specific slot-scoped sequence position so
// the execution order is reproducible.
type Transport struct {
	Kind         string        `json:"kind"` // "verdifax.artifact.transport.v1"
	EnvelopeID   string        `json:"envelope_id"`
	EnvelopeHash string        `json:"envelope_hash"`
	SequenceID   string        `json:"sequence_id"`
	Route        []string      `json:"route"` // canonical hop list
	Hash         string        `json:"hash"`
	Seal         SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 4. EPA, Execution Pre-Attestation
// ─────────────────────────────────────────────────────────────────────────────

// EPA describes the state of the system at the moment of execution. This
// is the artifact that incorporates the caller's AttestedContext.
type EPA struct {
	Kind                string          `json:"kind"` // "verdifax.artifact.epa.v1"
	KernelID            string          `json:"kernel_id"`
	KernelVersion       string          `json:"kernel_version"`
	PolicyHash          string          `json:"policy_hash"`
	EnvironmentSnapshot EnvSnapshot     `json:"environment_snapshot"`
	AttestedContext     AttestedContext `json:"attested_context"`
	// PolicyGate is the policy gate's decision for an allowed run: the
	// policy it evaluated, named and hashed, and the rule that admitted
	// the request. Absent on records sealed before it was added and on
	// runs with no policy gate. PolicyHash above is a fixed value, the
	// SHA-256 of "orchestrator.policy.v1", kept for record stability; it
	// does not identify a policy.
	PolicyGate *PolicyGate `json:"policy_gate,omitempty"`
	// AccountPolicyGate is the account policy's decision, beside the key's
	// own in PolicyGate: a run is admitted only when both allow. Absent when
	// the account has no policy, so earlier records hash as before.
	AccountPolicyGate *PolicyGate `json:"account_policy_gate,omitempty"`
	// DataUse is the request's data-use declaration in its own field
	// (round 64, data-use basis), beside the copy each policy gate's inputs
	// seal: the two copies are one value (DataUseCopiesAgree), and this one
	// stands even where no gate decided. Absent unless declared, so every
	// record sealed without one hashes as before.
	DataUse *DataUse      `json:"data_use,omitempty"`
	Hash    string        `json:"hash"`
	Seal    SealReference `json:"seal"`
}

// PolicyGate records the policy gate's decision in an allowed run's EPA
// section. PolicyHash is computed over the whole policy document,
// including PolicyID, PolicyName and PolicyVersion, so a holder of the
// document can recompute it (--policy). Field order is fixed: it is
// part of the EPA section hash.
type PolicyGate struct {
	PolicyID           string `json:"policy_id"`
	PolicyName         string `json:"policy_name"`
	PolicyVersion      string `json:"policy_version"`
	PolicyHash         string `json:"policy_hash"`
	Outcome            string `json:"outcome"`
	FiredRuleID        string `json:"fired_rule_id"`
	DecisionReasonCode string `json:"decision_reason_code"`
	EvaluationHash     string `json:"evaluation_hash"`

	// Source names who wrote the policy, and is set on records from
	// verifier v0.20.0 on, with the three fields after it. DocumentHash
	// covers the exact text, explanations included, which PolicyHash
	// leaves out. ActivationHash is the change record the run happened
	// under. Inputs are the values the rules read, so a reader can run
	// them again.
	Source         string        `json:"source,omitempty"`
	DocumentHash   string        `json:"document_hash,omitempty"`
	ActivationHash string        `json:"activation_hash,omitempty"`
	Inputs         *PolicyInputs `json:"inputs,omitempty"`
	// SignOffRequired seals that the rule that allowed the run requires a
	// person's sign-off on its result (round 59, N17), so the record alone
	// shows it. Present only when true, so every record sealed before it
	// hashes as it did.
	SignOffRequired bool `json:"signoff_required,omitempty"`
}

type EnvSnapshot struct {
	Time      string `json:"time"`   // RFC3339
	Region    string `json:"region"` // e.g. "fly:iad", "self-host"
	OS        string `json:"os"`     // "linux", "darwin"
	GoVersion string `json:"go_version"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 5. EFA, Execution Flow Artifact
// ─────────────────────────────────────────────────────────────────────────────

// EFA describes the per-kernel execution chain (DSE, TOK, DSC, NREP,
// AIVP, DCAE, six steps in canonical order).
type EFA struct {
	Kind          string        `json:"kind"` // "verdifax.artifact.efa.v1"
	Steps         []ExecStep    `json:"steps"`
	Deterministic bool          `json:"deterministic"`
	FailClosed    bool          `json:"fail_closed"`
	Hash          string        `json:"hash"`
	Seal          SealReference `json:"seal"`
}

type ExecStep struct {
	StepIndex   int    `json:"step_index"`
	Kernel      string `json:"kernel"`       // "DSE", "TOK", ...
	ExecutionID string `json:"execution_id"` // matches manifest.ExecutionIDs[i]
	Status      string `json:"status"`       // "ok" | "halt"
}

// ─────────────────────────────────────────────────────────────────────────────
// 6. AER, Attestation Execution Record
// ─────────────────────────────────────────────────────────────────────────────

// AER describes the post-execution result record.
type AER struct {
	Kind         string         `json:"kind"` // "verdifax.artifact.aer.v1"
	EnvelopeID   string         `json:"envelope_id"`
	SequenceID   string         `json:"sequence_id"`
	ExecutionIDs []string       `json:"execution_ids"` // 6 entries, canonical order
	FinalState   string         `json:"final_state"`   // "committed" | "halted"
	Decision     DecisionRecord `json:"decision"`
	Hash         string         `json:"hash"`
	Seal         SealReference  `json:"seal"`
}

type DecisionRecord struct {
	Source string `json:"source"` // "caller_attested" | "self_attested_deterministic"
	Kind   string `json:"kind,omitempty"`
	Result string `json:"result,omitempty"`
	Note   string `json:"note,omitempty"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 7. TRANSCRIPT (L7)
// ─────────────────────────────────────────────────────────────────────────────

// Transcript is the L7 transcript artifact: the Fiat-Shamir transcript
// over which the ZKSP proof is computed. The full transcript bytes are
// not stored in the audit bundle (they can be many KB); only the hash,
// shape metadata, and a short scaffold note for the Phase 6 upgrade.
type Transcript struct {
	Kind           string        `json:"kind"`             // "verdifax.artifact.transcript.v1"
	ProofHashInput string        `json:"proof_hash_input"` // the hash that fed L7
	TranscriptHash string        `json:"transcript_hash"`  // computed by ZKSP
	Scaffold       ScaffoldNote  `json:"scaffold"`
	Hash           string        `json:"hash"`
	Seal           SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 8. HARDWARE ATTESTATION (L8)
// ─────────────────────────────────────────────────────────────────────────────

// HardwareAttestation is the L8 hardware-attestation artifact. In the
// current build this is the policy-scaffold record described in
// PHASE5_HARDWARE_REQUIREMENTS.md; the real TPM2 / SEV-SNP quote lands
// in Phase 7. The audit bundle is honest about this.
type HardwareAttestation struct {
	Kind                 string   `json:"kind"`             // "verdifax.artifact.hw_attestation.v1"
	AttestationMode      string   `json:"attestation_mode"` // "policy_scaffold" | "tpm2" | "sev_snp"
	EnclaveMeasurement   string   `json:"enclave_measurement"`
	FirmwareClass        string   `json:"firmware_class"`
	SecureBootState      string   `json:"secure_boot_state"`
	ExecutionEnvironment string   `json:"execution_environment"`
	PCRSelection         string   `json:"pcr_selection"`
	Tier4Blockers        []string `json:"tier4_blockers"`

	// SEV-SNP evidence, present only in "sev_snp" mode (shipped
	// 2026-07-17). These fields are NOT part of the artifact's hash
	// preimage; their integrity is far stronger: the quote is signed
	// by AMD silicon and this verifier re-checks that signature, the
	// pinned chain, and the run binding from these raw bytes.
	Platform         string             `json:"platform,omitempty"`
	QuoteB64         string             `json:"quote_b64,omitempty"`
	VLEKCertPEM      string             `json:"vlek_cert_pem,omitempty"`
	CertChainPEM     string             `json:"cert_chain_pem,omitempty"`
	ReportDataHex    string             `json:"report_data_hex,omitempty"`
	ReportDataRecipe string             `json:"report_data_recipe,omitempty"`
	Verification     *SevSnpVerifyClaim `json:"verification,omitempty"`

	Scaffold ScaffoldNote  `json:"scaffold"`
	Hash     string        `json:"hash"`
	Seal     SealReference `json:"seal"`
}

// SevSnpVerifyClaim mirrors the orchestrator's recorded verification
// result. This tool treats it as a CLAIM only, and re-verifies the
// quote itself from the raw evidence above.
type SevSnpVerifyClaim struct {
	Platform              string `json:"platform"`
	RootFingerprintSHA256 string `json:"root_fingerprint_sha256"`
	ChainVerified         bool   `json:"chain_verified"`
	SignatureVerified     bool   `json:"signature_verified"`
	ReportDataBound       bool   `json:"report_data_bound"`
	SigningKeyType        string `json:"signing_key_type"`
	ReportVersion         uint32 `json:"report_version"`
	MeasurementHex        string `json:"measurement_hex"`
	ReportIDHex           string `json:"report_id_hex"`
	CurrentTCBHex         string `json:"current_tcb_hex"`
	ReportedTCBHex        string `json:"reported_tcb_hex"`
	ReportDataHex         string `json:"report_data_hex"`
	VLEKLeafSHA256        string `json:"vlek_leaf_sha256"`
	// The guest policy (%016x of the report's POLICY) and the privilege
	// level the report was requested at, sealed from round 63 on; older
	// records carry neither and are read from the report alone (N29).
	PolicyHex string  `json:"policy_hex,omitempty"`
	VMPL      *uint32 `json:"vmpl,omitempty"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 9. LEAKAGE BUNDLE (L9)
// ─────────────────────────────────────────────────────────────────────────────

type LeakageBundle struct {
	Kind                   string   `json:"kind"` // "verdifax.artifact.leakage.v1"
	ConstantTimeCompliant  bool     `json:"constant_time_compliant"`
	TimingVarianceObserved bool     `json:"timing_variance_observed"`
	Mitigations            []string `json:"mitigations"`
	// Scaffold flags the two booleans as design declarations of the
	// deterministic scheduler rather than per-run measurements.
	// Present in bundles sealed from orchestrator b604027 on; the
	// zero value in older bundles simply renders no flag. Outside
	// the section's canonical hash, like ZKSP's note.
	Scaffold ScaffoldNote  `json:"scaffold"`
	Hash     string        `json:"hash"`
	Seal     SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 10. ZKSP BINDING
// ─────────────────────────────────────────────────────────────────────────────

type ZkspBinding struct {
	Kind               string        `json:"kind"` // "verdifax.artifact.zksp_binding.v1"
	ProvingSystem      string        `json:"proving_system"`
	VerificationStatus string        `json:"verification_status"` // "SCAFFOLD_R1CS_HASH_FACADE" | legacy "VERIFIED_SOUND_COMPLETE_ZK" | ...
	BindsTo            []string      `json:"binds_to"`            // ["envelope_id", "aer_hash", "program_id", "registry_record_hash"]
	Scaffold           ScaffoldNote  `json:"scaffold"`
	Hash               string        `json:"hash"`
	Seal               SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 11. MIGRATION TOKEN
// ─────────────────────────────────────────────────────────────────────────────

type MigrationToken struct {
	Kind        string        `json:"kind"` // "verdifax.artifact.migration_token.v1"
	FromVersion string        `json:"from_version"`
	ToVersion   string        `json:"to_version"`
	StateHash   string        `json:"state_hash"`
	Hash        string        `json:"hash"`
	Seal        SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 12. REPLAY FINGERPRINT
// ─────────────────────────────────────────────────────────────────────────────

type ReplayFingerprint struct {
	Kind                string        `json:"kind"` // "verdifax.artifact.replay.v1"
	DeterministicInputs []string      `json:"deterministic_inputs"`
	ExpectedOutputHash  string        `json:"expected_output_hash"`
	Hash                string        `json:"hash"`
	Seal                SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 13. POTE PROOF
// ─────────────────────────────────────────────────────────────────────────────

// PoteProof is the Proof-of-Temporal-Execution artifact. When the run
// was anchored to a real Sigstore Rekor transparency log, the fields
// below LedgerBackend = "rekor" carry the cryptographic substance that
// makes this artifact a real PoTE (Rekor's signed checkpoint plus
// integrated time is the textbook definition of a transparency-log
// proof of temporal execution). When the run was sealed in mock-ledger
// mode (dev/test environments), those fields are empty and the
// Scaffold flag stays set.
//
// Hash backward compatibility: the canonical hash preimage is
// intentionally unchanged from v0 (proof_type + execution_trace_hash +
// log_entry_id). The new Rekor temporal fields appear in the JSON for
// reviewer-visible evidence but are NOT bound into pote.Hash. The
// bundle as a whole still binds them via RekorAnchor (which IS in the
// manifest hash), so an attacker cannot substitute a different
// integrated_time without invalidating the manifest. A v2 preimage
// that binds the temporal claim directly into pote.Hash is tracked as
// follow-up work.
type PoteProof struct {
	Kind               string `json:"kind"` // "verdifax.artifact.pote.v1"
	ProofType          string `json:"proof_type"`
	ExecutionTraceHash string `json:"execution_trace_hash"`
	LogEntryID         string `json:"log_entry_id"` // rekor entry

	// Rekor temporal evidence (populated when LedgerBackend = "rekor",
	// omitted entirely otherwise so mock-mode JSON stays clean).
	LedgerBackend        string `json:"ledger_backend,omitempty"`
	LedgerLogID          string `json:"ledger_log_id,omitempty"`          // Rekor tree id (which log instance)
	IntegratedTime       int64  `json:"integrated_time,omitempty"`        // Rekor-attested seconds-since-epoch
	SignedEntryTimestamp string `json:"signed_entry_timestamp,omitempty"` // Rekor's ECDSA signature over the timestamp + entry
	LedgerCheckpoint     string `json:"ledger_checkpoint,omitempty"`      // signed tree-head at sealing

	Scaffold ScaffoldNote  `json:"scaffold"`
	Hash     string        `json:"hash"`
	Seal     SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// 14. FINAL VFA
// ─────────────────────────────────────────────────────────────────────────────

type FinalVFA struct {
	Kind                string        `json:"kind"` // "verdifax.artifact.final_vfa.v1"
	EnvelopeHash        string        `json:"envelope_hash"`
	TransportHash       string        `json:"transport_hash"`
	EpaHash             string        `json:"epa_hash"`
	EfaHash             string        `json:"efa_hash"`
	AerHash             string        `json:"aer_hash"`
	TranscriptHash      string        `json:"transcript_hash"`
	HardwareAttestHash  string        `json:"hardware_attestation_hash"`
	LeakageBundleHash   string        `json:"leakage_bundle_hash"`
	ZkspBindingHash     string        `json:"zksp_binding_hash"`
	MigrationTokenHash  string        `json:"migration_token_hash"`
	ReplayFingerprint   string        `json:"replay_fingerprint"`
	PoteProofHash       string        `json:"pote_proof_hash"`
	IndependentVerified bool          `json:"independent_verified"`
	Hash                string        `json:"hash"`
	Seal                SealReference `json:"seal"`
}

// ─────────────────────────────────────────────────────────────────────────────
// AuditBundle, the top-level artifact that wraps all 14 canonical artifacts.
// ─────────────────────────────────────────────────────────────────────────────

// AuditBundle is the complete Verdifax Audit Projection record for a
// single run. It is what the new GET /runs/{id}/artifacts endpoint
// returns and what the dashboard / PDF renderers consume.
type AuditBundle struct {
	Kind          string `json:"kind"` // "verdifax.audit_bundle.v1"
	SchemaVersion string `json:"schema_version"`

	RunID        int    `json:"run_id"`
	Status       string `json:"status"`
	ManifestHash string `json:"manifest_hash"`
	GeneratedAt  string `json:"generated_at"` // RFC3339

	// The 14 canonical artifacts, in canonical order.
	Payload             Payload             `json:"payload"`
	Envelope            Envelope            `json:"envelope"`
	Transport           Transport           `json:"transport"`
	EPA                 EPA                 `json:"epa"`
	EFA                 EFA                 `json:"efa"`
	AER                 AER                 `json:"aer"`
	Transcript          Transcript          `json:"transcript"`
	HardwareAttestation HardwareAttestation `json:"hardware_attestation"`
	LeakageBundle       LeakageBundle       `json:"leakage_bundle"`
	ZkspBinding         ZkspBinding         `json:"zksp_binding"`
	MigrationToken      MigrationToken      `json:"migration_token"`
	ReplayFingerprint   ReplayFingerprint   `json:"replay_fingerprint"`
	PoteProof           PoteProof           `json:"pote_proof"`
	FinalVFA            FinalVFA            `json:"final_vfa"`

	// Five extension categories that turn the bundle into a complete
	// auditor-ready record. Each is optional at the protocol level ,
	// callers that don't supply one get an honest "not declared" record
	// rather than fabricated data. SystemProvenance is server-detected.
	RequestSubstance       RequestSubstance       `json:"request_substance"`
	AuthorizationChain     AuthorizationChain     `json:"authorization_chain"`
	RegulatoryScaffolding  RegulatoryScaffolding  `json:"regulatory_scaffolding"`
	CausalGraph            CausalGraph            `json:"causal_graph"`
	SystemProvenance       SystemProvenance       `json:"system_provenance"`
	ReproducibilityContext ReproducibilityContext `json:"reproducibility_context"`

	// ReproducibilityContextAbsent is true when the record carries no
	// reproducibility_context key at all, as records sealed before
	// ReproducibilityContextAdded do. DecodeBundleStrict sets it; it is
	// never part of the record.
	ReproducibilityContextAbsent bool `json:"-"`

	// RekorAnchor carries the Sigstore Rekor inclusion-proof evidence
	// for runs sealed under LedgerBackend == "rekor". When the
	// orchestrator is running in mock-ledger mode the field is the
	// zero value (Backend == "mock", InclusionPath empty); the
	// verifier interprets that as "no public-log claim made for this
	// run" and skips the offline Rekor verification check.
	//
	// When Backend == "rekor", the verifier passes the contents of
	// this field to internal/rekorverify.VerifyAnchor() to confirm
	// offline that the leaf hash is committed under a Rekor-signed
	// root, with no network access required.
	RekorAnchor RekorAnchor `json:"rekor_anchor"`

	// AivpT4 carries the governance evidence for runs that
	// passed through Stage 3.7 (AIVP). For runs that ran with
	// AivpOutcome == "release" the section records the PIA hash, the
	// adapter that produced the decision, and the §0 hash of the AI
	// output text governed. For runs that halted at AIVP the
	// HaltReceiptHash points to the sealed AivpT4HaltReceipt
	// retrievable via /runs/{id}/aivp-t4-halt-receipt.
	//
	// Empty (zero-valued, Outcome == "skipped") for runs that didn't
	// engage AIVP, either because the orchestrator wasn't wired
	// for it (pre-Phase-13) or because the caller didn't declare an
	// AI output to govern.
	AivpT4 AivpT4Section `json:"aivp_t4"`

	// Nrep carries the Phase-15 Ed25519 actor-signing evidence. For
	// authenticated runs this section holds the API key holder's
	// stable actor identity, base64-encoded Ed25519 public key, and
	// signature over the canonical preimage (see internal/nrep). For
	// anonymous (open-mode) runs all three fields are empty ,
	// "skipped" as a legitimate state, mirroring the manifest. The
	// signature itself is verifiable by anyone holding the public
	// key plus the run's envelope_id and aer_hash; no Verdifax
	// cooperation required.
	Nrep NrepSection `json:"nrep"`

	// FormalVerification binds the bundle to a pinned Lean 4 proof
	// development (repo, commit, toolchain, theorem list, audited
	// axiom footprint, honest scope statement). Extension section:
	// absent (zero-valued, Kind == "") in bundles produced before the
	// section shipped; absence means "no formal-verification claim
	// made for this run", not a failure. When present, the verifier
	// recomputes Hash from the section's contents and checks
	// ManifestHash matches the bundle's manifest hash.
	FormalVerification FormalVerification `json:"formal_verification,omitempty"`

	// NrepSectionHash and ScaffoldFlagsHash are the anchored sealing
	// digests (2026-10-15): recomputable from this bundle's own
	// section contents (sealing.go) and bound inside the version-3
	// ledger leaf, so the actor section and the scaffold flags
	// cannot be rewritten offline without breaking the anchored
	// leaf. RuntimeTimingHash is bundle-sealed only, by design:
	// per-run timings in the leaf would break replay determinism.
	// All empty in bundles sealed before leaf v3, and their absence
	// is reported, never silently accepted.
	NrepSectionHash   string        `json:"nrep_section_hash,omitempty"`
	ScaffoldFlagsHash string        `json:"scaffold_flags_hash,omitempty"`
	RuntimeTimingHash string        `json:"runtime_timing_hash,omitempty"`
	RuntimeTiming     []StageTiming `json:"runtime_timing,omitempty"`

	// PreAnchor is the anchored table (leaf v5): every deterministic
	// pre-anchor value by frozen name. Its digest is bound inside the
	// version-5 ledger leaf, and every entry is cross-checked against
	// the section that displays it. Empty in pre-v5 bundles, which
	// verifiers report as partial anchor coverage.
	PreAnchor       []PreAnchorEntry `json:"pre_anchor,omitempty"`
	PreAnchorDigest string           `json:"pre_anchor_digest,omitempty"`
	AttestedDigest  string           `json:"attested_digest,omitempty"`

	// ExecutionRecord discloses the preimage of the run's attestation
	// execution record (aer.v1) and its proof (proof.v1), so a verifier
	// recomputes both from this bundle alone; see execution_record.go.
	// Absent (nil) in bundles sealed before v1.9. Its AerHash must equal
	// FinalVFA.AerHash, which the bundle hash covers, so editing any
	// disclosed field breaks either the recomputation or that equality.
	ExecutionRecord *ExecutionRecord `json:"execution_record,omitempty"`

	// BundleHash seals the audit bundle itself (independent of the
	// manifest hash).
	BundleHash string `json:"bundle_hash"`

	// BundleAnchor is the run's second public-log entry, anchoring the
	// complete sealed record (see bundle_anchor.go for the recipe).
	// Absent (nil) on records sealed before it shipped and on runs
	// whose second submission failed; verifiers then report that the
	// descriptive sections are bundle-sealed, not anchored.
	BundleAnchor *BundleAnchor `json:"bundle_anchor,omitempty"`
}

// FormalVerification is the audit-bundle record of the machine-checked
// Lean 4 proof development pinned by the orchestrator at build time.
// The Scope field carries the producer's honest-boundary statement
// (model-level verification; no zero-knowledge claim) verbatim.
type FormalVerification struct {
	Kind           string   `json:"kind"` // "verdifax.formal_verification.v1"
	Repo           string   `json:"repo"`
	CommitSHA      string   `json:"commit_sha"`
	Toolchain      string   `json:"toolchain"`
	Modules        []string `json:"modules"`
	Theorems       []string `json:"theorems"`
	AxiomFootprint string   `json:"axiom_footprint"`
	Scope          string   `json:"scope"`
	ManifestHash   string   `json:"manifest_hash"`
	Hash           string   `json:"hash"`
}

// NrepSection is the audit-bundle representation of one Phase-15
// NREP signing pass. Mirrors the manifest's NrepActorID +
// NrepActorPublicKey + NrepSignature fields.
//
// All three fields are empty for anonymous (open-mode) runs and for
// runs that halted before AER was built (NREP signs after AER, so
// pre-AER halts produce no signature). A truly empty NREP section
// is a legitimate state, verifiers must NOT treat empty fields as
// "skipped means valid"; they signal "no actor signature claimed"
// and the run's authority must be established by surrounding-system
// audit logs.
type NrepSection struct {
	// ActorID is the API key holder's stable identifier. Empty when
	// no actor signature was claimed (anonymous run, pre-Phase-15
	// run, or run halted before NREP stage).
	ActorID string `json:"actor_id"`

	// PublicKey is base64-std of the actor's 32-byte Ed25519 public
	// key. Empty when ActorID is empty.
	PublicKey string `json:"public_key"`

	// Signature is base64-std of the 64-byte Ed25519 signature over
	// "verdifax.nrep.v1" || envelope_id || aer_hash || actor_id ||
	// run_clock. Verified by this tool's verifyNrepSignature using
	// the PublicKey above, the bundle's envelope_id + aer_hash, and
	// SignedAt below as the run_clock. Empty when ActorID is empty.
	Signature string `json:"signature"`

	// SignedAt is the run_clock the signature covers, preserved
	// verbatim so the preimage can be rebuilt offline. The signature
	// itself binds it, so tampering here fails verification rather
	// than any hash. Empty in bundles sealed before the field
	// shipped; those signatures are real but not offline-verifiable,
	// and the check reports that state distinctly from pass or fail.
	SignedAt string `json:"signed_at,omitempty"`

	// RequestSignature is the customer's own signature over the request,
	// made on the customer's machine with a key Verdifax never holds.
	// Absent on every run that was not signed this way.
	RequestSignature *RequestSignature `json:"request_signature,omitempty"`

	// Job places this run in a job map. Absent on every run outside a job.
	Job *JobLink `json:"job,omitempty"`

	// AccountID names the account whose key requested the run, a label
	// Verdifax assigned, not a verified company identity. Empty on records
	// sealed before accounts existed, which then hash as before.
	AccountID string `json:"account_id,omitempty"`
}

// RequestSignature records who requested a run. It covers the request,
// so it was made before the run existed and says nothing about whether
// the key holder accepted the outcome. The signed bytes are
// RequestSignaturePreimage over the envelope's own values.
type RequestSignature struct {
	PublicKey string `json:"public_key"` // base64-std, 32-byte Ed25519 key
	Signature string `json:"signature"`  // base64-std, 64-byte Ed25519 signature
	SignedAt  string `json:"signed_at"`  // RFC 3339, set by the signer
	Nonce     string `json:"nonce"`      // 32 lowercase hex characters, set by the signer

	// Version is empty on a version 1 signature, which covers the payload,
	// program, route and registry record. Version 2 covers the exact signed
	// bytes of the whole request, through BodyHash.
	Version      string `json:"version,omitempty"`
	BodyHash     string `json:"body_hash,omitempty"`
	AiOutputHash string `json:"ai_output_hash,omitempty"`

	// PayloadTextHash is the lowercase hex SHA-256 of the exact payload text
	// the server checked the signature against. The signer signs the hash
	// of the text it sent; the envelope's payload_hash is the hash of the
	// payload in canonical form, which differs for JSON not written in that
	// form. When set, the signed bytes are rebuilt with it in place of the
	// envelope's payload_hash. Absent on records sealed before it.
	PayloadTextHash string `json:"payload_text_hash,omitempty"`
}

// fields is the signature's fixed form for hashing. A version 1 signature
// keeps its four fields, so its records hash exactly as before; the payload
// text hash joins under its own label only when present, so a signature
// sealed without it hashes as before.
func (r *RequestSignature) fields() []string {
	out := []string{r.PublicKey, r.Signature, r.SignedAt, r.Nonce}
	if r.Version != "" {
		out = append(out, r.Version, r.BodyHash, r.AiOutputHash)
	}
	if r.PayloadTextHash != "" {
		out = append(out, "payload_text_hash", r.PayloadTextHash)
	}
	return out
}

// SignedPayloadHash is the payload hash the signature covers: the payload
// text hash when the record seals one, else the envelope's payload hash.
func (r *RequestSignature) SignedPayloadHash(envelopePayloadHash string) string {
	if r.PayloadTextHash != "" {
		return r.PayloadTextHash
	}
	return envelopePayloadHash
}

// SectionHash digests the actor section, with the request signature and job
// appended only when the run carries them, so other records hash exactly as
// before.
func (n NrepSection) SectionHash() string {
	if n.RequestSignature == nil && n.Job == nil && n.AccountID == "" {
		return ComputeNrepSectionHash(n.ActorID, n.PublicKey, n.Signature, n.SignedAt)
	}
	fields := []string{n.ActorID, n.PublicKey, n.Signature, n.SignedAt}
	if n.RequestSignature != nil {
		fields = append(fields, n.RequestSignature.fields()...)
	}
	if n.Job != nil {
		// Round 71, N77: with the refusal the step was sent again after,
		// under its label, only when the server stated one.
		fields = append(fields, n.Job.SealedFields()...)
	}
	if n.AccountID != "" {
		fields = append(fields, "account", n.AccountID)
	}
	return nullJoinHash(nrepSectionDomain, fields...)
}

// RequestSignaturePreimage is what a request signature signs. Fields are
// joined with single 0x00 bytes so no value can run into the next.
func RequestSignaturePreimage(payloadHash, programID, routeID, registryRecordHash, signedAt, nonce string) []byte {
	return []byte(strings.Join([]string{"verdifax.request.v1", payloadHash, programID, routeID,
		registryRecordHash, signedAt, nonce}, "\x00"))
}

// AivpT4Section is the audit-bundle representation of one AIVP
// governance pass. Mirrors the manifest's six AIVP fields plus the
// halt-receipt hash (when applicable) into a single canonical record.
//
// The §0 invariants this section preserves:
//
//   - PiaHash is the canonical governance seal, anyone holding
//     the AI output text plus the AIVP binary can recompute this
//     hash and confirm it matches.
//   - AiOutputHash is the §0 SHA-256 of the input text the governance
//     pipeline ran on, computed Go-side and bound into the manifest
//     so the chain-of-custody extends from caller input through halt
//     without storing the raw text.
//   - AdapterID names which model adapter produced the decision
//     ("mock-claude", "live-claude-api", or future identifiers) so
//     verifiers can scope their trust evaluation appropriately ,
//     mock-mode runs should not be presented to third parties as
//     evidence of real-model governance.
type AivpT4Section struct {
	// Outcome is one of "release", "halted", "skipped". Mirrors the
	// manifest's AivpOutcome field.
	Outcome string `json:"outcome"`

	// PiaHash is the §0 SHA-256 hex of the canonical AIVP
	// governance preimage. 64 lowercase hex characters when AIVP
	// ran; empty when Outcome == "skipped".
	PiaHash string `json:"pia_hash"`

	// AdapterID names the model adapter that produced the decision.
	// "mock-claude" / "live-claude-api" / future identifiers. Empty
	// when Outcome == "skipped".
	AdapterID string `json:"adapter_id"`

	// AiOutputHash is the §0 SHA-256 hex of the AI output text the
	// governance pipeline ran on. Empty string when the caller didn't
	// declare an AI output (Outcome == "release" with empty hash) or
	// when AIVP was skipped entirely.
	AiOutputHash string `json:"ai_output_hash"`

	// Decision is the lowercase decision kind. "release" on allow;
	// "deny" / "halt" / "defer" on halt outcomes. Empty when Outcome
	// == "skipped".
	Decision string `json:"decision"`

	// HaltReceiptHash is the §0 SHA-256 hex of the sealed
	// AivpT4HaltReceipt artifact. Empty unless Outcome == "halted".
	// When non-empty, the full receipt is retrievable via
	// /runs/{id}/aivp-t4-halt-receipt.
	HaltReceiptHash string `json:"halt_receipt_hash"`

	// Review is what the live AI review did, when one ran on this record:
	// the setup that produced the trace, the trace's hash, the checker,
	// what the policy chose a contradiction finding does, and what the
	// checker found. Absent on records sealed before it existed and on
	// records with no AI output, so their section hash is unchanged.
	Review *AivpReview `json:"review,omitempty"`
}

// AivpReviewFormulaV1 names the review block's form.
const AivpReviewFormulaV1 = "aivp-review.v1"

// AivpReview is the AI review's own record of one answer it read.
//
// The trace is the text the review model wrote about the answer; its nodes
// are its blank-line separated paragraphs. TraceHash is the SHA-256 of that
// text, which the caller keeps, so anyone holding the text re-runs the
// checker named here and confirms the finding offline.
type AivpReview struct {
	Formula              string       `json:"formula"`               // aivp-review.v1
	PromptID             string       `json:"prompt_id"`             // the review instruction, e.g. statements-v1
	Model                string       `json:"model"`                 // the model the review's response named
	TraceHash            string       `json:"trace_hash"`            // SHA-256 hex of the trace text
	CheckerID            string       `json:"checker_id"`            // e.g. keyword-v1
	ContradictionMode    string       `json:"contradiction_mode"`    // halt or record, as the policy chose
	ContradictionOutcome string       `json:"contradiction_outcome"` // clean, halted or recorded
	Finding              *AivpFinding `json:"finding,omitempty"`     // present unless clean
}

// AivpFinding is the contradiction a deterministic checker found: two trace
// nodes, by id, and the opposing terms found in them.
type AivpFinding struct {
	NodeA    string `json:"node_a"`
	NodeB    string `json:"node_b"`
	Term     string `json:"term"`
	Opposite string `json:"opposite"`
}

// RekorAnchor is the public-transparency-log evidence bundled
// alongside the audit artifacts. Mirrors the manifest's
// LedgerInclusionProof + LedgerBackend + LedgerLeafHash + LogEntryID
// for self-contained offline verification.
//
// Empty for mock-ledger runs (Backend = "mock", everything else
// zero-valued). For Rekor-anchored runs every field is populated
// from the response Rekor returned at submit time.
type RekorAnchor struct {
	// Backend identifies the ledger that produced this anchor:
	// "mock" or "rekor". Verifiers dispatch on this field.
	Backend string `json:"backend"`

	// LogEntryID is the numeric Rekor log index as a decimal string
	// (matches the manifest's Stage-7 LogEntryID).
	LogEntryID string `json:"log_entry_id"`

	// LogID is the hex SHA-256 of Rekor's public-key DER. The
	// verifier confirms its embedded Rekor public key produces this
	// same LogID.
	LogID string `json:"log_id"`

	// LeafHashHex is the hex SHA-256 of the canonical leaf bytes
	// committed to Rekor. Anyone reading the bundle can recompute the
	// leaf bytes from the manifest's envelope_id + aer_hash +
	// zksp_binding_hash and confirm they hash to this value.
	//
	// That sentence described an intention for months rather than a
	// behaviour. This verifier proved the leaf was in Rekor's tree and
	// never asked whether it was THIS run's leaf, so a bundle naming a
	// genuine but unrelated Rekor entry verified cleanly. leafbinding.go
	// now performs the recomputation the sentence promises.
	LeafHashHex string `json:"leaf_hash"`

	// InputNonce is the per-run nonce mixed into the leaf preimage,
	// distinguishing the v2 leaf form from v1.
	//
	// Zero means the bundle predates the nonce and used the v1 preimage.
	// The verifier selects the form from this value rather than assuming
	// v2, because assuming v2 would report every legacy bundle as forged,
	// which is a worse error than the one being corrected.
	// Serialized as a STRING by producers from 2026-10-15 (round
	// five): the nanosecond nonce exceeds JavaScript's exact-integer
	// range, so JSON.parse and jq silently rounded it and then this
	// verifier reported tampering on untouched bundles. FlexInt64
	// accepts both the legacy number form and the string form.
	InputNonce FlexInt64 `json:"input_nonce,omitempty"`

	// EntryBody is the base64-encoded canonical JSON of the
	// hashedrekord entry exactly as Rekor stored it. Required for
	// RFC 6962 Merkle inclusion-proof recomputation; the tree leaf
	// hash is SHA-256(0x00 || base64decode(body)). Empty for
	// backend == "mock".
	EntryBody string `json:"entry_body,omitempty"`

	// LogIndex is the leaf's 0-based position inside the CURRENT
	// SHARD's Merkle tree, the value the inclusion proof is verified
	// against.
	//
	// It is NOT the numeric form of LogEntryID, which this comment
	// claimed until 2026-09-08. rekor.sigstore.dev is sharded:
	// LogEntryID is the global index across all shards (what
	// search.sigstore.dev resolves) and LogIndex is the in-shard
	// position, smaller by exactly the size of the prior shards. The
	// wrong sentence here led a reader to conclude the two fields
	// disagreed and to "fix" a working link, so the distinction is now
	// spelled out where the confusion started.
	LogIndex int64 `json:"log_index"`

	// TreeSize is the total number of leaves in the Rekor tree at
	// the time this proof was issued.
	TreeSize int64 `json:"tree_size"`

	// RootHashHex is the claimed Merkle root hex SHA-256 the inclusion
	// proof recomputes to.
	RootHashHex string `json:"root_hash"`

	// InclusionPath is the ordered list of hex sibling hashes the
	// verifier walks from leaf up to root.
	InclusionPath []string `json:"inclusion_path"`

	// Checkpoint is the c2sp.org/tlog-checkpoint signed note over
	// (root_hash, tree_size). The verifier checks this signature
	// against the embedded Rekor public key.
	Checkpoint string `json:"checkpoint"`

	// SignedEntryTimestamp is the per-entry Rekor signature (SET).
	SignedEntryTimestamp string `json:"signed_entry_timestamp"`

	// IntegratedTime is the unix epoch seconds at which Rekor
	// integrated the leaf into the tree.
	IntegratedTime int64 `json:"integrated_time"`
}

// PreAnchorEntry is one row of the anchored pre-anchor table.
type PreAnchorEntry struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// FlexInt64 unmarshals from a JSON number or a JSON string, and
// marshals as a string, so nanosecond nonces survive JavaScript.
type FlexInt64 int64

func (f *FlexInt64) UnmarshalJSON(b []byte) error {
	t := strings.Trim(string(b), "\"")
	if t == "" || t == "null" {
		*f = 0
		return nil
	}
	// Error model of this binary: a CLI whose failures are the report
	// itself. The parse error travels up into json.Unmarshal's error,
	// which main surfaces verbatim to the user; there is no logger in
	// this binary and nothing to log to.
	v, parseErr := strconv.ParseInt(t, 10, 64)
	if parseErr != nil {
		return fmt.Errorf("input_nonce: %w", parseErr)
	}
	*f = FlexInt64(v)
	return nil
}

func (f FlexInt64) MarshalJSON() ([]byte, error) {
	return []byte(`"` + strconv.FormatInt(int64(f), 10) + `"`), nil
}
