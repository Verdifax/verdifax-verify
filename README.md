# verdifax-verify

[![OpenSSF Best Practices](https://www.bestpractices.dev/projects/15320/badge)](https://www.bestpractices.dev/projects/15320)

`verdifax-verify` is the standalone, independent verifier for Verdifax
audit bundles. It reads a bundle JSON file (or stdin), recomputes every
section hash, the bundle hash, the pre-anchor table digest and the
anchored ledger leaf from the bundle's own content, and compares each
against the recorded value to detect tampering. It also confirms that
every section is bound to the same manifest hash. The run's public-log
anchor binds its identity values and, for version-5 bundles, a 33-value
pre-anchor table. From v0.10.0 a bundle may also carry a complete-record
anchor (`bundle_anchor`), a second public-log entry that binds every
section of the record; bundles without one have their descriptive
sections sealed inside the bundle only. From v0.11.0, records sealed with
the version-6 leaf state inside their anchored values that a
complete-record anchor must exist, so deleting it makes the record FAIL
instead of reading as partial coverage. From v0.12.0, every public-log
entry must be logged by a published Verdifax log-signing key, and its
anchoring time and entry number are authenticated by the log's signed
entry timestamp. See
[What this verifier proves](#what-this-verifier-proves-and-doesnt-prove). The manifest hash
itself is not recomputed here: its preimage includes fields held only
in the orchestrator's stored manifest, which the orchestrator re-derives
server-side for authenticated callers at `GET /runs/{id}/verify`. To
show the formula, production run 249's full manifest preimage is
published as `testdata/manifest-vectors/run-249-manifest-preimage.json`: its 67
parts, joined with `.`, hash to run 249's manifest hash, the last part
recomputes from the execution record fields, only the leading domain
tag contains a dot, and the parts include the bundle's envelope id,
public-log leaf and entry, and actor fields
(`round21_manifest_test.go`).

It is the offline-verification path for Verdifax bundles: given just a
bundle file, this binary decides whether the evidence is internally
consistent. Verification itself makes no network calls, needs no
Verdifax credentials, and places no trust in the Verdifax API server:
the Sigstore Rekor inclusion proof is checked offline against a Rekor
public key embedded in the binary, and the entries' signers against the
published Verdifax log-signing keys also embedded in it
([Log-signing keys](#log-signing-keys)). That makes those keys, which
Verdifax holds, part of what a passing verdict relies on. The one
network operation is
optional input retrieval: passing an `http://` or `https://` URL instead
of a file path makes the binary fetch the bundle with a single GET
request (30 second timeout, 32 MiB cap) before verifying it exactly as
it would a local file. Pass a file path or stdin to keep the whole run
offline.

## License

The Clear BSD License (SPDX `BSD-3-Clause-Clear`), see
[`LICENSE`](./LICENSE), from v0.5.0. Releases through v0.4.0 were
published under MIT and remain available under it. The Clear BSD
License is as permissive as MIT for using, copying and modifying the
code, and states explicitly that it grants no patent rights. The
verifier is intentionally open-source so auditors can read the code
that adjudicates evidence.
The verifier produces no attestations of its own; it only checks that
a received bundle is internally consistent.

## Install

### From source

```bash
go install github.com/Verdifax/verdifax-verify@latest
```

Requires Go 1.27 or later. The binary lands at `$(go env GOPATH)/bin/verdifax-verify`.

### Pre-built binaries

Pre-built binaries for Linux and macOS (amd64 and arm64) are attached
to each [GitHub release](https://github.com/Verdifax/verdifax-verify/releases).
There is no pre-built Windows binary; on Windows, build from source with
`go install` as above.

## Usage

```bash
verdifax-verify bundle.json           # verify a file, print human report
cat bundle.json | verdifax-verify     # verify from stdin
verdifax-verify --json bundle.json    # machine-readable JSON output
verdifax-verify --strict bundle.json  # also fail on any scaffold-flagged value
verdifax-verify --policy policy.json bundle.json  # also check a policy document and run its rules on the sealed inputs
verdifax-verify --policy-history history.json     # check a key's chain of policy changes
verdifax-verify --account-policy account-policy.json bundle.json  # also check the account's policy and run its rules
verdifax-verify --account-policy-history account-history.json   # check an account's chain of policy changes
verdifax-verify --aivp-trace trace.txt bundle.json               # re-run the AI review's contradiction check from its trace
verdifax-verify --signoff signoffs.json --approver-key approver.txt bundle.json  # check an approver's sign-off on this record
verdifax-verify --signoff-history signoff-history.json          # check an account's chain of sign-offs
verdifax-verify --signer-key key.txt bundle.json  # also confirm the request was signed by this public key
verdifax-verify --job job-folder/                 # check one job's records and the links between them
verdifax-verify --copy-statement "$STATEMENT" --copy-token TOKEN --copy-signoff signoff.json bundle.json  # check a hosted copy of a hardware record and its sign-off file
verdifax-verify --keys                            # list every key this verifier trusts
verdifax-verify --allow-partial bundle.json       # exit 0 for a record the public log covers only in part
verdifax-verify --tamper-test bundle.json         # change every sealed value one at a time and confirm each change fails
verdifax-verify --tamper-test --recompute-hashes bundle.json  # the same, as a forger who also recomputes every hash the record stores
verdifax-verify --version
```

Flags go before the record path. Since v0.15.1 an argument after the
path is refused with exit code 2 instead of being ignored, so a
misplaced `--policy` can never pass as "checked".

### Exit codes

| Code | Meaning |
|---|---|
| 0 | Every check passed, and the public log covers the complete record (or the input is a receipt, which its entry covers whole). |
| 1 | One or more verification checks failed (or `--strict` + scaffold), including JSON that strict reading refuses as malformed or ambiguous. |
| 2 | The input could not be read (a missing file or a failed download), it was read but could not be decoded as a bundle or receipt, or a flag was given that does not apply to the input's kind (since v0.17.11, instead of being ignored). |
| 3 | Every check passed, but the public log covers only part of the record (a record sealed before leaf v5, or a leaf v5 record without a verified complete-record anchor; a leaf v6 or later record without one fails with exit 1), and `--allow-partial` was not given. Since v0.16.0. With `--job`, also a job with no final step, or since v0.34.0 one with a deleted step. With `--signals` (a feed, and with `--response-times` or `--summary` a response-time report or a period summary), also a feed in which an event has no public-log entry of its own and only a later event's entry commits it. |
| 4 | Every check passed and the complete record is anchored, but its rule requires a person's sign-off and no sign-offs were given: the verdict is `ANCHORED, SIGN-OFF NOT SHOWN`, and `--strict-signoff` was not given. Since v0.32.0. With `--job` (since v0.46.0), nothing in the job failed and one or more of its steps read so: the job reads SIGN-OFF NOT SHOWN (`SIGNOFF_NOT_SHOWN`), whatever the map alone shows. |

A script that treats exit 0 as a pass, with the default flags, accepts
only receipts and complete-record anchored records, and among the records
whose sign-off requirement is sealed or shown by a policy document given,
only those whose required sign-off is shown in force. A record whose
rule requires a sign-off but which was sealed before the server sealed
`signoff_required` (the server release with
verifier v0.31.0), checked without its policy document, exits 0 without
any sign-off shown. Until v0.15.3 a partial record exited 0, although its
descriptive sections, the decision among them, could have been rewritten
together with their hashes.

### `--tamper-test`: a changed record fails

`--tamper-test` changes every value of the record one at a time, empty,
false, zero and null values included (a string gains a character or an
empty one becomes "x", a hash changes its first digit, a number gains
one, a boolean flips, null becomes a string); deletes every key that
holds a value, whole sections and lists included; removes every list
item and appends a copy of each list's last item; and adds an unknown
key to every object. It runs the full verification on every changed
copy. Deleting a key whose value is empty, false, zero or null, or a
section made only of such values, is not tried: a missing value reads as
that value, so the record's meaning does not change. It reports how
many changes it tried and lists any copy that did not fail. It exits 0
only when every change fails, 1 when any change is accepted or the
record itself does not verify, and 2 when the record cannot be read.
On a record whose complete-record anchor is required (successful runs
sealed from run 239 on) every change fails: run 249 in `testdata/round18` takes
1,232 changes and rejects all of them.

On a record without a complete-record anchor, some fields are covered
by no hash, and changing one leaves the record verifying with its
partial-coverage verdict. Since v0.17.5 the normal report lists those
fields on a `Not hash-covered` line (and `--json` lists them as
`uncovered_fields`), found by the same method. The October 2026 hardware
run is such a record: 48 of its paths are uncovered, among them the AI
review summary (`aivp_t4`, which can also be deleted whole), the
attestation's report-data recipe and certificate text, the actor section
(`nrep`), the formal-verification section, the scaffold flags of the
attestation and proof-of-execution sections, the record's status and run
number, the label inside
each section's seal, and the reference hash in the final VFA's seal (the
five category sections' seal copies are compared with each section's
own hash since v0.17.11). Its raw SEV-SNP
report (`quote_b64`), which the verifier checks against AMD's root and
binds to the record's own values, its execution record and its
anchored identity values are covered.

Since v0.17.9 the verifier checks that copies of a value the record
stores more than once agree, and a record whose copies disagree fails,
so a reader of any checked copy reads the value the public-log entry or
AMD's report binds. The copies it checks are the 48 copy groups and one list group listed in
`boundcopies.go`: the envelope identifier in the envelope, transport and
AER sections; each section's sealed hash and its copy in the final VFA
(and, for the envelope, in the transport section); the AER hash in the
final VFA, the proof-of-execution section and the execution record; the
transport, program and payload hashes in the execution record, the
envelope and the payload; the six execution ids in the AER, the EFA
steps and the execution record, with the AIVP kernel's id again as the
PIA hash of the AI-review section; the run entry's number, time, checkpoint and
ledger name again in the proof-of-execution section; the transcript's
input hash (the execution record's proof hash from run 248 on, the AER
hash before it, decided by the record's anchored clock); a SEV-SNP record's measurement, platform and report data
again in its verification block; the sequence id, the record clock,
the manifest hash, the server commit, the migration token's state hash
and the transcript hash each stated twice (the sequence id and the
envelope's hash once more in the execution record's admission, on
`exec.control.v2` records); the caller's attested
decision in the EPA and the AER; and each category section's own hash
in its seal. Round 44 of the external review found
twelve copies the first list missed, so since v0.17.10 a test
enumerates every value the published records store more than once and
fails unless each is one of these groups, is checked another way (the
pre-anchor table, the seals' manifest hash, a section's own hash, the
anchors' inclusion proofs, the AMD report) or is a listed coincidence of
independently declared values with its reason. A SEV-SNP record's
verification block (report version, measurement, report id, TCB values,
report data, signing key type and certificate fingerprints) is compared
with the raw AMD report since v0.17.10, with the section's measurement
and report-data fields, instead of being trusted. A group that compares
nothing under some condition (an anchor that names no public log, an AI
review that did not run, a record without a SEV-SNP report or an
execution record, a record built before run 248) names the field that
decides it as a gate, since v0.17.11, with the value that switches the
group off; a test switches every gate off on every record generation
and requires the public log or AMD's report to catch it, unless that
record already publishes the field as rewritable, and a group that
reads no value for a path the record carries without a declared gate
fails the build. Round 45 of the external review found two groups a
declared field could switch off (the entry copies read the proof
section's own ledger name; a deleted PIA hash was skipped). Three groups describe values the server did not always write equal in its first months, so since v0.17.14 each is compared everywhere except inside the windows, by the time the public log signed the record's first entry (which the log's signed entry timestamp covers), where the server's stored records wrote them differently: the proof section's ledger name and Rekor time for records anchored from 2026-05-05T23:18:36Z to 2026-05-28T20:28:03Z, its checkpoint from 2026-05-05T23:18:36Z to 2026-05-29T14:12:37Z and from 2026-06-03T07:40:00Z to 17:26:01Z, and the PIA hash as the fifth execution id from 2026-05-06T09:40:55Z to 2026-10-02T16:25:46Z. Each window spans a run of consecutive stored records that all wrote the copies differently, found by running the verifier read-only over every record the server has stored, and a test fails if any window switches off copies a genuine fixture wrote equal. Those stored records are private, so the windows cannot be reproduced from public data; of the genuine fixtures in this repository, only run 208 falls inside a window, the PIA window, where its copies differ. v0.17.10 to v0.17.12 compared the groups on every record and so rejected genuine records sealed before those dates, run 208 (June 2, 2026) in `internal/artifacts/testdata` among them; v0.17.13 used one boundary per group, which left run 208's checkpoint copy, written equal, uncompared; v0.17.14 compares it again. Since v0.17.13 a test lists every record and receipt fixture in the repository with the verdict it must earn and fails on any fixture it does not list, and the copy, duplicate and gate tests read every genuine record from that list; since v0.17.14 the forger's rewritable-path count on every genuine fixture is pinned too.

For every change that fails, the report also names the checks that
caught it, since v0.17.7: an internal hash, the first public-log entry,
the complete-record entry, the entries' signer or timestamps, the actor
signature, AMD's report signature, a consistency check, or a record that
no longer decodes. A change can be caught by more than one.

### `--recompute-hashes`: does the public log catch it?

A single edit breaks the hash of the section it sits in, so the
default test shows that some hash covers each field, not that the public
log does. A forger who rewrites a record would also recompute the
hashes stored inside it. With `--tamper-test --recompute-hashes`
(since v0.17.7) the test plays that forger: after each change it
recomputes every hash the record itself determines and stores the new
value wherever the old one appeared, until every internal hash agrees.
What no rewrite can recompute is left as it was: the signed public-log
entry bodies and their timestamps, the actor signature and AMD's signed
report. Editing or deleting a stored hash is not counted, since the
recomputation restores the original record. Since v0.17.9 a change to a
value the record stores more than once is written into every copy that
held the same value, so the copy check is never what stops it. Since
v0.17.11 the forger tries each change in every copy that held the value,
in one copy alone, and in one copy with each gate of its group switched
off, and reports the variant it got furthest with (`--json` names it as
`variant`), so a change that verifies in one copy is never shown as
stopped because its spread form was caught.

Since v0.17.8 each change lands in one tier: stopped by the public log
(the first public-log entry, the complete-record entry, or the entries'
signer or timestamps caught it), stopped by AMD's signed report, refused
by strict reading (an unknown key, or a record that no longer reads as a
bundle, which the verifier refuses before any check), stopped only by
the actor signature, whose keys Verdifax holds, or not stopped. Since
v0.17.9 a change that only an internal hash or a consistency check
rejects, but whose rewritten record still fails, lands in its own tier
(rejected only by checks a rewrite might satisfy, no verifying rewrite
found) instead of not stopped: it is neither shown stopped nor shown
rewritable. "Not stopped" now means the rewritten record verifies. An edit
that no longer decodes, or that only checks a rewrite might satisfy
reject, is retried once with a well-formed value of the
same form (a number gains one, a timestamp a second, a hex or base64
value changes one character within its alphabet), since a forger writes
values the record can hold. The test exits 0 only when every change is
stopped by the public log, AMD's report or strict reading, and `--json`
lists every change with every check that caught it and its tier. A
change caught by several checks counts in the first of the tiers in the
order above (the public log before AMD's report, before strict reading,
before the actor signature).

The report also counts the rewritable paths: the paths where a change
verifies after the rewrite. A path is counted once however many changes
reach it: list indices read as `[]`, an unknown key added to an object
as `<object>.(added key)`, and an item appended to a list as
`<list>[] (appended item)`. `--json` lists them as `rewritable_paths`,
with their number in `rewritable_path_count`.

On every complete public record no change relies on the actor
signature and none is left unstopped: run 249 in `testdata/round18`
takes 1,134 changes; the public log stops 1,006 of them, and strict
reading refuses the other 128, each an unknown key added or the record's
kind removed. On the October 2026 hardware run, which predates the
complete-record anchor, a full rewrite can change 291 of its paths,
among them the decision, as the evidence page states; each is listed
with its rewritten record verifying. Of its other changes, 52 (mostly a
whole section or seal deleted) are rejected only by checks a rewrite
might satisfy, with no verifying rewrite found, and 3 are stopped only
by the actor signature. It cannot change the raw AMD report
or the execution record's inputs that report signs, the measurement,
report id, TCB values and report data the attestation summary states,
the envelope
identifier and the AER and binding seal hashes the public-log entry
binds, any copy of those values elsewhere in the record, or that entry
itself, with one exception: the AI review's PIA hash equals the fifth
execution id only while the review's outcome says the review ran, and
this record binds that outcome nowhere, so a rewrite that declares the
review skipped frees the PIA hash with the rest of the AI review summary
(since v0.17.11 the tool tries that rewrite and lists the path).

### `--strict` mode

By default, the verifier reports scaffold-flagged values (the ZK
transcript, hardware attestation, timing declarations and ZK-state-prover
binding; every hosted-API run carries all four, see
[Verdifax scaffold-gaps documentation](https://docs.verdifax.com/concepts/scaffold-gaps/))
without failing the run. Pass `--strict` to fail verification when any
scaffold flag is set. High-trust environments should always use
`--strict`.

## What this verifier proves and doesn't prove

**Proves:** the bundle is internally consistent: every recorded hash
matches its canonical preimage, so editing a field without also
recomputing the hashes over it fails verification. An editor who
rewrites the whole bundle can recompute every section hash and the
bundle hash; only the values bound to the public-log anchor, described
below, resist that. A record sealed before 2026-05-11T02:02:16Z has no
reproducibility section and a bundle hash computed without it; since
v0.30.0 the verifier reads it with that recipe, names the recipe in the
report, and accepts it only for a record whose envelope timestamp and,
when it is on the public log, whose log entry are from before then.

**Also proves, since 2026-09-08:** that the Sigstore Rekor entry the
bundle names is *this run's* entry and not someone else's. The verifier
rebuilds the leaf preimage from the bundle's own `envelope_id`,
`aer_hash` and `zksp_binding_hash` (plus `input_nonce` where present)
and confirms it hashes to the anchored leaf.

That check did not exist before. Until then this tool proved two things
separately and never joined them: that the manifest was internally
consistent, and that some leaf was genuinely inside Rekor's tree. A
bundle citing a real Rekor entry belonging to a different run satisfied
both and verified cleanly. It now fails, and the failure is a failure,
not an advisory line.

**Also checks, since v0.47.0:** a record whose execution record names
`control_formula` `exec.control.v2` discloses its admission artifact
(the input hash, the sequence id and the envelope hash, hashed together)
and the nine steps of the run's state machine, from `received` to
`kernels_complete`, each with its own seal. The check
`execution_record_control` recomputes every seal and the record's
`execution_control_hash` from them, and fails the record unless the
steps are that fixed path in order with no halt among them, all carry
the record's anchored clock, and the kernel output id in slot 2 is the
seal of the step that ran the kernels. The admission's sequence id and
envelope hash are copies the copy check compares with the record's
others. A record without `control_formula` was built before then
(`exec.control.v1`) and is read as before.

**Also checks, since v0.48.0:** a record whose execution record carries
`hardware_requirement` discloses the hardware requirement the run ran
under: its `value` (`required`, `not_required`, or `required:` followed
by the hardware platforms it accepts, such as `required:aws-sev-snp`)
and its `source` (`account` when the account's owner chose it,
`default` when the owner had not, `server` when the server required
hardware for every run except a determinism check). The check
`execution_record_hardware_requirement` fails the record when a
required run carries no hardware report, or carries one from a
platform the requirement does not accept; the report itself is checked
against AMD's pinned root as before. The requirement is inside the
anchored record digest (form `verdifax.execution_record.section.v3`),
so removing or changing it after anchoring fails the complete-record
anchor. A record without `hardware_requirement` was built before then,
or is a determinism check's record, which states no hardware requirement,
and is read as before.

**Also knows, since v0.49.0:** the owner's account setting
`setting.skip_gaps_after_clean_handoff` in the account feed (`blocked`
by default, or `allowed`), signed by the owner key's request key like
the other settings. A chain still skips places only through a restore
gap or an interrupted record that names them.

**Also checks, since v0.50.0:** a record whose execution record carries
`program_requirement` discloses the program check the run ran under:
its `value` (`required` or `not_required`) and its `source` (`account`
when the account's owner chose it, `default` when the owner had not,
`server` when the server checked every run against its own program
list). `required` means the server authorized the run before transport
against a program record, and `program_hash` is that record's hash; on
the account's own list each record is added by the owner's signed
`program.registered` and taken away by `program.revoked` in the account
feed. The check `execution_record_program_requirement` fails an unknown
value or source, and a `server` source that does not require a program.
The requirement is inside the anchored record digest (form
`verdifax.execution_record.section.v4`), so removing or changing it
after anchoring fails the complete-record anchor. The account feed also
knows `setting.program_check`, `program.registered` and
`program.revoked`, each signed by the owner key's request key. A record
without `program_requirement` was built before then and is read as
before.

**Also checks, since v0.51.0:** a record without `hardware_requirement`
or `program_requirement` reads as built before that field existed. For
the hosted service's records that reading ends on a date for each field:
December 17, 2026 at 22:30 UTC for `hardware_requirement` and December
21, 2026 at 01:30 UTC for `program_requirement`. A record that the hosted
service's log-signing key (key 3) logged at or after a field's date, by
the public-log time of the run's entry, must carry that field; when it
does not, that field's check (`execution_record_hardware_requirement` or
`execution_record_program_requirement`) fails the record and names both
times. A record logged before a field's date, a record logged by another
key and a record on no public log are read as before.

Since v0.51.0 the verifier also reads `rules_at_seal`. A run reads its
account's hardware requirement and program check when it starts. When one
of them changes while the run is in flight, or the program record the run
named is revoked, the run is sealed under the rules it started with, and
its `run.sealed` event then carries `rules_at_seal`, the rules in force
when it was sealed: `hardware` and `program_check`, each with a `value`
and a `source`, and `program_record` with the value `revoked` when the
program record the run named no longer authorized it by then. An event
sealed with no such change carries no `rules_at_seal`. The field is inside
the run-sealed record's hash, so `--signals` fails a feed in which it was
added, removed or changed after sealing. `--signals` also checks that each
value and source is a known one, and shows the rules on the event's line
and in `--json`. It does not work the rules out again from the setting
changes earlier in the feed.

Since v0.52.0 the receipt of a refused, halted or failed run may carry
`rules_at_seal` too, in its sealed context, whose hash the receipt's
public-log entry binds beside the receipt's own hash. The verifier checks its shape, prints it as `Rules at seal`, and shows
it on the feed event's line. An earlier release fails a receipt, or a feed
with an event, that holds it.

Since v0.52.0 `--signals` also fails an entry in which an optional field is
written out as null or as an empty value. Verdifax leaves a field out when it
has no value, so one that is there was added, although adding it does not
change the entry's hash. Where an empty value has a meaning of its own, only
null is refused. The error names the field.

**Also checks, since v0.7.0, with the honest wording tightened in
v0.7.1:** the Ed25519 actor signature in the bundle's `nrep` section,
rebuilt from this run's `envelope_id`, `aer_hash` and `signed_at` and
validated against the public key the bundle itself supplies. Read that
last clause carefully: because the key comes from the bundle, on records
sealed before the v3 leaf (v0.8.0), whose nrep section is covered by
neither the bundle hash nor the public-log leaf, an attacker can replace
the whole section with a self-consistent one of their own, and this
check cannot tell. A second external review
(2026-10-15) demonstrated exactly that against v0.7.0, which printed
"verified" for a forged identity; v0.7.1 therefore reports a passing
check as CONSISTENT, never verified, and states on every line that the
key is not pinned and the section is not sealed. An invalid signature
still fails the whole verdict, which catches tampering by anyone who
does not bother to re-sign. Pinning keys against a registry remains queued;
until it lands, even a sealed actor line is consistency, not identity.
Bundles sealed before `signed_at` shipped are reported as not
offline-checkable at all.

**Also proves, since v0.8.0:** that the actor section and the scaffold
flags of a version-3 anchored bundle are the ones that were anchored.
The v3 ledger leaf embeds digests of both, and this verifier recomputes
those digests from the bundle's own contents when rebuilding the leaf,
so replacing the actor section or clearing a placeholder flag breaks
the anchored leaf no matter how many unanchored hashes the editor
rewrites; both forgeries demonstrated against v0.7.0 are encoded as
tests and now fail. A sealed actor line reads "consistent and SEALED to
the anchor"; identity still waits on key pinning. Runtime stage timings
(real measurements, new in the same release) are digest-sealed at the
bundle level and reported with their honest boundary: the timing digest
is deliberately NOT in the anchored leaf, because per-run timings there
would break the replay-determinism promise, so an editor who rewrites
timings and digest together is outside what a bundle-level seal can
catch. Pre-v3 bundles report every one of these states explicitly
instead of pretending.

**Also proves, since v0.9.0:** that the 33 values in a version-5
bundle's pre-anchor table are the ones that were anchored. Since
v0.17.11 every row of the table is compared with the value the record
displays for it (the policy gate's outcome when the EPA carries its
block, the run clock the actor signature covers, and the deny-receipt
row, empty in a sealed run, included), checked for its one defined value
(the complete-record requirement and the anchoring window), or named
table-only with its reason (the allow token's hash, which the record
displays nowhere); the rows come from one list the check and the
enumeration test share. The v5 ledger
leaf binds the run's identity values (`envelope_id`, `aer_hash`,
`zksp_binding_hash`, `input_nonce`) and the digest of that table. The
table holds the program and route identifiers, the clock epoch, the
payload hash, the sealed pipeline artifact hashes, the policy-gate
outcome, the AIVP governance fields, the digest of the caller-attested
block (actor, model and attested decision), the actor section and the
scaffold flags, and the verifier checks every entry a section displays
against that section. Bundles sealed before leaf v5 carry no table, and
the verifier reports their anchor coverage as partial. v0.9.0 printed
`FULL PRE-ANCHOR COVERAGE` for a complete v5 table; that wording read as
whole-record coverage, which it was not, and v0.10.0 no longer prints it.

**Not bound to the anchor in a v5 bundle without `bundle_anchor`:** the
descriptive sections. The
AER section's decision record (`aer.decision`), `request_substance`,
`authorization_chain`, `causal_graph` (including `effect_log`),
`regulatory_scaffolding`, `system_provenance` (including the SLSA
level), the reproducibility context and the `formal_verification`
record are sealed only by section hashes and the bundle hash inside the
bundle. An external review on 2026-10-16 rewrote each of them,
recomputed those hashes, and v0.9.0 still reported VERIFIED AND
ANCHORED with exit code 0. In a bundle without a complete-record anchor
those sections therefore show the bundle is internally consistent, not
that a party able to rewrite the whole bundle has not changed them, and
v0.10.0 says so in the verdict: `VERIFIED AND ANCHORED, PARTIAL
COVERAGE`, naming the descriptive sections as bundle-sealed, NOT
anchored. The six round-six forgeries are kept in `testdata/round6/` and
received exactly that verdict until v0.17.9; since v0.17.10 the two that
flipped the decision in the AER alone fail on the EPA's copy of the
decision, and since v0.17.11 the four that rewrote a category section
and left its seal's copy of the section hash stale fail on that copy,
while the fuller rewrite that also updates the seal copy still earns the
partial verdict, as the tests show. Since v0.16.0 the partial verdict no
longer says VERIFIED: it reads `ANCHORED, PARTIAL COVERAGE`, the JSON
tier is `ANCHORED_PARTIAL_COVERAGE`, and the exit code is 3 unless
`--allow-partial` is given.

**Also proves, since v0.10.0:** that a bundle carrying `bundle_anchor`
is, section for section, the record that was anchored. After the bundle
is fully built, the orchestrator submits a second Rekor entry whose leaf
is `sha256("verdifax.ledger.bundle.v1" + "." + envelope_id + "." +
anchored_record_digest)`. The anchored record digest is a null-separated
SHA-256, under the domain `verdifax.bundle.anchor.v1`, over thirteen
named values: the bundle hash and the hash of every part of the record
the bundle hash does not cover (the pre-anchor table, the actor section,
the AIVP section, the formal-verification record, the execution record,
the runtime timings, the SEV-SNP evidence, the PoTE ledger fields, the
scaffold notes, the seal references, the section fields their own hashes
omit, and the run metadata). The verifier recomputes every one of them
from the bundle's contents, rebuilds the leaf, and checks the second
entry offline exactly as it checks the first. The frozen recipe is in
`internal/artifacts/bundle_anchor.go`, and a golden vector in
`internal/artifacts/testdata/` pins the expected values. When both
entries verify, the verdict reads `VERIFIED AND ANCHORED, COMPLETE
RECORD ANCHORED`. A `bundle_anchor` that is present but does not hold
fails the verification, exit code 1. The only proofs outside the digest
are `rekor_anchor` and `bundle_anchor` themselves. In a v5 record, a
bundle whose `bundle_anchor` was stripped cannot be told apart from one
sealed before the anchor shipped. It receives the partial verdict, never
the complete one, so a relying party that requires complete coverage
must require that exact verdict; since v0.16.0, exit code 0 without
`--allow-partial` means exactly that.

**Also proves, since v0.11.0:** that a record sealed with the version-6
leaf still carries the complete-record anchor it was sealed with. The
round-seven review showed that deleting `bundle_anchor` from a v5 record
(run 238) after rewriting its descriptive sections and recomputing
their hashes earned `VERIFIED AND ANCHORED, PARTIAL COVERAGE` with exit
code 0, the honest verdict for a record that never had the anchor.
Records sealed with leaf v6 close that: their pre-anchor table is
version 2, the frozen 33-name v1 list plus one row,
`complete_record_anchor` = `required`, digested under the domain
`verdifax.preanchor.v2`, and the run's first public-log entry binds that
digest through the leaf
`sha256(join(".", "verdifax.ledger.input.v6", envelope_id, aer_hash,
zksp_binding_hash, input_nonce, pre_anchor_digest_v2))`. Removing or
changing the requirement row breaks the first entry. Keeping it means
the verifier requires a `bundle_anchor` that is present, holds over the
record, and, for a run anchored on the public log, is itself a verified
public-log entry. A missing, failing or non-public one is `FAILED` with
exit code 1, whatever the flags, and the reason says the record's own
anchored values require a complete-record anchor that is missing.

This guarantee cannot be added after the fact. A v5 record, including
run 238 and every earlier run, states no requirement, and nothing a
verifier can do will make its deleted anchor detectable: those records
keep exactly their v0.10.0 verdicts, and the human report adds the
line `Anchor required:  not sealed (pre-v6 record; a deleted record anchor is not detectable)`.
**Relying parties should require the verdict
`VERIFIED AND ANCHORED, COMPLETE RECORD ANCHORED` for any record sealed
after the deploy that introduced leaf v6**, and treat a partial verdict
on such a record as a failure; the leaf form appears in the JSON report
as `leaf_binding.preimage_form` and the requirement as
`complete_record_requirement`.

**Also proves, since v0.12.0:** who logged each public-log entry, and
when. The round-seven review (2026-10-16) showed that every earlier
release read only an entry's kind and hash. Rekor accepts a hashedrekord
entry from anyone with any key, so a forger could rewrite a record,
recompute every digest, log the new leaves under a key of their own,
and the record verified as `COMPLETE RECORD ANCHORED` with exit code 0.
The anchoring time, the entry number and the signed entry timestamp
were stored but never checked, so a re-logged forgery could display
the original ones. v0.12.0 closes both:

- **Who.** The verifier decodes each entry's public key, verifies the
  entry's ECDSA P-256 signature over the logged digest, and requires
  the key to be a pinned Verdifax log-signing key, accepted only within
  its published period. A run's two entries must share one signer.
- **When.** The verifier checks Rekor's signed entry timestamp on each
  entry under the embedded Rekor key. It signs the entry body, the
  integrated time, the log id and the global entry index together, so
  all four are authenticated; editing any of them fails. The record
  entry may not predate the run entry.
- **Window.** Records sealed with pre-anchor table version 3 (leaf v7)
  carry one more anchored row, `anchoring_window_seconds`, and the
  verifier requires both entries to have been logged within that many
  seconds after the run's sealed `clock_epoch` (allowing five minutes
  of clock skew before it). Removing or changing the row breaks the
  first entry. This is what catches a later re-log by the holder of the
  signing key, Verdifax included: Rekor records the later time, and
  moving `clock_epoch` to match changes the record's own sealed date,
  so the record can no longer claim its original time.

Records sealed before table version 3 have no sealed window. The
verifier still authenticates who logged them and when, and reports the
gap between the anchoring time and the run's clock, but cannot fail
them on it: for those records a re-log by the key holder would show
only as a larger gap. The reviewer's tests are kept in `round8_test.go`
and a sweep over every field of an intact record finds none that can
change without breaking it.

**Also proves, since v0.12.1:** that the record this tool verified is
the record every other JSON reader sees. Round eight of the external
review (2026-10-16) showed that Go's `encoding/json`, which this tool
uses, matches object keys case-insensitively (with Unicode folding)
and lets the last match win, while jq, Python and JavaScript read keys
exactly. A bundle could carry a forged value under the exact key and
the original under a case variant after it, such as
`"result":"deny","RESULT":"approve"`: v0.12.0 verified the original,
every hash recomputed, and the record passed as `COMPLETE RECORD
ANCHORED`, while every other viewer showed the forgery. No key, log
entry or hash recomputation was needed. v0.12.1 decodes strictly
(`internal/artifacts/strictjson.go`): it refuses any object with two
keys equal under case folding, including exact duplicates, and any key
that is not byte-for-byte a field this verifier models, before any hash
is computed. Such a bundle receives `FAILED` with exit code 1. The
human report now also prints the decision-bearing values it checked
(`Record says`), and the JSON report carries them as `record_values`,
so a reader can compare them with any other view of the record.

**Also checks, since v0.13.0:** a refused or halted run's receipt.
Such a run produces a sealed receipt (deny, CCV halt, MACC halt, AIVP
halt or attestation gap) instead of an audit bundle. Pass the receipt
document the Verdifax API serves (`GET /runs/{id}/deny-receipt` and its
siblings) and the verifier recomputes the receipt's hash from its own
fields and checks its `receipt_anchor`: a public-log entry whose leaf is
`sha256(join(".", "verdifax.ledger.receipt.v1", kind, envelope_id,
receipt_hash))`, verified exactly as a run's entries are (inclusion
proof, signed checkpoint, entry body, signed entry timestamp, pinned
Verdifax log-signing key within its period), and required to have been
logged within 600 seconds after the receipt's own clock. A receipt
without an anchor, or anchored only off the public log, is
`RECEIPT SELF-CONSISTENT ONLY, NOT ANCHORED`: its hash recomputing shows
only that its fields agree with each other, and it fails unless
`--allow-unanchored` is passed. Receipts issued before receipt anchoring
shipped carry no anchor. The same strict decoding applies, and since
v0.13.0 every number must be written in its canonical form (the exact
decimal digits for whole numbers, the shortest round-trip form for
fractions), so each number's spelling is pinned, not only its value.
String escapes, whitespace and key order are not pinned: the same
string may be written with or without `\u` escapes, and every reader
still reads the same text. A record is therefore identified by the
hashes the verifier recomputes (a bundle's bundle hash, a receipt's
receipt hash), not by a hash of the file, whose bytes can differ while
its values do not.

**Receipt anchor v2, since v0.14.0:** a v1 receipt leaf binds the
receipt's kind, envelope_id and hash but not the document's `run_id`,
so a genuine v1 receipt can be relabelled with another run number and
still verify. The report therefore prints a v1 receipt's run number as
"from the document, not checked" and identifies the receipt by its
envelope. A v2 anchor (`verdifax.receipt_anchor.v2`) has the leaf
`sha256(join(".", "verdifax.ledger.receipt.v2", kind, envelope_id,
receipt_hash, run_id))`, so the run number is bound, and every receipt
anchored under v2 seals `anchor_required: true` in its own hash. Such a
receipt fails if its anchor is deleted, replaced by a v1 anchor, or
moved off the public log. Since v0.14.1, a receipt dated at or after
run 242's clock (2026-10-16T23:48:35.104252967Z), from when every
receipt the Verdifax API issues seals `anchor_required`, fails if it
lacks the field, unless the person checking it passes
`--self-hosted-receipt` because they know it came from a test or
self-hosted deployment that does not anchor receipts. The clock is
inside the receipt's hash, so evading this rule means backdating the
receipt. Since v0.14.2, a receipt dated at or after run 241's clock
(2026-10-16T23:11:17.94873898Z), the first receipt the API anchored,
fails if it carries no public-log anchor, under the same
`--self-hosted-receipt` exemption; run 241 is the only receipt the API
issued before run 242. Single runs and batch rows share one run
counter, and both paths anchor receipts. The limit: any receipt dated
before run 241's clock, real or invented, carries nothing anchored that
could contradict it, because genuine receipts from before receipt
anchoring began carry no anchor either. Such a receipt, including one
invented from nothing with any run number, envelope or reason code, is
reported as self-consistent only and fails by default, but passes with
`--allow-unanchored`; it is only as trustworthy as whoever handed it to
you. A stripped receipt can no longer carry its real date. The document's `ok` field is the API's response
flag; since v0.17.11 a document with `ok` false is refused as not one
the API serves (it serves every receipt document with `ok` true), and
the flag is not reported. Releases before v0.14.0 do not model
`anchor_required` and report a receipt issued with it as failed; use the latest
release. Since v0.17.11 the flags that apply only to audit
bundles (today `--strict`, `--allow-partial`, `--strict-signoff`,
`--strict-hardware`, `--show-evidence-summary`) are refused on a receipt document with exit
2, as `--self-hosted-receipt` is on a bundle, instead of being ignored,
and `--tamper-test`, with or without `--recompute-hashes`, runs on a
receipt document: it changes every value as it does for a bundle and
judges each change by the receipt's hash, its public-log entry and the
entry's signer and timestamps; the forger's recompute rebuilds the
receipt's hash and writes it wherever the old one appeared, the anchor's
copy included. Before v0.20.0 `--policy` was refused on a receipt too; since then it
checks the policy decision a refusal's receipt seals, and from v0.35.0 on,
with `--account-policy`, the policy an attestation gap receipt names. On the anchored receipts in `testdata/round10`, run 241's receipt, whose v1 anchor does not bind the run number, has one rewritable path, `run_id`, and the forger test exits 1 on it; the four receipts with a v2 anchor have none.

**Also checks, since v0.10.0:** that each logged entry body names the
leaf the bundle claims for it. The Merkle proof covers the hashedrekord
entry body, not the bundle's `leaf_hash`, so the verifier now requires
the body to be a `hashedrekord` whose `spec.data.hash` is sha256 and
equal to `leaf_hash`, for both `rekor_anchor` and `bundle_anchor`. An
anchor with no `entry_body` cannot be bound to its proof at all and is
reported as NOT VERIFIABLE, never as anchored, so the bundle cannot
reach the anchored verdict. Bundles served by the Verdifax API carry the
body; older stored bundles are backfilled on read wherever the stored
manifest holds it.

**Does not prove:** that Verdifax did not seal a record with false
inputs in the first place, or re-log a changed record later. Pinning
shows a Verdifax key logged the record; the sealed window shows when.
A record re-logged by Verdifax inside the window it seals, or re-logged
later with a moved clock, verifies, and only a party holding the
original record (or watching the public log, where both entries stay
forever) can tell. Nor does it prove that the underlying execution actually happened on
Verdifax-operated hardware. Anchoring establishes that a bundle existed
and was publicly committed at a point in time; it does not establish
that the computation behind it was honest. An orchestrator that
controlled the whole pipeline could still anchor a fabricated but
internally consistent run. Closing that gap needs hardware-rooted
attestation, which the hosted API does not have today (its records carry
the hardware-attestation scaffold flag; a SEV-SNP deployment records a
real quote); see
[scaffold-gaps](https://docs.verdifax.com/concepts/scaffold-gaps/).

The `log_entry_id` field remains searchable on `search.sigstore.dev` if
you would rather confirm the entry by hand than trust this binary.

## Log-signing keys

Every public-log entry Verdifax makes is a Rekor `hashedrekord` signed
with one of these ECDSA P-256 keys. The fingerprint is the hex SHA-256
of the key's DER SubjectPublicKeyInfo. The verifier embeds all four
(`entryauth.go`), checks the fingerprints when it starts, and lists them
with `--keys` (or `--log-keys`, the same list), each with its period,
custody, purpose and first use, followed by the one other key it trusts,
the copy-statement key below. Each key is accepted from the start of its period up
to, but not including, its end, so two keys that hand over at one moment
never overlap. Keys of two separate deployments are accepted side by
side: key 2 within key 1's period, and key 4 alongside key 3; every
check names the key that signed the entry.

**Key 3**, the production orchestrator at `api.verdifax.com` from
2026-10-24T15:59:19Z on. It is an asymmetric ECC_NIST_P256 key in AWS
Key Management Service (region us-east-2). Its private key never leaves
KMS: the server sends each leaf hash to KMS and receives the signature.
Accepted only for entries logged from 2026-10-24T15:59:19Z on.

    fingerprint df009371c140e355d6c9dd46b29ed7fb37ff835bf94192a1f13bded66c92a54f
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAErfGSv8mLyB/dzWBfrf8K2EuO7Z1g
    gK6+Bq6yDgRDbbisjdAwHGmcT6Mo/7xNFNuOlr1Z/SJzkU5xvpFPieYj2A==
    -----END PUBLIC KEY-----

**Key 1**, the production orchestrator's key from the first entry
(2026-05-13) until the switch to key 3 at 2026-10-24T15:59:19Z. Its
private key was a file on the production API server's volume, not in a
hardware security module. Accepted only for entries logged before
2026-10-24T15:59:19Z, so a copy of it cannot vouch for anything logged
at or after that moment (v0.17.0 also accepted it at that exact
second; v0.17.1 does not).

    fingerprint 0822255b6c085f394088d1ce4142dc927941789be75faf084d163059551000b7
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEsgyMROAY9glbF1VAFeKzSG7xN2Vg
    pIA8djKUggfjIOOLQ25gtyrQNUk2JLbDvOM015SmWZyoB8cPG0LdO/0SSA==
    -----END PUBLIC KEY-----

**Key 2**, generated on the AWS SEV-SNP instance that produced the
October 2026 hardware evidence run. It signed that run's single entry
(2026-10-03T15:00:47Z) and existed only on that instance, which was
destroyed after the run. Accepted only within one hour of that entry,
so it cannot vouch for anything logged later.

    fingerprint 16349c23103f9bd5fd59f0be45e199540e430ab02587e497f96856817d47fe0a
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtn//E+NR9JsyD5ssGshpIceKCMBo
    SjGPIXP3UGH1hTsdwx+uYHNJ5a0b6nsdiIf+Z0a4L5LWvfEQF1p8kev6Sw==
    -----END PUBLIC KEY-----

**Key 4**, the hardware-attested machine at `attested.verdifax.com` (an
AWS SEV-SNP confidential VM), from 2026-11-14T16:31:57Z on, the moment
it was created. Like key 3 it is an asymmetric P-256 key in AWS Key
Management Service (us-east-2) whose private key never leaves KMS; the
machine may only ask KMS to sign each entry's digest. It is separate
from key 3, so the machine's records and the hosted service's records
are never signed by the same key.

    fingerprint a872509abc53aac857082aaeb453df9934323080913f52287070c592215ddfd9
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEvYfDZ2vhFrFfpU6fawu9Ce+ur4pQ
    nVRgazluO4ZlR5VRDkYC5jLfT25PzywvkK5VUdo1e1ZSZKh5xaQlvbawiw==
    -----END PUBLIC KEY-----

**The copy-statement key** is not a log-signing key. The hardware-attested
machine also holds a copy-statement key in AWS KMS (fingerprint
93a6eb8d...), used only to sign the statements that bind a hosted copy to
its link and to log each of them on the public log. It signs no record,
and its only public-log entries are those that log its own statements.
It is an ECC_NIST_P256 key in AWS Key Management Service (us-east-2) whose private
half never leaves KMS; the machine signs with it through its own role.
Accepted only for statements logged from 2026-11-26T20:42:42Z, the moment
KMS created it, judged by the public log's time for each statement's own
entry, which the key's holder does not write (since v0.43.0; v0.42.0 judged
the time the statement states). In use by 2026-11-27. The verifier pins it in
`copystatement.go`.

    fingerprint 93a6eb8db2b50f62c462cc92e588e9f3bd98668c81e8cffad4f7dd4f4c2afe7e
    -----BEGIN PUBLIC KEY-----
    MFkwEwYHKoZIzj0CAQYIKoZIzj0DAQcDQgAEtPFbzLooRiVB51wcsxrm926D8QUX
    2Yc/aiI1haThIIp4fTfAApEVmN3QjJmXJd4RdyYozPr++CY7oZZy8XmDug==
    -----END PUBLIC KEY-----

A new key is added here with the moment it takes effect, and a retired
key keeps its entries verifiable and is given an end date. Key 3 was
published in v0.17.0 on the day it took effect, after it had signed its
first three entries, all from private test runs on 2026-10-24
(entries 3441033974, 3441086489 and 3441086501); verifier releases
before v0.17.0 report entries signed by key 3 as signed by an
unpublished key.

### `--policy`: confirming which policy decided a run

Records sealed from orchestrator 564f1d4 (October 19, 2026 UTC) on
carry the policy gate's decision in the EPA section (`epa.policy_gate`):
the policy's identifier, name and version, its hash, the rule that
decided and the reason code. The report prints them on the "Policy gate"
line. Those values are covered by the EPA section hash, the bundle hash
and, on complete-record anchored records, the second public-log entry, so
editing them fails verification.

A record that names its policy's author also seals, beside them, who
wrote the policy (`source`), the hash of the policy's exact text
(`document_hash`), the change record it ran under for a customer's policy
(`activation_hash`), and the values the rules read (`inputs`). A refused
or halted run seals the same values in `receipt_context.policy`, which
receipt anchor v3 binds to its public-log entry. The verifier reads them
since v0.20.0; older releases refuse fields they do not know.

`--policy FILE` checks a policy document the reader holds. The verifier
recomputes the document's policy hash exactly as the orchestrator does
(`internal/policyhash`, with parity vectors against the orchestrator) and
fails unless the hash, identifier, name and version all equal the sealed
values and, where the record names it, the exact text hashes to
`document_hash`. Where the record seals its inputs, the verifier then runs
the rules itself, with a copy of the server's decision code, held to the server's by a release check,
(`internal/psleval`), and fails unless it reaches the same rule and
outcome. Against a record with no policy gate, `--policy` fails rather
than passing silently.

What a pass shows, and what it does not:

- The rules were applied to the values the request declared. Those values
  are the customer's own statements, apart from the time and the rate
  counts, which are the server's. A pass does not show the declared values
  were true: an MFA field is what the customer said.
- The verifier cannot recount a rate limit alone. It checks the decision
  against the count the server sealed.
- A customer's policy is written by the customer. Verdifax did not write,
  review or approve it, and a pass means the rules ran, not that they are
  good rules.
- The rules read declared values, not the content of the request or the
  AI's answer. A refusal stops an action only if the customer's system
  waits for the answer.

**Verdifax's built-in policy.** A key with no policy of its own runs under
Verdifax's built-in policy, which admits every request; its refusals come
from the code scan. This verifier carries every built-in policy text
Verdifax has run (`internal/pslbuiltin`, held to the server's copy by a
release check). A record that names Verdifax as the author must name one of them by
its exact text hash; the verifier then checks it and runs its rules again
with no `--policy` file, and fails a record naming a text it does not
carry. A record with no `source` field reads as built-in only when its
policy hash is a built-in version, and otherwise as "not recorded".

`epa.policy_hash`, a separate field, is a fixed value (the SHA-256 of
`orchestrator.policy.v1`) kept for record stability; it does not identify
a policy.

### `--policy-history`: confirming which policy was in force

Every change to a customer's active policy is a record in a chain: each
names the policy's exact text and the change before it, carries a signature
by the key holder's request key whenever one is registered, as it always is
on a pilot key, and is anchored on the public log. `--policy-history FILE` checks a key's whole chain, oldest
first, from the JSON that `GET /policies/history` returns: every
signature, every link and every public-log entry must verify, so a change
that was removed, reordered or rewritten fails. Given with a record, it
also fails unless the record names one of the changes in the chain. Run
alone, it checks the chain and exits 0 or 1.

### Accounts: `--account-policy` and `--account-policy-history`

Every API key belongs to one account, for life. A record from v0.21.0 on
names the account in `nrep.account_id` (on a refused or halted run, in
`receipt_context.account_id`), and the report prints an "Account" line.
The account number is a label Verdifax assigned. It is not a verified
company identity: Verdifax does not check who a customer is, so a record
shows which account's key requested the run, not which legal entity
stands behind it.

An account can have its own policy, which every key in the account must
pass on top of the key's own. The account's rules run first, then the
key's gate: the key's own policy, or, for a key with none, Verdifax's
built-in policy, which admits every request and keeps the code scan. A run
is admitted only when both allow, and the record seals each decision in its
own field: `epa.account_policy_gate` beside `epa.policy_gate`, or
`receipt_context.account_policy` beside `receipt_context.policy`. When the
account's policy refuses a run, the key's rules never run, and the receipt
names the key's policy with no decision. An account policy is the
customer's own; Verdifax did not write, review or approve it. The verifier
fails an account decision that names no account, names an author other
than the customer, or names no change in the account's history. A halted
run's receipt fails if either sealed decision is a refusal, because the
gate admitted that run.

`--account-policy FILE` checks the account's policy document as
`--policy` checks the key's, and runs its rules on the sealed inputs.
`--account-policy-history FILE` checks the account's chain of policy
changes, from the JSON that `GET /account/policies/history` returns, as
`--policy-history` checks a key's. Every change must belong to the account
the record names, and the record must name one of them. Run alone, it
checks the chain and that every change is one account's. An account's view
covers the runs its keys made through Verdifax, not runs made elsewhere.

The verifier reads these fields since v0.21.0; older releases refuse fields
they do not know. Records without the fields hash exactly as before.

Since v0.35.0, `--account-policy` or `--policy` given with an attestation gap
receipt (a refusal for missing declared fields) checks that the document is
the policy the receipt names, by policy hash, identifier and name, that it
requires exactly the fields the receipt lists as required, and that every
field listed as missing is one of them. From the server release that came
with v0.35.0 on, an account policy's `required_attested_fields` binds every
key in the account, so such a refusal can name the account policy. Earlier
releases fail any receipt of this kind given a policy document, since it
seals no policy gate.

### The AI review: `--aivp-trace` and `--aivp-traces`

Since v0.27.0, a record whose AI review ran carries a review block
(`aivp_t4.review` in a bundle, `review` in an AI review halt receipt, which
is then version `vfa.aivp_t4_halt.v2`): the review setup (its prompt id and
the model that answered), the SHA-256 of the trace the review checked, the
checker, what the account policy chose a contradiction finding does
(`halt` or `record`), the outcome (`clean`, `halted` or `recorded`) and the
finding (two trace nodes, by id, and the opposing terms in them). The report
prints it, and verification fails when the block contradicts itself or the
record, for example a `halted` outcome on a released step or a finding the
mode does not give.

The trace is the text the review model wrote about the step's AI output,
one statement per paragraph. Verdifax returns it once, in the run's response
(`aivp_trace_text`), and does not store it. `--aivp-trace FILE` checks a
kept trace: its SHA-256 must be the sealed trace hash, and the contradiction
check run again on it must reach the sealed finding, or no finding. With
`--job`, `--aivp-traces DIR` does the same for every step whose review ran,
reading `<step>.txt` for the step's `<step>.json`.

With `--account-policy`, the sealed choice must be the one the account
policy makes for the rule that fired: the rule's `ai_review`, else the
policy's own, else halt.

Since v0.28.0 a policy's `ai_review` may carry `"required": true`, on the
policy or on an allow rule, and `policyhash` binds it. The server then
refuses, with reason `ai_review_required`, any step under the requirement
that declares no AI output. With `--account-policy` or `--policy`, the
verifier runs the requirement again: a step counts as declaring an answer
when the record seals an answer hash, so an allowed step under the
requirement with no sealed answer fails, and a refusal for it must be the one
the rules give. Since v0.29.0 the requirement is met only by a sealed review:
a record whose rule required a review and that seals none fails, even when it
seals an answer (an answer of only white space is sealed exactly and not
reviewed), and the server stops such a step with an AI review halt receipt
naming `AIVP_T4_REVIEW_REQUIRED`, which passes only when the rule that
allowed the step requires a review.

A record sealed before v0.27.0 carries no review block and verifies as
before; an earlier release refuses a record or receipt that carries one.

### Sign-offs: `--signoff`, `--approver-key` and `--signoff-history`

An account can register approver keys, separate from the keys that request
runs, and an approver can sign off a result: approve or reject one exact
record, a refused or halted run's receipt, or a whole job by its final step.
The approver signs on its own machine with a key Verdifax never holds. Each
sign-off is anchored on the public log and linked to the account's previous
one, and a later sign-off on the same result supersedes the earlier one.

`--signoff FILE` checks the sign-offs that `GET /runs/{id}/signoffs` returns
for a record or receipt: each must verify, belong to the record's account
and name this exact result, by the digest its public-log entry covers. The
report names the decision in force and, since v0.26.0, what it means. A
decision means the same on every kind of result: approve states that the
approver agrees with the result signed (a record's result, a job's result
or the stop a receipt records), and reject states that the approver judges
it wrong. `--approver-key FILE` fails unless that
decision was signed by the key in the file. `--signoff-history FILE` checks
the account's whole chain from `GET /account/signoffs/history`, so a
removed, reordered or rewritten sign-off fails; run alone, it checks the
chain. Given with `--signoff` and a record (since v0.30.0), the history must
belong to the record's account and match the run's sign-offs exactly, by
each sign-off's hash, so a later decision left out of the run's sign-offs
fails. Since v0.31.0 every kind of sign-off that names the result is
matched: on a job's final step, a sign-off on the whole job names the same
record as one on the step, and the job's latest decision is the one in
force, with the record's own latest shown under it.

Since v0.31.0 the history the server serves ends with a head statement,
`verdifax.signoff-head.v1`, when the chain holds a place and Verdifax
could store and anchor the head: Verdifax states the chain's highest place and
the hash of its newest sign-off, and anchors the statement on the public
log. The verifier checks the statement against the chain and reports the
history complete as of the entry's integration time, which the account
cannot backdate, so a history cut short before a later sign-off fails. A
history without a head still verifies as a chain, and the report says a
later sign-off may exist.

A policy rule may require a sign-off with `"signoff": {"required": true}`
(since v0.30.0). The record then passes only when an approving sign-off is
in force on it, shown by `--signoff` and `--signoff-history` together, and
the report names the rule. Since v0.32.0, a record given with no sign-offs
at all, whose every other check passes and whose complete record is
anchored, reads `ANCHORED, SIGN-OFF NOT SHOWN` and exits 4: every check of
the record passed, and it does not show whether an approval is in force. It never
reads VERIFIED or exits 0. `--strict-signoff` fails it instead, exit 1, as
v0.30.0 and v0.31.0 did. Sign-offs given without the history, a rejection
or no approval in force, a sign-off left out, and a history cut short or
without its head fail with exit 1 whatever the flags. Since v0.31.0 the record seals
the requirement itself (`signoff_required` in its policy gate), so no
policy document is needed; one given with `--policy` or `--account-policy`
fails the record if it says the rule requires no sign-off where the record
seals that it does, and shows the requirement of an older record.
Since v0.31.0 the history must end with its head statement, and the report
says the approval is in force as of the head's time on the public log.

Since v0.34.0 the report prints the head's age beside its time ("as of
2026-11-12T21:58:20Z, 3 days before this check"), and a head older than
`--signoff-head-max-age` (24 hours by default; for example `72h`) fails:
"the head statement is older than the limit; fetch the history again". A
later sign-off has had that long to exist without the head showing it. The
flag raises the limit for a history you have reason to check as of an
earlier time, such as one saved with a record.

A sign-off shows that the holder of an approver key the account registered
signed that decision on that result, and that Verdifax logged it. It does
not show that the review was careful, that the result was right, or who the
person is: a key is not an identity. It gates nothing on its own. Verdifax
did not review the result. The verifier reads sign-offs since v0.22.0.

### Hosted copies: `--copy-statement`, `--copy-token` and `--copy-signoff`

The hardware-attested machine at `attested.verdifax.com` is off between
evaluations, so `api.verdifax.com` serves an exact copy of each record it
made public, at the same token link, with the machine's signed statement in
the header `X-Verdifax-Hosted-Copy-Statement`:

```bash
curl -s -D headers.txt -o bundle.json https://api.verdifax.com/public/runs/TOKEN/bundle.json
curl -s -o signoff.json https://api.verdifax.com/public/runs/TOKEN/signoff.json
STATEMENT=$(grep -i '^x-verdifax-hosted-copy-statement:' headers.txt | cut -d' ' -f2 | tr -d '\r')
ANCHOR=$(grep -i '^x-verdifax-hosted-copy-anchor:' headers.txt | cut -d' ' -f2 | tr -d '\r')
verdifax-verify --copy-statement "$STATEMENT" --copy-anchor "$ANCHOR" --copy-token TOKEN --copy-signoff signoff.json bundle.json
```

- **Signature:** the statement must be signed by the copy-statement key
  ([Log-signing keys](#log-signing-keys) lists it).
- **Public-log entry:** the statement's own entry on the public log, served
  in `X-Verdifax-Hosted-Copy-Anchor` and passed with `--copy-anchor`, must
  verify offline, name the statement's SHA-256 and be signed by the same
  key. The key's period is judged by that entry's log time, so a statement
  signed after the key was retired cannot be dated inside its period (since
  v0.43.0). Only the 279 statements the hosted service held when
  logging began (21:01:30 UTC, November 28, 2026) are accepted without an
  entry, by their SHA-256 pinned in `copyanchor.go` (v0.43.0 pinned 132 of
  them; v0.43.1 pins all 279). Statements it served earlier and had
  replaced by then are not; fetch the copy again to get its logged
  statement.
- **Link:** the statement must keep a copy under that token, not withdraw one.
- **Record:** the file's SHA-256, run and kind (a receipt or a bundle, read
  from the record) must be the ones the statement names.
- **Sign-off file:** pass the file served at the same link with
  `--copy-signoff`; the verifier fails if its SHA-256 is not the one the
  statement names. When the statement names one and no file is given,
  `--strict-signoff` fails the record; without it the report says the
  sign-off file was not checked (since v0.42.0; v0.41.0 printed the hash to
  compare by hand).

The statement shows which record the machine put at which link; the record
itself still proves where it was made, by its hardware report and its key 4
entry.

### The signal feed: `--signals` and `--signals-after`

An account's control signals form one ordered feed, served at `GET /signals`
to a feed key and to `GET /account/signals` for the owner key: refused,
halted and failed runs, policy changes, sign-offs, approver keys registered
or revoked, member and feed keys created or revoked, and records the owner
made public or withdrew (since v0.24.0). Since v0.26.0 a publication seals
who decided, the owner or a Verdifax admin key, and the report marks a
decision by Verdifax. Each event is a
CloudEvents 1.0 JSON envelope whose data carries the event's sealed entry.
The event's number in the account and the previous event's hash are sealed
inside that entry before it is anchored on the public log, so the one entry
fixes both what happened and its place.

`--signals FILE` checks a saved response: each event's entry must be a
valid entry of its own kind (a receipt, a policy change, a sign-off, an
approver or key change, an account change, a run deletion, a run
publication, a successful run, a restore gap or an interrupted record),
verified on the public log or committed by a later logged event (below),
seal the event's place, belong to one account, and link to the event
before it without a gap, except through a restore gap (below); an event
whose record was deleted carries that record's tombstone in place of its
entry (below). A feed that starts at event 1 is checked from
the start. For a later page, `--signals-after N:hash` (the last sequence a
system read and its event hash, which the report prints as the next point)
checks that the page continues from it; without it, the report says
continuity before the first event was not checked. Run alone, with no record.

An event filed while the public log could not be reached carries no entry of
its own. Since v0.25.0 the next event that has one commits it, because that
entry seals the chain of hashes back to it: the report names the event and
the event that commits it, states that its time is proven only by that later
entry, and exits 3 unless `--allow-partial` is given. An unlogged event with
nothing logged after it fails.

The feed shows the signals Verdifax recorded for the account, in the order
it recorded them. It cannot show a signal Verdifax never recorded: a company
that signs its requests holds its own list of what it sent. The verifier
reads the feed since v0.23.0.

A run sent to `/execute` or `/execute/batch` that fails with a server error
seals a failure receipt naming the request, the stage that failed and an
error class, anchored on the public log when the log accepts it, as every
receipt is; `GET /runs/{id}/failure-receipt` serves it and the verifier checks
it as it checks any receipt. Failed determinism replays, and a failure whose
receipt could not be built or stored, have none.

Since v0.28.0 a successful run is an event too (`run.sealed`): a run-sealed
record names the run and the hash of the exact record it sealed, with its
place in the feed, anchored as its own entry.

A restore from backup could lose the last entries of an account's chain
that were already on the public log. The server then seals one restore-gap
record per affected chain (`chain.gap` in the feed), naming the places the
chain skips, anchored as its own entry, and continues after it. Since
v0.28.0, `--signals`, `--signoff-history`, `--policy-history` and
`--account-policy-history` accept a skip only through such a record, which
must name this chain and exactly the places skipped; the report lists each
gap, and any other skip fails. When the point given to `--signals-after` is
an event inside a gap, the check fails and says so: a restore lost events
the reader already read, and the reader's copies of them, with the gap's
entry, are the evidence of the loss.

A sign-off or a policy change takes its place in its chain before its
public-log entry is made, and is recorded only once the log confirms it.
When the log never confirms it and the planned entry cannot be found on the
log afterwards, the server closes the place with one interrupted record
(`chain.interrupted` in the feed): it names the chain, the place, the kind
and hash of the record that was being logged, and the leaf its entry would
carry, so an entry the log may still hold is named by a sealed record. It is
anchored as its own entry. Since v0.29.0, `--signals`, `--signoff-history`,
`--policy-history` and `--account-policy-history` accept a skipped place
through such a record, which must name this chain and that place, and the
report lists each one.

Since v0.33.0 the feed also holds everything the owner or Verdifax changes
in the account, each with who decided (`decided_by`: `owner` or
`verdifax_admin`), anchored as its own entry:

- Key changes in format `verdifax.key-change.v2` seal who decided. A
  `verdifax.key-change.v1` record reads as the owner's, as it always was.
  Only Verdifax creates or revokes an owner key (`key_scope: account`): when
  it makes the account, and when it replaces a lost owner key.
- An account change (`account.changed`, `verdifax.account-change.v1`) records
  a setting the owner made or a change Verdifax made to the account or to
  a key's terms: the account made, a tier, a submitter class, a billing link (never the billing
  id), a request key cleared, a replacement of the owner key requested, and
  the owner's two blocks.
- A run deletion (`run.deleted`, `verdifax.run-deletion.v1`) is the tombstone
  of a deleted record: the run, the hash of its record, its job and step, and
  who decided. It stays in the feed when the record is gone, and it names
  the deleted record's public-log entries, so the log still accounts for
  each. An earlier event whose record was deleted (a refused, halted or
  failed run) is served with that tombstone in place of its entry; the
  verifier checks the tombstone in full and checks the event's hash against
  the record hash it seals, so the feed still verifies, and the report names
  who deleted the record (`record_deleted_by`).

A setting or a deletion the owner decides carries the owner's request-key
signature over the account, the change and its subject
(`verdifax.owner-change-signature.v1`), which the verifier checks. The record
names the key that signed, so the check alone proves that key signed; the
report gives it as `owner_signed_by` and lists every such key in
`owner_signing_keys`. `--owner-request-key FILE` (several files separated by
commas, for keys the owner has had) fails the feed unless one of the owner's
own keys signed every owner change. Verdifax never holds that key, so it
cannot make a change that passes the pin. The owner can block Verdifax from replacing or revoking the owner key
(`setting.owner_replacement`) and from deleting records
(`setting.verdifax_deletion`). Reading the feed in order, the verifier fails
it when a Verdifax change to the owner key, a replacement request or a
Verdifax deletion comes after the owner's block and before the owner allows
it again. A page read with `--signals-after` sees only the settings made from
that point.

Since v0.34.0 the feed holds each customer key's request keys too, as
account changes the key's holder makes (`decided_by: owner`): a key
registered (`request_key.registered`, the value its public key), replaced
(`request_key.rotated`, carrying `request_key_approval`, the replaced key's
signature over the new one) and cleared (`request_key.cleared`, with the
cleared key's approval), and Verdifax clearing a lost one
(`request_key.cleared`, `decided_by: verdifax_admin`). The verifier follows
each key's chain: the first registration pins a key, each replacement and
clear must carry a valid approval by the key before it, and a Verdifax clear
breaks the chain. A change the owner decides must be signed by the owner
key's request key current at that event, so a server that held only its own
copy of the feed cannot sign an owner's change with another key. After a
Verdifax clear the report says: "the key chain of the owner was cleared by
Verdifax at event N; pass --owner-request-key to confirm later owner
changes." `--owner-request-key` confirms the chain from outside the feed:
with it, every key registered or set for the owner key must be one of the
keys given. The JSON report lists each key's chain in `request_key_chains`.
A feed whose owner key's request key was registered before the server sealed
registrations (the release that came with v0.34.0) verifies as before, and
the report says the key was not registered in the feed and names the flag.

Since v0.35.0 the verifier treats every fresh start of the owner's chain the
same way: Verdifax clearing the owner key's request key, the owner clearing
its own, and Verdifax replacing the owner key. An owner decision signed by a
key registered after such a start is reported as unconfirmed
(`unconfirmed_owner_changes`, and an `Unconfirmed:` line in the text report)
until `--owner-request-key` names that key, and it is never counted as the
owner's: an unconfirmed allow lifts no block, while a block counts whoever
signed it, since a block only restricts Verdifax. A Verdifax deletion or
owner-key change that only an unconfirmed allow would permit fails the feed,
and so does Verdifax clearing the owner key's request key while the owner
blocks owner-key replacement, which the server refuses from its release that
came with v0.35.0 on.

Since v0.35.0 the verifier reads the account changes that add and remove a
webhook (`webhook.subscribed`, `webhook.deleted`), signed by the owner's
request key, whose value is `sha256=` and the SHA-256 of the address, then
` kinds=` and the kinds it takes. The text report prints each one, and for a
feed read from its start the report lists the subscriptions in place at its
end (`webhooks`, and a `Webhooks:` line), so a reader sees every place the
account's events are sent; a part of a feed only counts its changes
(`webhook_changes`).

Since v0.34.0 a page of `GET /signals` that reaches the feed's end ends with
a head statement, `verdifax.feed-head.v1`: Verdifax states the feed's highest
event and that event's hash, and anchors the statement on the public log.
The verifier checks it against the feed given: a feed that ends below the
head's event fails ("the feed ends at event N, and the Verdifax head
statement of T says the highest event of the feed is M"), and one that goes past it, or ends
on another event, fails too. The report says the feed is complete as of the
head's time on the public log, with its age, and the owner's blocks held as
of that time. A head older than `--feed-head-max-age` (24 hours by default)
fails: fetch the feed again. Without a head the feed still verifies, and the
report says a later event may exist.

An event whose record was deleted reads at the time the feed served it, with
"record deleted by owner" or "record deleted by Verdifax" and the
tombstone's own event; the JSON report keeps `record_deleted_by` and adds
`tombstone_sequence`.

### Account stops, response times and period summaries (v0.38.0)

These apply only to an account that turned the feature on; every other feed
reads exactly as before. Releases before v0.38.0 refuse, and never pass, a feed
or record that carries them.

**Account stops.** The account's owner and Verdifax each hold a stop of
their own (`account.stopped`, `account.resumed`, record
`verdifax.account-stop.v1`), and each lifts only its own. `--signals` follows
both and fails:

- **A wrong lift:** a resume by the other holder, one naming no standing
  stop, or an owner's resume without the owner's request-key signature.
- **A blocked stop:** a Verdifax stop placed while the owner's
  `setting.verdifax_stop` is `blocked`.
- **A member key's stop:** one asked by a member key whose `key.created`
  record seals no `account_stop` grant in its `allowed_tools`, a signed
  member-key stop, and any resume by a member key.
- **A refusal outside a stop:** a run refused with code `ACCOUNT_STOPPED`
  (rule `account_stop`), or a sign-off refused during a stop
  (`signoff.refused`, record `verdifax.signoff-refusal.v1`, which keeps the
  approver's signed attempt whole), with no standing stop that covers it. A
  customer whose own policy names a rule `account_stop` gives that policy
  with `--signals-policy`.
- **A sign-off during a refusing stop:** a `signoff.recorded` while a stop
  whose scope refuses sign-offs stands.
- **Too many runs ending:** more run outcomes sealed after a stop, while the
  account stayed stopped, than the runs in progress the stop sealed.

The report states each stopped period (`stopped_periods`, and a `Stopped:`
line): when it began and ended, as sealed and on the public log; who
decided; signed, or "unsigned: the server's word"; its scope; the runs in
progress; and the runs and sign-offs refused while it stood. A resume is
read whatever the server's release setting was. The report never says
whether a stop was right.

**Passed response targets.** A `signoff.target_passed` event (`verdifax.signoff-target-passed.v1`) must name an earlier result of its own kind, run and hash, start from that result's public-log time (or its sealed record time when it has no entry of its own), repeat the target the result sealed, be logged at or after its deadline when it carries its own entry, and follow no sign-off of the compared kind logged by then.

**Response times.** `--signals pack.json --response-times` reads the answer
of `GET /account/signoffs/response-times?pack=1`
(`verdifax.response-times.v1`): its feed is checked as `--signals` checks
one, and every stated result and figure is recounted from that feed with the
counting rules the server uses (a byte-for-byte copy, `internal/feedcount`).
A figure that differs fails and is named. `--target D` (whole seconds, or a
duration such as `4h`), `--from T` and `--to T` must match the report's own.
Given a plain feed page, `--from` and `--to` measure that period. A result
still unsigned as of the head, with or without a target, is a claim about
the head's time, so it fails unless the head is within
`--feed-head-max-age`. Waits are stated as measured, on the public log first
with the sealed record times beside, negative ones included; a wait over the
customer's target is "longer than the target", never "late".

**Period summaries.** `--summary summary.json --signals feed.json` checks a
board summary (`GET /account/summaries/{id}`, `verdifax.period-summary.v1`):
its hash, leaf (`period_summary`) and public-log entry; that its head names
the feed's event and was stated, and logged, after the period ended; that no
event after the head was sealed before the period ended; and every figure
and events digest, recounted from the feed. Each figure is printed in plain
words with whether the recount reached it; a sign-off figure says "a
registered approver key signed approve", never that a person approved. The
summary's head statement is read from the feed page when the page ends with
it, or from `--summary-head FILE`, saved from `GET
/account/summaries/{id}/head`, which serves it after later events too. `--feed-head-max-age` does not apply to
the summary's own head. Give the feed from its start (`--signals-after`
works, and the report says what a later start cannot count).

A summary names the counting rules it was counted by, and is recounted by
those rules: `verdifax.period-summary-counting.v1`, `.v2` (since v0.39.0,
the owner's signed and unsigned stops) or `.v3` (since v0.44.0). Under v3
each account change is also named by its action
(`account.changed.action:<action>`), a change to a fixed value (a
setting's `allowed` or `blocked`, a tier, a submitter class, linked or
unlinked) by its value (`account.changed.to:<action>:<value>`), and each
owner setting's value in force at the period's end, from the last change
sealed before the end, inside the period or before it
(`account.setting.at_end:<setting>:<value>`). A request key or an event
address's hash is never written into a figure's name.

### `--job`: checking a job's records together

`--job FOLDER` checks every record in the folder in full, then the map of
links between them. It names any step that is missing, swapped or repeated
and any branch that goes nowhere. The result is COMPLETE (exit 0), OPEN when
no final step closes the job (exit 3, or 0 with `--allow-partial`), or FAILED
(exit 1). A job map covers what was sent. It cannot show a step that was
never sent. A closed job shows the customer said it was finished, not that
nothing else happened.

Since v0.46.0 each step is held to its rule's sign-off requirement as a
record checked alone is. A step that passes every check, with its complete record
anchored, whose record seals that its rule requires a person's sign-off
reads ANCHORED, SIGN-OFF NOT SHOWN when no sign-offs are given. If nothing in the job failed, the job
then reads SIGN-OFF NOT SHOWN (`SIGNOFF_NOT_SHOWN`, exit 4) and names each
such step (`signoff_not_shown_steps` in JSON), with what the map alone shows
(`map_verdict`). A failure anywhere still reads FAILED, exit 1, and comes
first. `--signoff-history FILE` with `--job` gives the account's whole chain
of sign-offs: each step that needs a sign-off is checked against the
sign-offs on its own result the history holds, as `--signoff` and
`--signoff-history` check a record alone, so a step with an approval in
force passes, and one with a rejection in force, or no decision at all, fails.

Since v0.45.0 only a completed run's record closes a job. The receipt of
a refused or halted run is a step of the job that later steps can name, but
it closes nothing, even when its job block is marked final, so the job stays
OPEN until a later final step is completed. A failure receipt (a run that
failed with a server error) is set apart from the job's steps: the server
gives the step back so it can be sent again under the same step id, and the
step counts once, by the record of its later run.

Since v0.52.0 the same holds for a step the account's program check
refused. Its deny receipt (`fired_rule_id` `program_check`) is a step of the
job, as any refusal is. When the same step was sent again, the later run is
the step, and the refusal is listed beside it as `Blocked attempt of step`
(`blocked_attempts` in JSON). No other step may follow a refusal that was
sent again, and no other refusal may share a step id with a run. v0.51.0 and
earlier fail a folder that holds both the refusal and the later run, because
the step appears twice. A tombstone does not say which check refused a
deleted run, so any deleted refused or halted run may share its step id with
a later run; that job has a deleted step, so it is never COMPLETE.

Since v0.53.0 a refusal whose step was sent again cannot be left out of the
job. When the Verdifax API admits a step sent again after a program refusal,
it seals the refusal's receipt hash in the new run's job block as
`blocked_attempt_hash`, whether or not the request named the refusal as a
previous record. A request cannot send the field. A second refusal names the
first the same way, and a deleted step's tombstone keeps the field. `--job`
fails a folder that lacks a refusal one of its records names (`a blocked
attempt was left out of this job`), and fails one in which the named file is
not a verified program refusal of the same step. A record or receipt checked
alone prints `Sent again after:` with the hash (`blocked_attempt_hash` in
JSON). The field is inside the hash of the record's job section, of a
receipt's context and of a tombstone, under its own label, and is no part of
what a request signature signs. v0.52.0 and earlier refuse a record, receipt
or tombstone that carries it, since they do not know the field. A step sent
again before the server release that came with v0.53.0 carries no such
field: for that job, `--job` holds the refusal in the folder only when the
later run named it as a previous record, as v0.52.0 does.

The API states a refusal for the job it holds, and a job belongs to one API
key. Two refusals are therefore named by no later run. One is a refusal under
another key of the same account that used the same `job_id`: that is another
job, and `--job` given both lists it as a blocked attempt. The other is a
refusal sealed after its request's 10 minute claim on the step had lapsed and
another request had taken the step. `--job` cannot tell that either is
missing. Both are in the account's feed.

Since v0.34.0 a step whose record was deleted is given as its tombstone: the
run-deletion record (`verdifax.run-deletion.v1`, or `.v2` from v0.46.0 on) from the account
feed's `run.deleted` event, saved as a `.json` file beside the step records. The tombstone must
verify in full on the public log and name this job and step; it stands for
the record hash it seals, so the later steps' links land on it, and the
report names the step, who deleted it and the tombstone's event
(`deleted_steps` in JSON). The job is never COMPLETE with a deleted step: it
reads COMPLETE EXCEPT THE DELETED STEPS (`COMPLETE_EXCEPT_DELETED`, exit 3,
or 0 with `--allow-partial`).

A `verdifax.run-deletion.v2` tombstone, read since v0.46.0, also says how
the deleted run ended, in `job_links.ends`: `record` (a completed run), `stopped` (a refused or
halted run) or `failed` (a run that ended in a failure receipt). A deleted
step is then held to the same rules as a live one: only a completed final
step closes the job, a deleted stopped run is a step that closes nothing,
and a deleted failure receipt is set apart from the job's steps. A v1
tombstone does not say, so its final flag is read as before and an older
job keeps its verdict. The Verdifax API writes v2 for every deleted job step
from 16:40:00 UTC on December 8, 2026. From v0.46.1 the verifier fails a job
whose v1 job-step tombstone was written at or after that time, by its
`changed_at` or its public-log entry, naming the step, unless
`--self-hosted-receipt` says it came from a deployment that writes only v1.
v0.46.0 holds no v1 tombstone to a time.

A tombstone written since the server release that came with v0.34.0 also
seals the deleted step's own job links (`job_links`: the records it followed,
its links to other accounts' records, whether it closed the job and, from
v0.53.0's server release on, the `blocked_attempt_hash` of a step that was
sent again after a program refusal). The
verifier checks them as it checks a present step's: each link must land on a
record or a tombstone in the folder, or be an external link, a deleted final
step counts as the step that closes the job, and a step followed only by a
deleted step is followed through the tombstone's links, so a dropped branch
is still caught in a job with a deletion. A tombstone written before carries
no links and cannot vouch for them: a job that would need its links fails,
saying the tombstone predates sealed job links, and one that does not reads
complete except the deleted step. `deleted_steps` gives `links_sealed` for
each.

`--request FILE` passes only if a version 2 request signature covers the
exact bytes of that file.

### `--signer-key`: confirming who requested a run

A customer can register a public key and sign each request on its own
machine, so Verdifax never holds the private key. The record seals the
signature in `nrep.request_signature`. The report prints a "Request
signature" line, and a signature that does not match the run's request
fails verification.

The record supplies the key, so on its own a passing check is
consistency. `--signer-key FILE` names the signer: the file holds the
base64 Ed25519 public key you expect, and verification fails unless the
record carries a valid signature from that key. Against a record with no
request signature, it fails rather than passing silently.

The signature covers the request, so it was made before the run existed.
It shows who requested the run, not that the key holder accepted the
outcome.

## Supported versions

Use the latest release; only it receives fixes. Every
release before v0.17.2 is retracted in `go.mod`: `go get`, `go install`
and `go list -m -u` warn when one is requested, `@latest` and
`go list -m -versions` never resolve to one, and pkg.go.dev marks them
retracted. Go does not check a retraction for a commit or branch pin
(`@<commit>`, `@main`), for a go.mod that already requires a retracted
release (a plain `go build` uses it silently), or for a vendored copy, so
check the version you build with `verdifax-verify --version`. Their prebuilt binaries were built with Go versions that have
since received security fixes, and they lack later verification fixes
listed in [`RELEASE_NOTES.md`](./RELEASE_NOTES.md) (releases before v0.17.0 do not know
key 3). Their tags, binaries and provenance stay published, so evidence
checked with them earlier can still be traced.

## Release notes

Every release's notes, newest first, are in
[`RELEASE_NOTES.md`](./RELEASE_NOTES.md).

## Release verification (Cosign and SLSA provenance)

Every release binary ships with a Sigstore bundle and, from
v0.6.3, SLSA Build Level 3 provenance generated by the SLSA
project's trusted builder workflow rather than this repository's
own CI. Verify a download before trusting it:

```bash
# Signature (Cosign keyless, bound to this repository's CI identity)
cosign verify-blob \
  --bundle verdifax-verify-linux-amd64.bundle \
  --certificate-identity-regexp '^https://github.com/Verdifax/verdifax-verify/' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  verdifax-verify-linux-amd64

# Build provenance (SLSA Level 3)
slsa-verifier verify-artifact verdifax-verify-linux-amd64 \
  --provenance-path verdifax-verify-v0.14.5.intoto.jsonl \
  --source-uri github.com/Verdifax/verdifax-verify \
  --source-tag v0.14.5
```

A passing provenance check proves the binary was built by this
repository's release workflow from the stated tag, with an
attestation signed outside the repository's own control.

The verifier's untrusted-input path is also fuzzed continuously:
a coverage-guided harness (`fuzz_test.go`) drives arbitrary bytes
through bundle parsing and verification weekly in CI, with the
runs public in the Actions history. The first baseline (October
2026) executed 5.38 million inputs with zero failures.

## Source provenance

This repository contains the verifier source code only. The full
Verdifax orchestrator (which produces the bundles this tool verifies)
is maintained separately and not currently open source. The verifier
was extracted from the orchestrator's `cmd/verdifax-verify/` directory
to provide an auditable, independent verification tool that any third
party can build from source.

## Reporting issues

Open an issue on GitHub or email `access@verdifax.com`.
