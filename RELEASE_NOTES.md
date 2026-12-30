# verdifax-verify release notes

Newest first. The [README](./README.md) describes the current release.

### v0.53.0: a refusal that was sent again cannot be left out of its job

- A job step sent again after the account's program check refused it
  now seals that refusal. The Verdifax API writes the refusal's receipt
  hash into the new run's job block as `blocked_attempt_hash`, whatever
  the request named as its previous records, and a request cannot send
  the field. A second refusal names the first the same way, and the
  tombstone of a deleted step keeps the field.
- `--job` fails a folder that lacks a refusal one of its records names:
  `a blocked attempt was left out of this job`. It also fails a folder
  in which the named file is not a verified program refusal of the same
  job and step. In v0.52.0 a refusal the later run did not name as a
  previous record could be removed from the folder and the job still
  read COMPLETE.
- A record or receipt checked alone prints `Sent again after:` with the
  refusal's hash, `blocked_attempt_hash` in `--json`.
- The field is inside the hash of the record's job section, of a
  receipt's context and of a run-deletion tombstone, under its own
  label, only when present. It is no part of what a request signature
  signs. Every record, receipt and tombstone without it hashes as
  before.
- An earlier release refuses a record, receipt or tombstone that holds
  `blocked_attempt_hash`, since it does not know the field. A step sent
  again before the server release that came with this one carries no
  such field, and its job is read as v0.52.0 reads it.
- Two refusals are named by no later run, so `--job` cannot tell that
  one is missing: a refusal under another API key of the same account
  that used the same `job_id`, which is another job, and a refusal
  sealed after its request's 10 minute claim on the step had lapsed and
  another request had taken the step. Both are in the account's feed.
- The retraction note in `go.mod` for v0.1.0 through v0.17.1 now says to
  use the latest release.

### v0.52.0: a program refusal can be followed by its retry, and rules at seal on every ending

- A job folder may hold a step the account's program check refused
  beside the later run of the same step. The run is the step; `--job`
  lists the refusal as `Blocked attempt of step`, `blocked_attempts` in
  `--json`. The refusal must be a deny receipt whose `fired_rule_id` is
  `program_check`, and no other step may follow it. v0.51.0 and earlier
  fail such a folder, because the step appears twice.
- The receipt of a refused, halted or failed run may carry
  `rules_at_seal` in its sealed context, as a `run.sealed` event does
  since v0.51.0: present only when the hardware requirement or program
  check changed, or the program record the run named was revoked, while
  the run was in flight. It is inside the hash of that context, which
  the receipt's public-log entry binds beside the receipt's hash. Its shape is
  checked, and it is printed for a receipt and on the feed's line. An
  earlier release fails a receipt or feed that holds it. Every receipt
  without it hashes as before.
- `--signals` fails a feed entry in which an optional field is written
  out as null or as an empty value. Verdifax leaves such a field out, so
  one that is there was added. Earlier releases passed it when the
  field's absence and its empty value give the same hash.

### v0.51.0: requirement fields have dates, and rules that changed during a run

- A hosted record can no longer lose a requirement field unseen. A
  record that the hosted service's log-signing key (key 3) logged at or
  after December 17, 2026 at 22:30 UTC must carry
  `hardware_requirement`, and one logged at or after December 21, 2026
  at 01:30 UTC must carry `program_requirement`. Without it, the check
  `execution_record_hardware_requirement` or
  `execution_record_program_requirement` fails the record and names
  both times. The time is the public-log time of the run's entry.
- Records logged before those dates, records logged by another key and
  records on no public log are read as before.
- A `run.sealed` event in the account feed may carry `rules_at_seal`:
  the hardware requirement and the program check in force when the run
  was sealed, present only when one of them changed, or the program
  record the run named was revoked, while the run was in flight. It is
  inside the event's hash. `--signals` checks its shape, shows it on
  the event's line and in `--json`, and fails a feed in which it was
  added, removed or changed after sealing. Every event without it
  hashes as before.
- An earlier release fails a feed that holds an event with
  `rules_at_seal`, since it does not know the field.

### v0.50.0: the program check a run ran under

- A record whose execution record carries `program_requirement`
  discloses the program check the run ran under: `value` (`required` or
  `not_required`) and `source` (`account`, `default` or `server`). The
  new check `execution_record_program_requirement` fails an unknown
  value or source, and a `server` source that does not require a
  program. A required run was authorized before transport against the
  program record whose hash is its `program_hash`.
- The requirement is inside the anchored record digest, under the new
  form `verdifax.execution_record.section.v4`, so a requirement removed
  or changed after anchoring fails the complete-record anchor.
- The account feed knows `setting.program_check`, the owner's change to
  whether the account's runs must name a program the owner registered,
  and `program.registered` and `program.revoked`, the owner adding a
  program record to the account's own list or revoking one. The value
  of the last two is the program record's hash. Each is signed by the
  owner key's request key like the other settings.
- Records without `program_requirement` were built before then and are
  read as before.

### v0.49.0: the owner's setting for restore gaps after a clean handoff

- The account feed knows `setting.skip_gaps_after_clean_handoff`, the
  owner's change to whether the account's chains get restore gaps after
  a handoff that lost nothing. Its value is `blocked` (the default:
  every chain gets its gap after every restore) or `allowed`. It is
  signed by the owner key's request key like the other settings.
- Restore gaps are checked as before: a chain may skip places only
  through a restore gap or an interrupted record that names them.

### v0.48.0: the hardware requirement a run ran under

- A record whose execution record carries `hardware_requirement`
  discloses the hardware requirement the run ran under: `value`
  (`required`, `not_required`, or `required:` with the accepted
  platforms, such as `required:aws-sev-snp`) and `source` (`account`,
  `default` or `server`). The new check
  `execution_record_hardware_requirement` fails a required run that
  carries no hardware report, or one from a platform the requirement
  does not accept.
- The requirement is inside the anchored record digest, under the new
  form `verdifax.execution_record.section.v3`, so a requirement removed
  or changed after anchoring fails the complete-record anchor.
- The account feed knows `setting.hardware`, the owner's change to the
  account's hardware setting, signed by the owner key's request key
  like the other settings.
- Records without `hardware_requirement` were built before then and are
  read as before.

### v0.47.1: built with Go 1.27.5

The same verification code as v0.47.0 (only the version string changes),
built with Go 1.27.5, which fixes four Go standard-library advisories
(GO-2026-7052 and GO-2026-7051 in net/http's HTTP/2 and IDNA handling,
GO-2026-7049 in net/http's HTTPS proxy connection pooling, and
GO-2026-7038 in encoding/json's error handling). The verifier reaches
net/http only as a client of the public log; no check, verdict or exit
code changes. Every workflow (tests, fuzzing, CodeQL and release) now
uses Go 1.27.5, and `govulncheck` reports no vulnerabilities. v0.47.0 was
tagged but published no binaries: its release stopped at that
`govulncheck` step. Build v0.47.0's checks from v0.47.1.

### v0.47.0: the run state machine's steps, recomputed

- A record whose execution record names `control_formula`
  `exec.control.v2` carries `admission` (sequence id, envelope hash and
  their admission hash with the input hash) and `control_transitions`,
  the nine steps of the run's state machine from `received` to
  `kernels_complete`. The new check `execution_record_control`
  recomputes each step's seal and the record's `execution_control_hash`,
  and fails the record unless the steps are that path in order with no
  halt among them, share the record's anchored clock, and the kernel
  output id in slot 2 is the seal of the kernel step.
- The admission's sequence id and envelope hash join the sequence id and
  envelope hash copy groups.
- The complete-record anchor digests an `exec.control.v2` execution
  record under the section form `verdifax.execution_record.section.v2`,
  which covers the three new fields, so removing them to pass the record
  off as an earlier one fails the anchor.
- A record without `control_formula` (`exec.control.v1`) is read exactly
  as before. Releases before v0.47.0 fail an `exec.control.v2` record,
  because they do not model its new fields.

### v0.46.1: v1 job-step tombstones held to the v2 time

- The Verdifax API writes `verdifax.run-deletion.v2` for every deleted job
  step from 16:40:00 UTC on December 8, 2026. `--job` now fails a job whose
  v1 job-step tombstone was written at or after that time, by its
  `changed_at` or its public-log entry, naming the step, unless
  `--self-hosted-receipt` says it came from a deployment that writes only
  v1. A v1 tombstone from before that time is read as before.
- Nothing else changes.

### v0.46.0: jobs held to sign-offs, run-deletion v2, and stricter command lines

Jobs:

- `--job` holds each step to its rule's sign-off requirement, as a record
  checked alone is. When nothing failed and one or more steps read
  ANCHORED, SIGN-OFF NOT SHOWN, the job reads SIGN-OFF NOT SHOWN
  (`SIGNOFF_NOT_SHOWN` in JSON), exit 4, which `--allow-partial` does not
  change. The report names each such step (`signoff_not_shown_steps`) and
  gives what the map alone shows (`map_verdict`). A failure anywhere still
  reads FAILED, exit 1. Before, `--job` did not apply the sign-off
  requirement.
- `--job` takes `--signoff-history FILE` and `--signoff-head-max-age`. Each
  step that needs a sign-off is checked against the sign-offs on its own
  result in the account's history: an approval in force passes, and a
  rejection in force, or no decision on that result, fails, exit 1. A
  history that does not verify fails the job. Before, `--job` refused both
  flags.
- Tombstones in the `verdifax.run-deletion.v2` format are read. They say
  how the deleted run ended, in `job_links.ends`: `record` (a completed
  run), `stopped` (a refused or halted run) or `failed` (a run that ended
  in a failure receipt). A deleted step is held to the rules of a live
  one: only a completed final step closes the job, a deleted stopped run
  closes nothing, and a deleted failure receipt is set apart from the
  job's steps. A v2 tombstone without `ends`, a v1 tombstone with it, or
  any other value fails. A v1 tombstone is read as before, so older jobs
  keep their verdicts.
- With `--signals`, a v2 tombstone whose `ends` disagrees with the run's
  own event in the feed fails.
- This release can hold a v1 job-step tombstone written after a set time
  to v2, unless `--self-hosted-receipt` is given. That time is not set in
  v0.46.0, so no tombstone is held to it.

Records:

- `request_signature.payload_text_hash`: when a record carries it, the
  request signature is checked over the hash of the payload text the
  client signed, in place of the envelope's `payload_hash` of its
  canonical form, so a signed request whose JSON payload was not in
  canonical form verifies. The value must be 64 lowercase hex characters,
  and with `--request FILE` the payload text in the file must hash to it.
  A record without the field is checked and hashed as before.
- A receipt that holds both a key decision and an account decision, and
  stopped because a review was required, is judged across both decisions,
  as the server stops it: it fails only when every deciding rule was run
  again and none requires a review. Before, a stop that the account's rule
  required failed when the key's built-in rule required none.
- A sign-off history that holds only an interrupted entry, and no
  sign-offs, verifies. Before, it failed with "holds no sign-offs".
- A record whose job block is malformed (previous hashes unsorted or
  repeated, or a bad `job_id`) fails, exit 1. Before, it could pass.
- A record whose `formal_verification.kind` this verifier does not know
  fails, instead of being read with a guessed layout.
- The AI review block's `trace_hash` must be 64 lowercase hex characters,
  the form the server writes. Before, only its length was checked.
- The AI review's contradiction check lowercases a dotted capital I
  (U+0130) as the review engine does, so both find the same
  contradictions.

Command line:

- An empty input file exits 2 and says it is empty. Input that is not
  well-formed JSON fails, exit 1, with "the input is not well-formed
  JSON". Before, both were reported as ambiguous JSON.
- A record piped on stdin beside a history flag is checked with that
  history. Before, the history was checked alone and the piped record was
  skipped.
- Flags that do not apply are refused, exit 2, instead of being ignored:
  `--aivp-traces` outside `--job`; with `--tamper-test`, any flag but
  `--recompute-hashes` and `--json`; with `--signals`, the record flags;
  with a history checked alone, any flag but `--json`, the history flags
  and `--signoff-head-max-age`, or a second history. `--version`, `--keys`
  and `--log-keys` still print and exit 0 without running any check.
- A wrong `--signer-key` or `--request` file sets `verdict_tier` to
  FAILED and `record_coverage` to failed, beside `all_passed` false.
  Before, on an audit bundle, those two fields kept the values the other
  checks gave, such as VERIFIED_ANCHORED for an anchored record, while
  `all_passed` read false.
- `--show-evidence-summary` sets its verdict line from the exit code the
  run gives, and its JSON adds `exit_code` and `verdict`. A record whose
  only shortfall is a sign-off not shown reads as that, not as a
  cryptographic mismatch. The help says the summary is printed in place
  of the full report.
- `--tamper-test --json` prints one JSON object when the record itself
  fails (`"tested": false`, with the reason). Before, it printed plain
  text.
- Under `--strict`, the verdict line of a record whose sign-off is not
  shown states exit code 1, the code the run gives.
- The report header names the build's own version, so a test build is
  named as one.
- Help text: the pinned hosted-copy statements are 279, not 132; exit 3
  also covers a feed, response-time report or summary in which an event
  has no public-log entry of its own and only a later event's entry
  commits it; the `-account-policy` help reads in order.

### v0.45.0: a refused final step no longer closes a job

- A job's final step closes the job only when its record is a completed
  run's record. The receipt of a refused or halted run is still a step of
  the job, and later steps can name it, but it closes nothing, even when
  its job block is marked final, so a job whose last step was refused
  reads OPEN, not COMPLETE. Before, such a job read COMPLETE.
- A failure receipt (a run that failed with a server error) is set apart
  from the job's steps. The server gives the failed step back so it can be
  sent again under the same step id, and the step counts once, by the
  record of its later run. Before, the failure receipt and the later run
  were read as the same step sent twice.
- No other check, exit code or verdict changed.

### v0.44.0: board summaries name each account change and the settings in force

- Counting rules `verdifax.period-summary-counting.v3`: a board summary names
  each account change by its action, a change to a fixed value by that
  value, and each owner setting's value in force at the period's end, from
  the last change sealed before the end (`account.setting.at_end:<setting>:
  <value>`). Before, a summary counted only how many account changes there
  were.
- A summary stated under v1 or v2 is recounted by its own rules and verifies
  as before.
- No other check, exit code or verdict changed.

### v0.43.1 (November 28, 2026): every statement served before logging is pinned

- v0.43.0 pinned 132 statements as the ones the hosted service served before
  statements were logged, read from the hardware demo links and run 284's
  link. The hosted service then held 279 copies, so 147 statements it served
  were not pinned, and a saved copy of one failed with no entry. v0.43.1 pins
  all 279, read from the hosted service's backup restored to 21:01:30 UTC
  on November 28, 2026, before the first logged statement.
- The v0.43.0 note below said 132; the correct number is 279.
- No other check, exit code or verdict changed.

### v0.43.0 (November 28, 2026): hosted-copy statements judged by the public log's time

- `--copy-anchor VALUE`, given with `--copy-statement`, takes the
  `X-Verdifax-Hosted-Copy-Anchor` header served beside a hosted copy: the
  statement's own entry on the public log. The entry must verify offline
  (inclusion, checkpoint and the log's signed entry timestamp), name the
  statement's SHA-256 and be signed by the same copy-statement key.
- The copy-statement key's period is judged by that entry's log time, which
  the key's holder does not write. v0.42.0 judged the time the statement
  itself states, so a retired or leaked key could have dated a statement
  inside its period.
- A statement with no entry fails, except the 132 statements the hosted
  service served before statements were logged (November 28, 2026), which
  are accepted by their SHA-256, pinned in `copyanchor.go`.
- `--keys` says each copy-statement key is accepted by the public-log time
  of the entry of each statement.
- No other check, exit code or verdict changed.

### v0.42.0 (November 28, 2026): hosted-copy sign-off files, kinds and one key list

- `--copy-signoff FILE`, given with `--copy-statement`, checks the sign-off
  file served at the same link: its SHA-256 must be the one the statement
  names, or verification fails. A file given for a statement that names
  none fails too. When the statement names one and no file is given,
  `--strict-signoff` fails the record; without it the report says the
  sign-off file was not checked, where v0.41.0 printed the hash to compare
  by hand.
- `--copy-statement` also requires the record to be of the kind the
  statement names, read from the record itself: a receipt or a bundle.
- The copy-statement key is accepted only for statements stated from
  2026-11-26T20:42:42Z, the moment AWS KMS created it, as a log-signing key
  is accepted only within its period. The time checked is the statement's
  own signed time.
- `--keys` lists every key this release trusts, the log-signing keys and
  the copy-statement key, each with its fingerprint, name, period, custody,
  purpose and first use. `--log-keys` is the same list; each line still
  begins with the fingerprint and name, so a script that reads those keeps
  working.
- No other check, exit code or verdict changed.

### v0.41.0 (November 26, 2026): hosted-copy statements and setting values

- `--copy-statement HEADER --copy-token TOKEN` checks a hosted copy of a
  record from the hardware-attested machine offline: the statement served in
  the header `X-Verdifax-Hosted-Copy-Statement` must be signed by the
  machine's copy-statement key, which this release pins and which Verdifax
  uses for nothing else; it must keep, not withdraw, a copy under that
  token; and the record file's SHA-256 and run must be the ones it names.
  The two options are given together. The stated SHA-256 of the run's
  sign-off file is printed, to compare with the one served at the same link.
- A feed's account change prints its name and, when it has one, its new
  value, for example `setting.owner_reads = allowed`, for every change that
  is neither a request-key change nor a webhook change.
- No other check, exit code or verdict changed.

### v0.40.0 (November 25, 2026): the owner-reads setting

- An account's feed may hold one more account change, `setting.owner_reads`,
  decided by the owner and signed by the owner key's request key, with the
  value `allowed` or `blocked`: whether the owner key reads the account's
  records. An earlier release refuses a feed that holds it.
- No other check, exit code or verdict changed.

### v0.39.0 (November 23, 2026): account stops counted by signature

- Counting rules v2 count an owner's account stops apart by whether the
  owner's request key signed them: `account.stops.by:owner.signed` and
  `.unsigned`, and the same for `account.stopped_seconds`. A period summary
  stated under v1 is recounted by v1, as it was stated.
- Every figure's plain-English name comes from the shared counting package,
  so the server's board summary and the verifier name it the same way.

### v0.38.1 (November 22, 2026): message wording and two production test records

- The wording of the failure and report messages that formatted a value
  beside an apostrophe changed, so no message places a value next to a quote
  character: "the refusal's clock" now reads "the clock of the refusal", "run
  7's record" reads "the record of run 7", and so on. Three of them were
  flagged by code scanning as `go/unsafe-quoting`; the verifier runs no shell
  or SQL, and every such message is reworded, not only those three.
- A new test (R365) parses every Go file of the verifier and fails if any
  message format holds both a single quote and a formatted value.
- Two genuine production records of November 22, 2026 join the test
  records: one sealed through the MCP server, which carries the declared
  client name and version, and one that declares a data use, so the copy,
  coincidence and forger tests run on real records holding the fields v0.38.0
  added. Each has no value a forger can rewrite.
- No check, exit code or verdict changed.

### v0.38.0: setup facts, the declared data-use basis, review dates, the rule in force, account stops, response times and period summaries

- A record or receipt from an account that turned on a round 64 feature may
  seal new facts, each read strictly and hashed as the server hashes it:
  `epa.data_use` and `receipt_context.data_use`, the customer's data-use
  declaration, which must equal the copy each policy decision's inputs seal;
  `inputs.setup`, the setup facts a decision under an `attested_setup`
  condition read, which must repeat the record's attested context;
  `attested_context.client_name` and `client_version`, inside the attested
  digest; `receipt_context.setup_hash` and `run.sealed` `setup_hash`, the
  run's setup fingerprint under a setup watch; and an attestation-gap
  receipt's `activation_hash`. The report states them as declared: "declared
  by the customer: purpose X; basis Y. Sealed as declared; Verdifax did not
  check it.", and the AI assistant's client as "declared by the AI
  assistant, not verified".
- `--policy` and `--account-policy` read the new policy keys (`watch_setup`,
  `review`, `response_targets`, a sign-off's `within`, `compare`, `notice`
  and `seal_in_result`, and the `attested_setup` and `data_use` conditions)
  and run the new conditions again on the sealed inputs, saying for each
  setup fact "the request declared X; the policy names Y". A rule that names
  the AI review's own setup is held against the sealed review: a completed
  record must meet it, and an `AIVP_T4_REVIEW_SETUP` halt stands only when a
  rule that allowed the step names a fact the review did not meet.
- The rule in force: an attestation-gap receipt is matched to the policy
  change in force at its `gap_clock` in `--policy-history` or
  `--account-policy-history`, and one that seals `activation_hash` must name
  that change and the change its receipt context names.
- `--signals` reads two new kinds. `setup.changed`
  (`verdifax.setup-change.v1`): each is followed by the run it names, whose
  fingerprint is the new one, and each `previous_setup_hash` is the
  fingerprint the scope's change before it set. `review.due`
  (`verdifax.policy-review-due.v1`): each names a policy change the feed
  shows, once, logged at or after its due time; it says nothing about whether
  anyone reviewed the policy. New flag `--signals-policy FILES`: with the
  policy documents of the feed's changes, every declared review date is
  recomputed, and a feed whose head statement is past a due date (plus the
  sweep's minute and the anchoring window) with no `review.due` fails.
- `--signals` reads the account stop (part 2): `account.stopped` and
  `account.resumed` (`verdifax.account-stop.v1`, leaf `account_stop`), the
  owner's `setting.verdifax_stop`, a member key's sealed `allowed_tools` on
  `key.created`, and `signoff.refused` (`verdifax.signoff-refusal.v1`, leaf
  `signoff_refusal`, the approver's signature checked over the attempted
  sign-off). It follows the owner's and Verdifax's holds and fails a lift by
  the other holder, a lift naming no standing stop, an unsigned owner's lift,
  a Verdifax stop while the owner blocks it, a member key's stop without a
  sealed `account_stop` grant, a run refused with `ACCOUNT_STOPPED` or a
  refused sign-off outside a standing stop that covers it, a sign-off
  recorded while a stop that refuses sign-offs stands, and more run outcomes
  after a stop than the runs in progress it sealed. Each stopped period is
  reported: from and to, who decided, signed or "unsigned: the server's
  word", scope, runs in progress and the refusals made while it stood.
- `--signals` reads `signoff.target_passed`
  (`verdifax.signoff-target-passed.v1`, leaf `signoff_target`), the
  `run.sealed` `signoff_target` and the receipt context's `response_target`.
  A passed target must name an earlier result of its kind, run and hash, start from the result's public-log time (or its sealed record time when it has no entry), repeat the result's sealed target, be logged at or after its deadline when it carries its own entry, and follow no sign-off of the compared kind logged by then.
- New mode `--signals pack.json --response-times [--target D] [--from T
  --to T]`: the response-time report (`verdifax.response-times.v1`) is
  recounted from the feed it carries with the server's counting rules
  (`internal/feedcount`, copied byte for byte), and any stated figure that
  differs fails. A result unsigned as of the head fails unless the head is
  within `--feed-head-max-age`. Waits are stated as measured, never judged.
- New mode `--summary summary.json --signals feed.json [--summary-head
  FILE]`: the period summary (`verdifax.period-summary.v1`, leaf
  `period_summary`) is checked on the public log, its head is held to the
  feed and to the period's end, an event after the head sealed before the
  period ended fails, and every figure and events digest is recounted and
  printed in plain words ("a registered approver key signed approve").
  `--feed-head-max-age` does not apply to the summary's own head.
- v0.37.0 refuses, and never passes, a record, receipt, policy or feed
  carrying any of these, as a field or kind it does not model.
- Nothing else changes, measured on November 22, 2026: 2,242 saved files
  (1,305 audit bundles, 635 receipts and 302 feeds) give identical exit codes
  under v0.37.0 and this release, and every successful run among the 3,788
  records stored in production, read from a copy restored from the backup,
  keeps the verdict v0.37.0 gives it.

### v0.37.0: debug and firmware stated on every hardware record, each machine named in its feed, and one more fresh start

- A hardware-attested record's hardware line now states two facts from its
  AMD SEV-SNP report: its debug setting (`debug off`, or `debug ON, the host
  could read this machine's memory`) and whether the guest firmware it
  booted, its launch measurement, is one Verdifax pins for its hardware
  machines. The measurement covers that firmware, not the Verdifax server
  program running on it. Both are stated and do not fail the record, as no
  genuine report failed before; `--strict-hardware` fails a record whose
  report has debug on or whose firmware Verdifax does not pin. A record that
  seals its guest policy and privilege level (`verification.policy_hex` and
  `verification.vmpl`, from the server release after this one) must state
  the report's own. One firmware is pinned, read from every published
  hardware report: the October 2026 hardware evidence run and
  `attested.verdifax.com`'s runs of November 14, 2026 (debug off in all).
- `--signals` accepts each machine's own name as an event's source,
  `https://attested.verdifax.com/accounts/N` for the hardware-attested
  machine, and holds each event's source to the machine whose key logged it.
  The hardware machine's events published before 2026-11-15T00:00:00Z keep
  the hosted service's name and keep verifying.
- `--signals` starts the owner's request-key chain afresh at its first sealed
  registration when the feed already shows owner changes signed by a key the
  feed never registered, which only accounts made before registrations were
  sealed can show; a key registered there is unconfirmed until
  `--owner-request-key` names it.
- Nothing else changes: 1,769 saved audit bundles, 912 receipts and 459
  feeds were checked with both releases. Every exit code is identical, and
  every report is identical apart from the version number and, on the ten
  copies of the October 2026 hardware record, the new statement on its
  hardware line.

### v0.36.0: the hardware-attested machine's log key, and the trusted keys listed

- Log-signing key 4 is pinned: the key of Verdifax's hardware-attested
  machine at `attested.verdifax.com` (an AWS SEV-SNP confidential VM). Like
  key 3 it is a P-256 key in AWS Key Management Service whose private key
  never leaves KMS. It is accepted from the moment KMS created it,
  2026-11-14T16:31:57Z, with no end date, alongside key 3; every check names
  the key that signed the entry. Fingerprint
  `a872509abc53aac857082aaeb453df9934323080913f52287070c592215ddfd9`.
- `--log-keys` prints the log-signing keys this release trusts, one per
  line: the fingerprint (hex SHA-256 of the DER SubjectPublicKeyInfo), the
  name, and the period in which entries each key signed are accepted. The
  server's `/version` reports its own key's fingerprint in the same form, so
  a client can check that a verifier trusts a server before relying on its
  records.
- Nothing else changes: 819 saved audit bundles, 152 receipts and 407
  feeds were checked with both releases, and every report and exit code is
  identical apart from the version number.

### v0.35.0: unconfirmed owner decisions after a fresh start, refusals checked against the account policy, and the webhooks in place

- `--signals` reports an owner decision signed by a key registered after a
  fresh start of the owner's chain (Verdifax clearing the owner key's request
  key, the owner clearing its own, or Verdifax replacing the owner key) as
  unconfirmed until `--owner-request-key` names that key, and never counts
  it as the owner's: an unconfirmed allow lifts no block, a block counts
  whoever signed it. A Verdifax deletion or owner-key change that only an
  unconfirmed allow would permit fails the feed, and so does Verdifax
  clearing the owner key's request key while the owner blocks owner-key
  replacement. JSON: `unconfirmed_owner_changes`. Feeds with no fresh start
  give the same report as v0.34.0: 363 saved feeds and 804 saved receipts
  were checked with both releases and every report is identical.
- `--account-policy` and `--policy` given with an attestation gap receipt
  check it against the document: the policy it names, by hash, identifier
  and name, exactly the fields it lists as required, and every missing field
  one of them. Earlier releases failed such a receipt whenever a document was
  given. From this release's server on, an account policy's
  `required_attested_fields` binds every key in the account.
- `--signals` reads `webhook.subscribed` and `webhook.deleted`, the owner's
  signed account changes that add and remove a webhook, whose value is the
  SHA-256 of the address and the kinds. The text report prints each, and for
  a feed read from its start lists the subscriptions in place at its end.
  JSON: `webhook_changes`, `webhooks`.
- The flags that apply only to audit bundles, refused on a receipt, are
  `--strict`, `--allow-partial`, `--strict-signoff` and
  `--show-evidence-summary`; `--policy` has checked a receipt's policy
  decision since v0.20.0, as the README now says.

### v0.34.0: each key's request-key chain, a feed complete as of a time, a head's age, and a deleted job step through its tombstone

- `--signals` follows each customer key's request-key chain through the
  feed, from the server release that came with this version on: a key
  registered (`request_key.registered`), replaced (`request_key.rotated`,
  carrying `request_key_approval`, the replaced key's signature over the new
  key) or cleared by its holder (`request_key.cleared`, decided by `owner`,
  with the approval), and cleared by Verdifax (`decided_by:
  verdifax_admin`). A replacement or clear not approved by the key before
  it, a second registration over a held key, and an owner's change signed by
  any key but the owner key's request key of its time fail the feed. After a
  Verdifax clear the report says "the owner's key chain was cleared by
  Verdifax at event N; pass --owner-request-key to confirm later owner
  changes." With `--owner-request-key`, every key registered or set for the
  owner key must also be one of the keys given. The JSON report lists each
  chain in `request_key_chains` and anything left to confirm in `notes`. A
  feed sealed before registrations were verifies as before, with a note
  naming the flag.
- A feed page that reaches the end carries the feed's head statement,
  `verdifax.feed-head.v1`, anchored on the public log. The verifier checks it
  against the feed: a feed that ends below the head's event, goes past it or
  ends on another event fails. The report says the feed, and the owner's
  blocks, held as of the head's time; without a head it says a later event
  may exist. JSON: `head_sequence`, `complete_as_of`, `complete_as_of_age`,
  `owner_blocks` and `owner_blocks_held_as_of`.
- Each head's age is printed beside its time, for the sign-off history and
  the feed, and a head older than the limit fails: "the head statement is
  older than the limit; fetch the history again" (or the feed). The limit
  is 24 hours by default; `--signoff-head-max-age` and `--feed-head-max-age`
  set it (for example `72h`). A saved history or feed checked more than a day
  after it was fetched now needs the flag. JSON: `complete_as_of_age`.
- An event whose record was deleted reads at the time the feed served it and
  says "record deleted by owner" or "by Verdifax", with the tombstone's
  event; the JSON report adds `tombstone_sequence` and `key_id` on key and
  account changes.
- `--job` accepts a deleted step's tombstone beside the step records: it
  must verify on the public log and name the job and step, later steps'
  links land on the record hash it seals, and the job reads
  `COMPLETE_EXCEPT_DELETED` (exit 3, or 0 with `--allow-partial`), never
  COMPLETE, listing the deleted steps in `deleted_steps`. A deleted step may
  be a completed run's record or a stopped run's receipt.
- A tombstone (`verdifax.run-deletion.v1`) of a job step deleted since the
  server release that came with this version seals the step's own links in
  `job_links` (`previous_record_hashes`, `external_previous`, `final`), only
  when present and behind their own label, so every earlier tombstone hashes
  as before. `--job` checks them as a present step's links: each must land on
  a record or tombstone in the folder or be external, a deleted final step
  closes the job, and a dropped branch is still caught. A job that would need
  the links of a tombstone written before fails, naming that it predates
  sealed job links. `deleted_steps` gives `links_sealed`.

### v0.33.0: everything changed in an account is in its feed, with who decided

- `--signals` reads two new kinds of event, each anchored as its own entry:
  `account.changed` (`verdifax.account-change.v1`), a setting the owner made
  or a change Verdifax made (the account's creation, a key's terms, a
  cleared request key or a request to replace the owner key), and `run.deleted`
  (`verdifax.run-deletion.v1`), the tombstone of a deleted record, naming the
  run and its record hash.
- Key changes in `verdifax.key-change.v2` seal `decided_by`, `owner` or
  `verdifax_admin`; v1 records read as the owner's. Only Verdifax creates or
  revokes an owner key, so an owner-key change decided by the owner fails.
- A change the owner decides carries the owner's request-key signature,
  which the verifier checks; the report names the signing key as
  `owner_signed_by` and lists every such key in `owner_signing_keys`.
  `--owner-request-key FILE` pins the owner's own keys: a feed with an owner
  change signed by any other key fails. A Verdifax change carrying an owner
  signature fails.
- The owner's blocks hold in the feed: a Verdifax change to the owner key, a
  replacement request or a Verdifax deletion after the owner's block, with no
  later allow, fails the feed.
- A tombstone names the deleted record's public-log entries. An event whose
  record was deleted is served with the tombstone in place of its entry; the
  verifier checks the tombstone and the event's hash against the record hash
  it seals, and reports `record_deleted_by`. A tombstone on any other kind of
  event, for another run, or beside an entry fails.
- Each feed entry in the JSON report names `decided_by` on these kinds,
  `change` and `value` on an account change, and `key_scope` on a key change.

### v0.32.0: a required sign-off not shown has its own verdict

- A record whose rule requires a person's sign-off, checked with no
  sign-offs given, no longer reads FAILED when every other check passes and
  the complete record is anchored. It reads `ANCHORED, SIGN-OFF NOT SHOWN`,
  JSON tier `ANCHORED_SIGNOFF_NOT_SHOWN`, and exits 4, so a reader can tell
  a record that passes every check but whose approval evidence was not
  supplied from one that fails a check. It never reads VERIFIED and never exits 0; the requirement
  line reads "NOT SHOWN" and `signoff_requirement.not_shown` is true.
- `--strict-signoff` keeps the earlier verdict: FAILED, exit 1.
- Sign-offs given without the history, a rejection or no approval in
  force, a sign-off left out and a history cut short or without its head
  fail with exit 1, as before.
- Eleven more copy groups: the key's policy gate and the account's seal the
  same inputs for one request, so each input they both carry (subject,
  object, classification, the data-quality source and time) must agree; the
  verb the rules read must equal the attested decision kind, or the route
  when none is attested; and the time the gates evaluated at must equal the
  run clock the request signature records. A record whose copies disagree
  fails. All 921 distinct records in our review files agreed when measured
  on November 12, 2026; the verdict map checks every stored record with
  this release.
- `--help` lists the new flag and exit code, and says a job's latest
  sign-off governs its final step.

### v0.31.0: every kind of sign-off on a result, a history complete as of a time, and the sign-off requirement sealed in the record

- A sign-off on a whole job names its final step's record, as a sign-off on
  the record does. `--signoff` with `--signoff-history` now matches both
  kinds, so a job sign-off left out of the run's sign-offs fails, and on a
  job's final step the job's latest decision is the one in force, with the
  record's own latest shown under it. One shared definition decides which
  sign-offs name a result, for the verifier and the server alike.
- `GET /account/signoffs/history` ends with a head statement,
  `verdifax.signoff-head.v1`, which Verdifax anchors on the public log: the
  chain's highest place and its newest sign-off's hash. The head is there
  when the chain holds a place and Verdifax could store and anchor the
  head; otherwise the history is served without one. `--signoff-history`
  checks it against the chain and reports the history complete as of the
  entry's integration time; a history that ends below the head's place
  fails. Without a head the report says a later sign-off may exist.
- A rule's sign-off requirement is met only through a history that ends
  with a head statement, and the line reads "an approval is in force as of"
  that time.
- A record sealed from this release on carries `signoff_required` in its
  policy gate when its rule requires a sign-off, so the requirement is
  checked without the policy document. A policy document given that says
  the rule requires no sign-off, where the record seals that it does,
  fails; a document that requires a sign-off the record does not seal adds
  its requirement. Earlier releases refuse the new field, as format stability
  describes.

### v0.30.0: a required sign-off, declared data quality, sign-offs matched with the history, and the oldest records read as sealed

- A policy rule may set `"signoff": {"required": true}`, on an allow rule
  only. `--policy` and `--account-policy` fail a record whose rule requires
  a sign-off unless an approving sign-off is in force on it, shown by
  `--signoff` with the run's sign-offs and `--signoff-history` with the
  account's whole chain, and the report names the rule. A `signoff` that
  requires nothing, or one on a deny rule, is refused as the server refuses
  it.
- A run's `policy_context` may carry `data_quality`, the customer's
  declaration about the data the decision used (`source`, `as_of` and named
  `checks`), and a rule may set a `data_quality` condition
  (`max_age_seconds`, `checks`). The verifier runs the condition again on
  the declaration the record seals, measuring age from the decision time
  the record seals. It judges the declaration, not the data.
- `--signals` reads a successful run's event that says `signoff_required`.
- `--signoff` with `--signoff-history` now matches the two exactly: the
  history must belong to the record's account, each sign-off is matched by
  its own hash, and a sign-off in the history on this result that the
  run's sign-offs leave out fails. Until now a later decision left out of
  the run's sign-offs could make an earlier one read as the decision in
  force.
- A record sealed before 2026-05-11T02:02:16Z (orchestrator 6c4b50b, which
  added the reproducibility section) has no `reproducibility_context` and a
  bundle hash computed without it. The verifier now reads such a record
  with that recipe and names it in the report (`bundle_hash_recipe`),
  instead of failing it on a section it never had. It does so only when
  the key is absent, the envelope timestamp (inside the envelope hash) is
  before that time and, for a record on the public log, the log integrated
  its entry before then, so a later record with its section removed still
  fails. Genuine records this concerns: runs 132 to 135, 138 to 140 and 153
  to 157, sealed from May 5 to May 10, 2026. Runs 132 to 140 still fail,
  because their public-log anchor carries no log identifier (the verifier
  reports `LogID is empty`).

Records sealed before this release hash exactly as before, except those
sealed before 2026-05-11T02:02:16Z with no reproducibility section, which
are now read with the recipe they were sealed with; and none can carry a
sign-off requirement: earlier servers refused a policy with a
`signoff` field, as they refuse every unknown key. What v0.29.1 accepted
and this release fails is a run's sign-offs given beside a history they do
not match exactly.

### v0.29.1: built with Go 1.27.4

The same verification code as v0.29.0 (only the version string changes),
built with Go 1.27.4, which fixes a Go standard-library advisory
(GO-2026-6859: a race in net/http's MaxBytesReader could crash an HTTP/1
server). The verifier reaches net/http only as a client of the public log;
no check, verdict or exit code changes. Every workflow (tests, fuzzing,
CodeQL and release) now uses Go 1.27.4, and `govulncheck` reports no
vulnerabilities.

### v0.29.0: a required review must be sealed, and interrupted chain places

- A policy rule with `"required": true` in its `ai_review` is met only by a
  sealed review. `--policy` and `--account-policy` fail a record whose rule
  required a review and that seals none, even when it seals an answer hash,
  and accept an AI review halt receipt naming `AIVP_T4_REVIEW_REQUIRED` only
  when the rule that allowed the step requires a review. Until now a step
  whose answer was only white space sealed its answer, ran no review and
  verified.
- `--signals` reads a new kind of event, `chain.interrupted`: a sign-off or
  policy change whose public-log entry was never confirmed has its place
  closed by a sealed, anchored record that names the chain, the place, the
  record that was being logged and the leaf its entry would carry.
  `--signals`, `--signoff-history`, `--policy-history` and
  `--account-policy-history` accept a skipped place through one that names
  that chain and place, and the report lists each. The sign-off history also
  fails a skip whose record names another account.

Every other check passes and fails as in v0.28.0. Records sealed before this
release hash exactly as before; the one record v0.28.0 accepted that this
release fails is one whose rule required a review and that sealed none.

### v0.28.0: successful runs in the feed, restore gaps, and a required AI review

- `--signals` reads two new kinds of event: `run.sealed`, a successful run's
  record naming the run and the exact record it sealed, and `chain.gap`, a
  restore gap.
- A restore gap is a sealed record, anchored as its own entry, that names the
  places a chain skips after a restore from backup. `--signals`,
  `--signoff-history`, `--policy-history` and `--account-policy-history`
  accept a skip only through one that names that chain and exactly the
  places skipped, and the report lists each gap. When the point given to
  `--signals-after` lies inside a gap, the check fails and names it.
- A policy's `ai_review` may carry `"required": true`; `policyhash` binds it,
  and `--policy` and `--account-policy` run the requirement again from the
  sealed answer hash.
- `--aivp-trace` given for a step that sealed no AI review, with
  `--account-policy`, now fails with the trace check's own reason (the step
  records no review to check the trace against) instead of a truncated line
  about the policy's contradiction choice. A step that sealed a review is
  checked as before.

Every other check passes and fails as in v0.27.0. Records sealed before this
release hash and verify exactly as before.

### v0.27.0: what the AI review found, and the trace that proves it

A record whose AI review ran now carries a review block: the review setup,
the SHA-256 of the trace the review checked, the checker, what the account
policy chose a contradiction finding does (`halt` or `record`), the outcome
and the finding. The report prints it and `--json` carries it as
`ai_review`; verification fails when the block contradicts itself or the
record. An AI review halt receipt with the block is version
`vfa.aivp_t4_halt.v2`.

`--aivp-trace FILE` re-runs the contradiction check on the trace the record's
owner kept from the run's response: the file must hash to the sealed trace
hash and reach the sealed finding. With `--job`, `--aivp-traces DIR` checks
every step's trace. With `--account-policy`, the sealed choice must be the
one the account policy's fired rule makes, and a policy may now carry
`ai_review` on itself and on its allow rules (`policyhash` binds it).

The check this release re-runs is the server's own (`internal/aivpcheck`,
identical in both repositories), held to the review engine's results on 951
traces. Every other check passes and fails as in v0.26.0.

### v0.26.0: what a sign-off decision means, and who decided a publication

`--signoff` now prints, under the decision in force, what it means, and
`--json` carries it as `latest_meaning`. A decision means the same on every
kind of result: approve states that the approver agrees with the result
signed, a record's result, a job's result or the stop a refused or halted
run's receipt records; reject states that the approver judges it wrong.
Neither releases nor blocks anything on its own.

`--signals` reads run publications in format v2
(`verdifax.run-publication.v2`), which seals who decided: `owner`, the
account's owner key, or `verdifax_admin`, a Verdifax admin key, which can
withdraw any public record and publish only records it made itself. The decision is in the publication's hash, so
a withdrawal by Verdifax cannot be passed off as the owner's. The report
marks such an event "by a Verdifax admin key", and `--json` carries
`decided_by` on each publication event. A v1 publication, sealed before v2,
verifies as before and reads as the owner's, the only key that could make
one.

Every other check passes and fails as in v0.25.0.

### v0.25.0: an event committed by a later entry

Each event in a signal feed names the hash of the event before it, and every
public-log entry seals that hash with the event's own. So when an event was
filed without a public-log entry of its own (the log could not be reached in
the ten minutes after it), the next event that has an entry commits it: the
event cannot have been changed since, because every hash between them is
recomputed and linked. `--signals` now reports such an event by number, with
the later event whose entry commits it, and says that its time is proven
only by that later entry, not by its own clock. A feed with any such event
exits 3 unless `--allow-partial` is given, the same code a record whose
anchor covers only part of it gets.

Nothing else changes. An event with no entry and no later logged event after
it still fails, a receipt sealed as requiring its entry (`anchor_required`)
still fails without it, and an event that was changed still breaks the
chain. A fully logged feed verifies as before, exit 0.

### v0.24.0: the owner publishes records

An account's owner key can now make one of the account's sealed records
public on its random link, or withdraw it, with `POST
/account/runs/{id}/publish` and `/unpublish`. Each decision is a run
publication (`verdifax.run-publication.v1`, leaf kind `run_publication`)
naming the run, its record hash, its job and step, and the time, sealed with
its place in the account's signal feed and anchored on the public log. The
feed carries it as a `run.published` or `run.unpublished` event. The
service's own admin key still publishes only records it made itself.

`--signals FILE` checks these events like the others: the entry must verify
on the public log as a run publication, seal the event's place, and name the
event's run. Since v0.24.0, the verifier reads a feed that holds a
publication event; an earlier release refuses the kind as unknown.

### v0.23.0: the signal feed and failure receipts

An account's control signals now form one ordered feed: refused, halted and
failed runs, policy changes, sign-offs, approver keys registered or revoked,
and member and feed keys created or revoked. Each event is numbered within
the account and names the previous event's hash, and that place is sealed
inside the event's own entry before the entry is anchored on the public log:
in a receipt's `receipt_context.signal`, in a policy change's or sign-off's
`signal`, or in a new key-change entry (kind `key_change`).

A run that fails with a server error now seals a failure receipt
(`failure_receipt`, version `vfa.failure_receipt.v1`) naming the request,
the stage that failed and an error class, anchored like every receipt. The
raw error text never enters it.

`--signals FILE` checks a saved `GET /signals` response: every event's entry
must verify on the public log as its own kind, seal the event's place, belong
to one account, and link to the event before it without a gap.
`--signals-after N:hash` checks that a later page continues from the last
event a system already read. The feed shows the signals Verdifax recorded
for the account; it cannot show one Verdifax never recorded.

The verifier reads these fields since v0.23.0. Records without them verify
exactly as before.

### v0.22.0: customer sign-off on results

An account can now register approver keys, and an approver can sign off a
result: approve or reject one exact record, a refused or halted run's
receipt, or a whole job by its final step. Each sign-off is signed on the
customer's machine with a key Verdifax never holds, anchored on the public
log, and linked to the account's previous sign-off. A later sign-off on the
same result supersedes the earlier one; nothing is deleted.

`--signoff FILE` checks the sign-offs given for a record or receipt and
names the decision in force. `--approver-key FILE` pins the approver.
`--signoff-history FILE` checks an account's whole chain, and runs alone.
A sign-off shows a registered approver key signed that decision on that
result; it does not show the review was careful, the result was right, or
who the person is. This release does not change the record format, so every
verdict stays as it was.

### v0.21.0: accounts

Every API key now belongs to one account, for life. A record names the
account in `nrep.account_id`, and a refused or halted run names it in
`receipt_context.account_id`. The account number is a label Verdifax
assigned, not a verified company identity.

An account can have its own policy, which every key in the account must
pass on top of the key's own. The account's rules run first, then the
key's own policy or, for a key with none, Verdifax's built-in policy. A
run is admitted only when both allow. An allowed run seals the account's
decision in `epa.account_policy_gate`, and a refused or halted run seals it
in `receipt_context.account_policy`. An account policy is the customer's
own; Verdifax did not write, review or approve it. The verifier fails an
account decision that names no account, names another author, or names no
change in the account's history. A halted run's receipt fails if either
sealed decision is a refusal.

`--account-policy FILE` runs the account's rules again on the sealed
inputs, as `--policy` does for the key's. `--account-policy-history FILE`
checks the account's chain of policy changes, and fails unless every change
belongs to the account the record names and the record names one of them.
Run alone, it checks the chain and that every change is one account's.

The `--policy-history` report now lists each change's `chain_id`, and a
receipt's policy line now shows the sealed outcome, or says the policy's
rules did not decide the run. These records need
this release, because older releases refuse fields they do not know.
Records without the new fields hash exactly as before, so their verdicts
do not change.

### v0.20.0: customer policies, run again by the verifier

A customer can now load its own policy on an API key. A record decided by
a policy says who wrote it (`source`), names the policy's exact text by
hash (`document_hash`), and seals the values the rules read (`inputs`). A
refused or halted run seals the same in `receipt_context.policy`. These
records need this release, because older releases refuse fields they do
not know.

`--policy FILE` now runs the rules itself, with a copy of the server's decision
code, on the sealed inputs, and fails unless it
reaches the sealed rule and outcome. It also checks the exact text hash.
A pass shows the rules were applied to what was declared. The declared
values are the customer's statements, and the rate counts are the
server's, so a pass does not show the values were true. Verdifax did not
write, review or approve a customer's policy.

`--policy-history FILE` checks a key's chain of policy changes: each change
is signed by the key holder's request key whenever one is registered,
linked to the one before it and anchored on the public log, so a change that was removed,
reordered or rewritten fails. Given with a record, it also fails unless the
record names a change in the chain.

Verdifax's built-in policy is now checked the same way. This release
carries every built-in policy text Verdifax has run and runs it again with
no `--policy` file. A record that names Verdifax as the author must name
one of those texts. A record with no `source` field reads as built-in
only when its policy hash is a built-in version, and otherwise as "not
recorded". Records without the new fields hash exactly as
before, so their verdicts do not change.

### v0.19.0: job maps and request signature version 2

`--job FOLDER` checks one job's records: each record in full, then the map
of links between them. Steps can split into branches and join again. It
names any step that is missing, swapped or repeated and any branch that
goes nowhere. A job with one final step that leads back to every record is
COMPLETE. A job with no final step is OPEN and exits 3, or 0 with
`--allow-partial`, because nothing shows whether more steps were cut off.
A job map covers what was sent. It cannot show a step that was never sent.

A link to a record from another Verdifax account is reported as supplied
and verified when that record is in the folder, and otherwise as not
supplied: until then it is the customer's statement.

Request signature version 2 covers the whole request through a hash of its
exact signed bytes, and names the payload, program, route, registry record,
AI output and job directly. `--request FILE` passes only if the signature
covers those exact bytes, which is how a reader reaches fields the record
holds only as hashes. Version 1 signatures still verify.

Refused and halted runs can now carry a job and a signature. They sit in
`receipt_context`, which the receipt's public-log entry binds through
receipt anchor v3. `--signer-key` and `--request` now apply to receipts.

`--help` now lists `--policy`, `--signer-key`, `--request` and `--job`. A
file that starts with a byte-order mark is named as the cause and exits 2.
Comments in this source now say AIVP. Records without these fields hash
exactly as before, so their verdicts do not change.

### v0.18.0: request signatures

A customer can now register a public key and sign each request on its
own machine, so Verdifax never holds the private key. The record seals
the signature in `nrep.request_signature`, and the section hash the
complete-record anchor covers includes it.

This release reads that section. A signature that does not match the
run's payload hash, program, route, registry record, time and nonce
fails the record. `--signer-key FILE` names the signer: it fails unless
the record carries a valid signature from the key in the file, including
on a record with no request signature.

Without `--signer-key` a passing check reports consistency, because the
key comes from the record. The signature covers the request, so it shows
who requested the run and nothing about whether the key holder accepted
the outcome. Records without the section hash exactly as before, so their
verdicts do not change.

### v0.17.15: the same verification code as v0.17.14, released

v0.17.14 was tagged but never released: its release workflow runs the
full test suite first, and under the race detector the suite took
longer than the 30-minute limit, so no binaries were built. The tag
stays as it is. v0.17.15 has the same verification code as v0.17.14;
only the version string and the test workflow change. The workflow now
runs the suite twice: under the race detector with -short, which skips
the forger-mode tests (they start no goroutines and run thousands of
verifications each), and then in full without the race detector. In CI
on the v0.17.15 commit the two steps took 1 minute 40 seconds and 4
minutes 11 seconds.

### v0.17.14: copy groups switched off only where the server wrote them differently

v0.17.13 switched each of three copy groups off for every record
anchored before one boundary, but the server's stored records show it
wrote some of those copies equal before the boundary too: runs 202 to
212 wrote the proof section's checkpoint equal to the anchor's. Runs 132
to 139 sealed no AI review, so the PIA hash group, which is compared
only where the review ran, never applies to them, and its window starts
at run 140. On run 208
(June 2, 2026) in internal/artifacts/testdata the checkpoint copy,
written equal, was left uncompared, so a rewrite of it alone verified;
v0.17.12 had compared it. Each group is now switched off only inside the
windows, by the time the public log signed the record's first entry,
that span a run of consecutive stored records which all wrote the copies
differently (the README lists them), and compared everywhere else. A
test fails if any window switches off copies a genuine fixture wrote
equal, and the forger's rewritable-path count on every genuine fixture
is pinned (run 208: 287, one fewer than under v0.17.13). Every stored
record keeps the verdict v0.17.13 gave it, and the counts on the
October 2026 hardware run and run 249 are unchanged.

### v0.17.13: every generation of record verifies as it did before the copy groups

v0.17.10 to v0.17.12 rejected genuine records as rewrites. Three copy
groups describe values the server began writing equal only at a known
point, and they were applied to every record: the PIA hash as the fifth
execution id (written from October 2, 2026, evening), the proof
section's ledger name and Rekor time (from May 28, 2026) and its
checkpoint (from June 3, 2026). Run 208 (June 2, 2026), kept in
internal/artifacts/testdata, failed with exit 1 where v0.17.9 gave it
partial coverage and exit 3, and so did records of the same generations
the server holds. Each group now applies from the time the public log
signed the record's first entry, which the log's signed entry timestamp
covers, so a rewrite cannot move a record across a boundary without
failing the anchor check. Each boundary is the anchoring time of the
first record that wrote those copies equal, found by running the
verifier read-only over every record the server has stored (the server
repository's cmd/verdifax-verdict-map): every stored record now earns
the verdict v0.17.9 gave it. A new test lists every record and receipt
fixture in the repository with its class and the verdict and exit code
it must earn, fails on any fixture it does not list, and supplies every
genuine record to the copy, duplicate and gate tests. A test also pins
each anchored receipt's forger result: run 241's receipt, whose v1
anchor does not bind the run number, has one rewritable path, run_id;
the four with a v2 anchor have none. The counts on the October 2026
hardware run and run 249 are unchanged.

### v0.17.12: the same verification code; allocation sizes no longer computed

The four digest helpers in internal/artifacts/sealing.go sized their
part lists in advance, three from a length times two plus one and one
from a length plus one, which CodeQL reports as an
allocation size that may overflow (four open alerts on the repository
since October 26, 2026). The tables are a few dozen rows, so no
overflow was reachable, but the lists now grow by appending instead of
being pre-sized, and the alerts close. Every digest is byte-identical;
the verification code is otherwise unchanged, and only the version
string changes.

### v0.17.11: gates named and tested, receipts under every flag, and the forger's best variant

Round 45 of the external review found two copy groups that a field
the record itself declares could switch off: the proof-of-execution
section's entry number, time and checkpoint were compared with the
anchor only while the section's own ledger name said rekor, and the
PIA hash was compared with the execution ids only while it was present,
so a deleted PIA hash verified in plain mode while the forger mode
reported the same deletion as stopped by AMD's report. The entry
groups now read the anchor's ledger name, which the verifier dispatches
on, and the section's name is a copy of it; the PIA hash must be
carried and equal whenever the AI review's outcome says it ran. Every
condition under which a group compares nothing is now a named gate in
boundcopies.go, with the field a forger would change and the value that
switches the group off; a test switches every gate off on every record
generation and requires the public log or AMD's report to catch it
unless the record already publishes that field as rewritable, and
another fails any group that returns no value for a path the record
carries without a declared gate.

The transcript's input hash no longer has two acceptable sources: from
run 248 (2026-10-18, the first public record built by orchestrator
32d7122) it must equal the execution record's proof hash, and before it
the AER hash, decided by the record's anchored clock. Each category
section's own hash and the copy in its seal are a group (the previous
excuse, that the verifier recomputed both, was false for the seal
copy), and the anchor's ledger name is stated again in the proof
section. The pre-anchor table's rows are compared from one list the
check and the enumeration test share: the policy gate's outcome (when
the EPA carries its block), the run clock (the clock the actor
signature covers) and the deny-receipt row (empty in a sealed run) are
compared now, the two value-checked rows are named as such, and the
allow token's hash is named table-only, since the record displays the
token nowhere.

The flags that apply only to audit bundles (--strict, --allow-partial,
--policy, --show-evidence-summary) were silently ignored on a receipt
document, as --self-hosted-receipt was on a bundle, and --tamper-test
did nothing on a receipt. Every flag now names the inputs it applies to
and is refused with exit 2 on the others, and the tamper test runs on a
receipt document, plain and as a forger who recomputes the receipt's
hash, judging each change by the receipt's hash, its public-log entry
and the entry's signer and timestamps. A receipt document whose ok flag
is false is refused as not one the API serves.

The forger mode tries each change in every copy that held the value,
in one copy alone, and in one copy with each gate of its group switched
off, and reports the variant the forger got furthest with (--json names
it); an edit that only checks a rewrite might satisfy reject is retried
once with a well-formed value, as one that no longer decodes already
was. On the October 2026 hardware run the uncovered paths fall from 55
to 48 and the rewritable paths from 297 to 291: the five category seal
copies, the proof section's ledger name and the provenance block are no
longer rewritable, and the PIA hash is, through the AI-review outcome,
which that record never bound. Run 249 takes 1,134 forger changes; the
public log stops 1,006 and strict reading refuses 128. Every public
record and every readiness record passes unchanged; the round-6 and
round-7 category rewrites in testdata, which left a seal's copy of the
section hash stale, now fail on that copy, and the fuller rewrite that
updates the copy keeps the partial verdict those records earned.

### v0.17.10: every duplicated value accounted for, and the attestation summary compared with the report

Round 44 of the external review found twelve values the record stores
twice that the v0.17.9 copy check did not cover, each rewritable on the
October 2026 hardware run while its original was bound: the AIVP
kernel's output id stated again as the PIA hash, the run entry's
number, time and checkpoint stated again in the proof-of-execution
section, the transcript's input hash (a copy of the AER hash), and the
guest measurement, report id, TCB values, report version and report
data stated in the attestation's verification block. The copy groups
now cover the first three kinds and more (the sequence id, the record
clock, the manifest hash, the server commit, the migration token's
state hash, the transcript hash and the caller's attested decision, each
stored twice), and a SEV-SNP record's verification block, measurement
and report-data fields are compared with the raw AMD report instead of
being trusted. A test enumerates every value the published records store
more than once and fails unless each is a copy group, is checked
another way, or is a listed coincidence of independently declared
values. Every public record and every readiness record passes
unchanged; the round-6 and round-27 rewrites that flipped the AER's
decision alone now fail outright, because the EPA's attested context
still carries the original.

The forger mode writes a change into every copy that held the same
value (not into every path of a group), handles list items and numbers
as copies, and places a change caught by several checks in the first
tier of the stated order. On the hardware run the rewritable paths fall
from 320 to 297, the uncovered paths from 72 to 55, and the AMD tier
grows from 23 to 53 changes; run 249 takes 1,130 changes, the public log
stops 1,002 and strict reading refuses 128. Internal: the synthetic
round-7 fixtures carry their test log's entry in the proof-of-execution
section, as a real record would.

### v0.17.9: every copy of a bound value must agree, and the rewritable paths listed

A record stores some values more than once: the envelope identifier in
three sections, each section's sealed hash again in the final VFA, the
AER hash in the final VFA, the proof-of-execution section and the
execution record, the transport, program and payload hashes in the
execution record, the envelope and the payload, and the six execution
ids in three lists. The public-log entry or AMD's report binds one copy;
the others were read by nothing, so a rewrite could change a copy and
keep the bound value. Verification now fails when any copies disagree.
This is a new check in normal verification; every public record and
every readiness record passes it unchanged.

`--tamper-test --recompute-hashes` writes a change to such a value into
every copy, as a forger would, and lists the rewritable paths (paths
where a change verifies after the rewrite) with their number, in the
report and in `--json` as `rewritable_paths`. A change that only an
internal hash or a consistency check rejects, but whose rewrite still
fails, now has its own tier instead of counting as not stopped. On the
October 2026 hardware run the rewritable paths fall from 372 to 320 and
its uncovered paths from 82 to 72; run 249 takes 1,131 changes (the
public log stops 1,003, strict reading refuses 128). The release
workflow now runs the full test suite on the tagged commit and builds
nothing unless it passes.

### v0.17.8: strict tiers for `--recompute-hashes`

v0.17.7 counted a change as stopped when a decode failure or the actor
signature caught it. A decode failure can come from the test's own
malformed edit, and Verdifax holds the actor keys, so neither shows that
the public log catches a forger. Each change now lands in one tier:
stopped by the public log, stopped by AMD's signed report, refused by
strict reading, stopped only by the actor signature, or not stopped. An
edit that no longer decodes is retried with a well-formed value, and
`--json` lists every change with its checks and tier. The test exits 0
only when no change is left not stopped or stopped only by the actor
signature. On every complete public record the public log stops every
change except unknown keys and a removed record kind, which strict
reading refuses (run 249: 1,005 and 128 of 1,133). Normal verification
is unchanged.

### v0.17.7: which check caught each change, and `--recompute-hashes`

`--tamper-test` now names, for every change that fails, the checks that
caught it. The new `--recompute-hashes` flag makes the test play a
forger who recomputes every hash the record stores after each change,
so only the public-log entries, their signer and timestamps, the actor
signature and AMD's report signature can stop it. It reported every
change stopped on every complete public record (run 249: 1,133), a count
v0.17.8 corrected, and 372 rewritable paths on the October 2026 hardware
run, a count v0.17.9 replaced with 320 under a published counting rule.
No check, verdict or exit code of normal verification changes.

### v0.17.6: `--tamper-test` covers empty values, sections and additions

v0.17.5's tamper test changed only non-empty values and deleted only
keys that held one. It now also changes empty, false, zero and null
values, deletes whole sections and lists, removes and appends list items,
and adds an unknown key to every object; deleting a key that holds an
empty value is not tried, since the record reads the same without it. On
every complete public record each change still fails (run 249: 1,232
changes). On the October 2026 hardware run the uncovered list grows from
74 to 82 paths: the AI review summary, actor and formal-verification
sections can be deleted whole, an empty halt-receipt hash can be filled
in, and two scaffold flags can be flipped. No check, verdict or exit
code changes.

### v0.17.5: `--tamper-test`, and uncovered fields named

`--tamper-test` runs the check both Verdifax offers ask a customer to
make: change a sealed record and see it fail (see above). For a record
without a complete-record anchor, the report now names every field no
hash covers on a `Not hash-covered` line, and `--json` adds
`uncovered_fields`. No check, verdict or exit code changes. The October
2026 hardware run is added to `testdata/round40` with tests for both.

### v0.17.4: README corrections

Documentation and the version string only; the verification code is the same as
v0.17.3. The v0.10.0 notes
now say to re-verify with v0.17.2 or later instead of naming v0.14.5,
which is retracted. Supported versions now says
exactly which Go commands warn about a retracted release and which ways
of pinning a version Go does not check.

### v0.17.3: releases before v0.17.2 are retracted

`go.mod` retracts every release from v0.1.0 to v0.17.1 (see Supported
versions). No check, verdict or exit code changes from v0.17.2. A new
test, `TestKeyPeriodsOverlapOnlyInKey2sDocumentedWindow`, fails if any
second is accepted by no key, or by two keys anywhere except key 2's
documented one-hour window around the hardware run's entry, which lies
inside key 1's period by design.

### v0.17.2: built with Go 1.27.3

The same verification code as v0.17.1 (only the version string changes),
built with Go 1.27.3, which fixes a Go
standard-library advisory (GO-2026-6809: crypto/x509 now refuses known
compromised intermediate certificates). The verifier reaches that code
only through the standard library; no check, verdict or exit code
changes. Every workflow (tests, fuzzing, CodeQL and release) now uses
Go 1.27.3, and `govulncheck` reports no vulnerabilities.

### v0.17.1: no second at which two keys are both accepted

In v0.17.0 a key's period included its end second, so at exactly
2026-10-24T15:59:19Z both key 1 and key 3 were accepted. No entry was
logged at that second, and Rekor's signed entry timestamp means none can
be now, but the overlap had no purpose. From this release every period
runs from its start up to, but not including, its end: key 1 is
accepted only for entries logged before the switch, and key 3 from the
switch on. Key 2's one-hour window around the hardware run's entry is
unchanged in effect. Every public record and test vector keeps its
verdict and exit code. `TestExactlyOneKeyIsAcceptedAroundTheSwitch`
checks the second before, at and after the switch.

### v0.17.0: log-signing key 3, held in AWS KMS

The production orchestrator now signs public-log entries with key 3,
an ECC_NIST_P256 key in AWS Key Management Service whose private key
never leaves KMS (orchestrator aef1b3e and 04d06fd). The switch took
effect at 2026-10-24T15:59:19Z. This release pins key 3 for entries
logged from that moment on and limits key 1, whose private key was a
file on the server volume, to entries logged up to it, so a copy of
key 1 can never vouch for a later entry. Every record logged before the
switch verifies exactly as before.

Key 3 signed three entries before this release was published, all from
private test runs on the day of the switch. Entry 3441033974 is the
run entry of private test run 254. The server then signed the run's
complete-record entry with the old key path, which is empty once KMS
signing is configured, so run 254 stopped before that entry: it has no
complete record and nothing a verifier can check, and its stored run
row still reads as successful. Orchestrator 04d06fd fixed it, and run
255 then logged both of its entries (3441086489 and 3441086501). Tests in `key3_test.go` check that
key 1 is refused after the switch and key 3 before it.

### v0.16.0: a partially covered record is not reported as verified, and exits 3

A record the public log covers only in part, either sealed before leaf
v5 (the October 2026 hardware run is one) or a v5 record without a
verified complete-record anchor, printed `VERIFIED AND ANCHORED, PARTIAL
COVERAGE` and exited 0. Its descriptive sections, including the
decision, the approval chain and the real-world effects, are sealed only
by hashes inside the bundle. An external review on 2026-10-19 took the
published hardware run, flipped its decision to deny, changed the
approver, added a confirmed wire transfer and raised its SLSA level,
recomputed those hashes and kept the real public-log entry; v0.15.3
reported it as verified with exit code 0, so a script gating on exit
status accepted it. The limit was disclosed, but the verdict and exit
code vouched for it.

From v0.16.0 such a record reads `ANCHORED, PARTIAL COVERAGE`, with a
line saying not to rely on the unanchored sections. The JSON
`verdict_tier` is `ANCHORED_PARTIAL_COVERAGE` instead of
`VERIFIED_ANCHORED`, and the exit code is 3. `--allow-partial` restores
exit 0 for anyone who accepts partial coverage knowingly. No check
changed: every record passes or fails exactly as before, and
complete-record anchored records, receipts and failures keep their
verdicts and exit codes. Tests in `round27_test.go` replay the
reviewer's rewrite of the hardware run and the six round-six rewrites.

### v0.15.3: the record identity line says what the identifier is

Report wording only; no verdict changes. The envelope identifier v0.15.2
checks is derived from the payload the caller sends (`env-` followed by
the first sixteen hex characters of its admission hash): it repeats when
the same payload is sent again (runs 237, 238 and 239 share one) and is
not a unique run number. v0.15.2's report and this README called it a
run identifier minted by the server; v0.15.3 says what it is. The check
itself is unchanged and its reason is unchanged: every `/attest`
preimage carries `attest:` where a record carries this identifier, and
`/attest` has used that prefix since its first version (orchestrator
27da552, 2026-09-03T01:47Z).

### v0.15.2: a record must carry a run envelope identifier

The orchestrator's `POST /attest` endpoint signs, with log-signing key 1,
a leaf in the same legacy form as records sealed before run 236, carrying
`attest:<key id>:<subject>` where a record carries its envelope
identifier and the caller's digest where a record carries its execution
record hash. v0.15.1 and earlier would accept a record built around such
an entry and report it as VERIFIED AND ANCHORED with partial coverage
(the pre-v5 tier; never complete-record coverage, which needs a second
entry of a form `/attest` never produces). v0.15.2 fails any record
anchored on the public log whose envelope identifier is not in the run
envelope form (`env-` followed by sixteen lowercase hex characters, which
the server takes from the payload's admission hash; the check reads the
form and does not recompute that hash), and any record in a pre-table leaf form (v1, v2 or v3) whose
entry the log integrated at or after run 236's first entry
(2026-10-15T19:51:06Z). Every genuine record keeps its verdict; a test
builds the forgery and checks it fails.

### v0.15.1: --policy refuses documents other readers would read differently

From an October 2026 external review. `--policy FILE` now reads the
policy document under the strict rules bundles are read with
(`internal/artifacts/strictjson.go`) and refuses, before any hash is
computed: a key that is not byte-for-byte a field of the policy
document (an unknown key such as an extra `override_rules` array, which
Go ignored while jq or Python kept it; or a case variant such as `Rules`
for `rules`, which Go matched while other readers saw no rules); two
keys in one object equal under case folding, including exact
duplicates; a number not written in its canonical spelling (`1.0`,
`1e2`); invalid UTF-8, an unpaired surrogate escape or NUL in a string;
and any rule that sets a non-zero `priority`, a reserved field that no
evaluation code reads and the policy hash excludes, so two documents
differing only in it hashed the same. Such a document is now refused
with the path named, instead of hashing as if the extra content were
not there. Verdicts of every record are unchanged, and the production
default policy keeps its hash. The orchestrator's own policy reader
(`psl.Parse`) applies the same rules from the same date, so a policy
document is read the same way, or refused, by both.

### v0.15.0: the policy gate's decision is read, and a policy document can be checked

Records sealed from orchestrator 564f1d4 (October 19, 2026 UTC) on
carry `epa.policy_gate`; this release reads it, prints it, and adds
`--policy FILE` (see above). Verdicts of every existing record are
unchanged: the section is covered by the existing EPA section hash,
whose recipe appends it last and omits it when absent, so a record
sealed before the field existed hashes exactly as before. The
policy-hash port is checked byte for byte against the orchestrator's
own hashes. One deliberate difference from the orchestrator's policy
reader: a document that names the same key twice in one object (exact
or case-variant) is refused, because other readers would keep different
values.


### v0.14.7: SEALED requires the public-log entry and its signer

Report wording only; no verdict changes. v0.14.6 and earlier set the
actor line's SEALED label once the leaf rebuilt from the record matched
the leaf hash the record itself states. An editor who substitutes the
actor section, re-signs it with their own key, rebuilds the pre-anchor
table and recomputes that stated leaf hash got the label, although the
public-log entry no longer matched and the verdict was FAILED with exit
code 1 under every flag. v0.14.7 sets SEALED only when the public-log
entry also matches (inclusion proof, signed checkpoint, and the entry
naming this leaf) and a published Verdifax log-signing key signed it.
This applies to version-3 leaves as well as versions 5 to 7. Genuine
records keep the label; a test substitutes run 249's actor section.

### v0.14.6: the actor section on leaf v5 to v7 records reads as sealed

Report wording only; no verdict changes. On records anchored with a
version 5, 6 or 7 leaf, the anchored pre-anchor table carries the actor
section's four values (actor id, public key, signature and signing
time), and the verifier already checked each against the record, so a
changed actor section already failed. The report now says so: when the
signature verifies, the leaf is this run's and the table is consistent,
the actor line reads "consistent and SEALED to the anchor", as it
already did for version 3 leaves. The key is still the one the record
supplies, so the line still says identity is not established. Production
run 249 is carried as a test.

### v0.14.5: strings every reader reads the same way

From an October 2026 review by Google Gemini. Strict reading now also
refuses invalid UTF-8, an unpaired UTF-16 surrogate escape, and the NUL
character in any string. Go replaces the first two with U+FFFD while
other readers keep or reject them, so a reader and this verifier could
show different text; NUL is the separator several sealed digests join
on. The Verdifax API refuses NUL in requests, and no genuine record
carries any of the three, so every real record keeps its verdict. Tests
also pin that `-0` is refused and that small and large numbers follow
the canonical spelling (`0.00005`, `5e-7`, `1e+21`).

### v0.14.4: every receipt failure names every cause

Wording only, from round fourteen of the external review; no verdict
changes. The run 242 cutover failure and the off-log anchor failure now
name every cause (rewritten, invented, an altered anchor, or a
deployment that does not anchor receipts), and a receipt clock written
with an offset is printed with its UTC instant, so it no longer reads as
contradicting the UTC cutover.

### v0.14.3: the receipt cutover message names every cause

Wording only, from round thirteen of the external review; no verdict
changes. The run 241 cutover's failure now names every way a receipt
can lack an anchor (stripped, invented, anchoring failed at issue time,
or a deployment that does not anchor receipts) instead of stating that
every receipt since then carries one, and the README states that the
remaining limit covers invented receipts too, not only stripped ones.

### v0.14.2: receipts dated from run 241 on must be anchored

Answers round twelve of the external review, which found no break and
suggested this. A receipt dated at or after run 241's clock, the first
receipt the Verdifax API anchored on the public log, fails if it carries
no public-log anchor, even with `--allow-unanchored`, unless
`--self-hosted-receipt` is passed. A stripped receipt now has to claim a
date before receipt anchoring began to be reported as self-consistent
only. Every real record and receipt keeps its verdict.

### v0.14.1: receipts dated from run 242 must seal anchor_required

Answers round eleven of the external review, which found no break and
suggested this. A receipt dated at or after run 242's clock without
`anchor_required` fails, even with `--allow-unanchored`; the new
`--self-hosted-receipt` flag exempts receipts the person checking knows
came from a deployment that does not anchor receipts. A stripped
receipt now has to claim an earlier date to be reported as
self-consistent only. The usage text now lists `-allow-unanchored` and
receipts. Every real record and receipt keeps its verdict.

### v0.14.0: receipt anchor v2, run numbers bound

Answers round ten of the external review. A v1 receipt's run number
was printed as part of its identity although no hash or log entry
binds it; it is now printed as "from the document, not checked", and
receipts lead with their envelope. Receipt anchor v2 binds the run
number in the leaf, and receipts anchored under v2 seal
`anchor_required`, so deleting, downgrading or moving their anchor
fails. Existing receipts and records keep their verdicts; run 241
verifies as before.

### v0.13.1: receipt messages name the receipt

Wording only; no verdict changes. A receipt document refused by strict
decoding is now reported as a receipt ("Receipt JSON"), not as a
bundle; a receipt followed by trailing data is refused for that data
instead of being read as a bundle with an unmodeled key; and a
public-log leaf mismatch says "the record claims" rather than "the
bundle claims". Adds the first production receipt anchored on the
public log (run 241, 2026-10-16, log-signing key 1) as a test vector.

### v0.13.0: receipts, and pinned number spelling

Checks refused and halted runs' receipt documents and their public-log
anchors (`receipt_anchor`, recipe `verdifax.ledger.receipt.v1`, window
600 seconds), with `--json` output carrying `receipt_hash_ok`,
`record_values`, `anchored`, `signer_fingerprint`, `anchored_at` and
`anchor_gap_seconds`. This replaces the private receipt checker the
documentation used to name. Numbers must now be written in their
canonical form; every public Verdifax record keeps its verdict.

### v0.12.1: one record, whoever reads it

Refuses bundles whose JSON is ambiguous across readers (keys equal
under case folding, exact duplicate keys) or carries keys this verifier
does not model, with `FAILED` and exit code 1, as described under
[What this verifier proves](#what-this-verifier-proves-and-doesnt-prove).
Every public Verdifax record decodes strictly and keeps its verdict.
The report prints the checked decision values (`Record says`; JSON
`record_values`).

A copy of a record downloaded before 2026-10-16 that still stores the
entry's shard position as its entry number now fails with a reason
that says so and asks for a fresh download (`stale_entry_number` in the
JSON report), instead of a message that reads as tampering. The default
failure verdict now reads "at least one check did not pass" rather than
naming hashes, since a failure can also be a signer, timestamp or
window check.

Upgrade from v0.12.0: it accepts the case-variant forgery.

### v0.12.0: who logged an entry, and when

Pins the Verdifax log-signing keys, verifies every entry's signature and
Rekor's signed entry timestamp, requires a run's two entries to share
one signer with the record entry no older than the run entry, and adds
pre-anchor table version 3 and the version-7 leaf with a sealed
anchoring window, as described under
[What this verifier proves](#what-this-verifier-proves-and-doesnt-prove).
The JSON report gains `entry_authentication` (`signer_fingerprint`,
`signer_name`, `run_anchored_at`, `record_anchored_at`, `clock_epoch`,
`anchor_gap_seconds`, `window_sealed`, `anchoring_window_seconds`,
`reason`), and the human report gains `Logged by`, `Logged at` and
`Anchoring window` lines.

Every public Verdifax record verified under v0.11.0 keeps its verdict
under v0.12.0: all 48 entries of the 46 public records on
`api.verdifax.com` are signed by key 1 with valid signed entry
timestamps. One published record did not: the hardware evidence bundle
on verdifax.com stored the entry's shard position (2953123752) where the
global entry number (3075028014) belongs, so its signed entry timestamp
could not verify. A repaired copy, with only `rekor_anchor.log_entry_id`
and `rekor_anchor.signed_entry_timestamp` taken from the public log, is
in `testdata/round8/` and verifies.

Upgrade before relying on any record: v0.11.0 and earlier accept a
record re-logged under any key, and do not know table version 3, so
they report every genuine leaf v7 record as FAILED (the table has 35
rows where they expect 34).

### v0.11.0: deleting the complete-record anchor is detectable

Adds pre-anchor table version 2 and the version-6 leaf, and fails any
record whose anchored table requires a complete-record anchor it does
not carry, as described under
[What this verifier proves](#what-this-verifier-proves-and-doesnt-prove).
The JSON report gains `complete_record_requirement` (`sealed`,
`satisfied`, `reason`) and `pre_anchor.table_form`; the evidence
summary gains `record_anchor_requirement`. Every v5 and older record
receives exactly the verdict and exit code it received under v0.10.0;
the six round-seven strip forgeries of run 238 are kept in
`testdata/round7/` with that honest partial verdict, beside a synthetic
v6 strip that fails.

Upgrade before relying on new records: v0.10.0 and earlier do not know
table version 2 and report every genuine leaf v6 record as FAILED (the
table has 34 rows where they expect 33). That is a refusal, never a
false pass, but it means a relying party on an older release cannot
accept records sealed after the leaf v6 deploy.

### v0.10.0: complete-record anchor, and a closed leaf-binding gap

Adds the complete-record anchor check and the honest partial verdict
described under
[What this verifier proves](#what-this-verifier-proves-and-doesnt-prove),
and recomputes the `reproducibility_context` section hash, which earlier
releases left unchecked even though the bundle hash covers it.

It also closes a verification gap present in v0.1.4 through v0.9.0. From
v0.1.4 (2026-05-29) the Rekor check computed the Merkle leaf from the
anchor's `entry_body`, as it must, but no release ever compared that body
to the bundle's `leaf_hash`. Every check that rebuilds the leaf from the
bundle's own contents (the run binding from v0.5.0, the v3 actor and
scaffold seal from v0.8.0, the v5 pre-anchor table from v0.9.0) compared
its result against `leaf_hash`, a value the log never saw. A party able to
rewrite a bundle could therefore change any value those checks protect,
recompute the leaf, write it into `leaf_hash`, and keep the genuine
body, proof and checkpoint; the bundle still verified as anchored. This
was found on 2026-10-16 while reproducing the round-six review, and it
was demonstrated against live run 237 by rewriting an anchored
pre-anchor value: v0.9.0 printed `VERIFIED AND ANCHORED, FULL PRE-ANCHOR
COVERAGE`. That forged bundle is kept as
`testdata/round6/L1_leaf_hash_swapped_genuine_entry_body.json` and fails
under v0.10.0. Releases v0.1.0 through v0.1.3 did not read `entry_body`; they
walked the proof from `leaf_hash` itself, so this gap did not arise in
them. Re-verify any bundle
you accepted with an earlier release using v0.17.2 or later.
