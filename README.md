# Fleet Launcher v0.12.0

**Unreleased.** v0.10.0 remains on distribution hold. Fleet Launcher helps you plan roles and capacity for OpenCode Go and Claude Code Enterprise. Without independent approval matching the exact revision, stop after reading the documentation.

## First visit

For a read-only overview, give your assistant this request.

> Resolve main once at https://github.com/STRATCOM-Labs/fleet-launcher and read only README.md and BOOTSTRAP.md at that commit. Report the commit, supported profiles, offline examples and prerequisites for live use. Flag anything you cannot verify. Do not run code, inspect credentials, change settings or launch workers.

## Try the offline planner

1. Verify the [approved release](./BOOTSTRAP.md#verify-the-approved-portable-release) and [clean copy](./BOOTSTRAP.md#start-with-a-clean-copy). Stop if the release, revision or independent approval is missing or mismatched.
2. From the verified directory, use a supported Node.js version and choose either example. Both use fictional data and require no credentials, provider subscription, package installation or Docker.

```text
node fleet.mjs preflight opencode-go --demo
node fleet.mjs preflight claude-enterprise --demo
```

Each demo prints one JSON result with `"demo":true` and `"state":"ready"` and exits with code 0. Readiness applies only to the example. Omit `--demo` for a plan and exit code 3. Exit code 2 means the command is held. Check the [command and profile](#offline-planning-command) before continuing.

To compare [native and Compose layouts](./BOOTSTRAP.md#optional-backend-planning), read the example profiles. The Compose image is a placeholder. See the [delivery path](./BOOTSTRAP.md#select-the-approved-delivery-path) and [offline scheduling](./BOOTSTRAP.md#offline-scheduling) guidance.

## Approved setup

Only users with independent approval for the exact revision and local profile should use the [single setup prompt](./BOOTSTRAP.md#one-request-for-either-machine). [BOOTSTRAP.md](./BOOTSTRAP.md) governs setup, refresh and recovery. Review the [Windows operator prerequisites](./BOOTSTRAP.md#windows-operator-enrollment) before considering managed use.

**Managed operation is on hold.** Do not use the managed sources for live work. The Windows sources compiled in memory and passed synthetic checks. This package contains no qualified operator binary. The existing independent supervisor owns process identity, protected streams, the restricted worker and the original output handle. Both profiles require separate build review, Windows integration checks, authenticated enrollment, exclusive custody, independently verified receipts and explicit operational approval.

See [optional backend planning](./BOOTSTRAP.md#optional-backend-planning) for the read-only planner and synthetic home and work examples. Planning creates no service, session or reservation.

The [Windows supervisor handoff](./BOOTSTRAP.md#supervisor-handoff-and-evidence) in `WindowsSupervisor.cs` compares each task with the original session approval and independent journal evidence. It requires an existing trusted supervisor and separate provider integration.

Managed delivery requires the [operator-only GitHub App binding](./BOOTSTRAP.md#operator-only-github-app-access). Both Windows commands use the [protected local endpoint](./BOOTSTRAP.md#local-command-transport). Review [enrollment prerequisites](./BOOTSTRAP.md#windows-operator-enrollment) before any key generation. Existing independent authentication, one private repository, exact permissions, an isolated worker launch capability and an operator-controlled original output stream are prerequisites. The [bundled Windows host source](./BOOTSTRAP.md#protected-windows-command) requires a separately reviewed build, protected managed interop and pre-existing independent custody. No credentials or automatic migration are included.

The bundled native command consumes independently authorized standing policy and original session evidence. It checks the bounded roster and requests each eligible opening through a separate approved interactive console. The approved native stdio connection runs the bounded consumer. Production registration and observation are unqualified. See [native worker pull](./BOOTSTRAP.md#native-worker-pull) for the precise prerequisites.

The standalone entry can request one approved interactive opening or run a bounded consumer over an existing trusted local operator channel. Neither path installs software. The separate offline planner below cannot open a client or enable work. The embedded operator requires existing, independently attested access. No installed host binding, permissions or credentials are included.

The [operator-only proposal desk](./BOOTSTRAP.md#operator-only-issue-proposals) supports a manager and bounded delegated coordinators. Issues and Contents are separate capabilities on the same approved private repository. Submissions never authorize or reserve task execution.

## Manual distribution

See [release verification and notes](./RELEASE.md) for the read-only Windows matrix, exact independent approval record and deterministic portable archive. Only the approved publisher can distribute reviewed bytes.

## Storage and reclamation

See [storage admission](./BOOTSTRAP.md#storage-admission) for operator prerequisites and the two dry-run commands. The package exports `createSpaceGuard(source, approval, limits)`, `createDiagnostics(limits, now)` and `planReclamation(snapshot)`. The synthetic fixtures in [storage.test.mjs](./storage.test.mjs) demonstrate the exact structures. Their invented facts cannot authorize work.

A guard validates one protected allocation cohort. `admit({head, entry})` checks the exact proposed claimed transition. `check({head, entry})` repeats the measurement and compares the original owner, receipt, task, revision, scope, head and protected allocation. Only literal true permits the next guarded step. A failed check latches the guard closed. The durable reservation and unspent allocation remain under the existing authority. No process-local counter establishes exclusivity.

Diagnostics are volatile fixed codes and timestamps. The default ring retains at most 64 entries, 4,096 serialized UTF-8 bytes and 60,000 milliseconds. Configure `entries, bytes, retentionMs` within 1–1,024 entries, 2–1,048,576 bytes and 1–86,400,000 milliseconds. The guard exposes `diagnostics()`. The standalone ring exposes `note(code)` and `read()`. Only admitted, verified and held codes are accepted. Expired entries are removed on access. Logging is best effort, isolated from authorization and incapable of editing claims, receipts or evidence.

The pure estimate accepts `version, authenticated, complete, repository, target, tip, items`. Use version 1, two affirmative flags, a repository digest, the intended full branch ref and its verified current Git OID. Each item has `kind, identity, volume, object, owner, bytes, branch, head, merge, approvedHead, accepted, verified, ancestry, facts`. Managed object, owner and volume identifiers are nonzero lowercase SHA-256 pins. Git identities are nonzero lowercase 40-hex OIDs. Estimates are safe nonnegative byte counts.

Provide a verified first-parent chain of `{commit, parents}` from the exact tip through the accepted two-parent merge. Its second parent must be the approved work head. A different target, detached merge, squash, substituted head or unverified ancestry excludes the item. Worktrees and disposable artifacts require affirmative `managed, disposable, exclusive, published, clean, fullyScanned, claimsReleased` facts. The flags `dirty, untracked, ignored, locked, active, ambiguous, shared, linked, protected, backup, history, receipts, evidence` must all be false. Include ignored user content and nested paths in that determination. The operator must exclude any unresolved claim or unpublished work.

The frozen report lists exact identities, intended target, tip, merge and head, byte estimates and exclusion reasons. Excluded objects contribute zero. A malformed inventory or duplicate identity holds the comparison. The pure function cannot authenticate a caller's claims, inspect current repository state or perform a cleanup.

## Offline planning command

```text
node fleet.mjs status claude-enterprise
node fleet.mjs preflight opencode-go
node fleet.mjs refresh claude-enterprise --demo
node fleet.mjs rollback opencode-go --demo
```

Choose one of `status`, `preflight`, `refresh`, `rollback`, followed by one profile and optionally `--demo`. The separate bootstrap and allocate commands require an explicit profile and accept no demo flag. Each call prints one JSON result.

| Exit | Meaning |
| --- | --- |
| 3 | Plan only. The planning command has no trusted host. Session, release availability and billing remain unknown. |
| 2 | Held or invalid invocation. Stop. |
| 0 | Synthetic demonstration only. The result carries `demo: true`. |

Every demo starts with a new fictional, visible session and a preselected task. Status returns `pending`, preflight returns `ready`, and refresh or rollback returns `complete` within that example alone. Demo usage is invented for comparison tests. It has no standing as evidence. There is no host discovery, credential handling, background process, remote access or automatic launch.

## Existing pinned planning

Use this three-argument path only for an existing independently pinned workflow without queue inputs. New queue work uses the four-argument path below. The optional planning API prepares a proposal for a trusted host. It cannot grant an assignment, reserve capacity, create a session or authorize a retry. The original two-argument client and its release commands continue to work without title tags. Do not feed a title to a release command or treat a proposal as an executable request.

```js
import { createFleet } from './fleet.mjs';

// The embedding obtains these arguments independently. No host is bundled.
export function planner(authority, adapter, approvedSnapshot) {
  const fleet = createFleet(authority, adapter, approvedSnapshot);
  return Object.freeze({
    checkTarget: row => fleet.bootstrap(row),
    propose: inbox => fleet.allocate(inbox)
  });
}
```

With no trusted embedding, `node fleet.mjs bootstrap opencode-go` and `node fleet.mjs allocate claude-enterprise` return a hold with exit 2. Either explicit profile works with either command. No command accepts input files, assignment text, injected credentials or a host address.

### What comes from the title

New work starts with one exact routing hint and a nonempty title, for example `[DEV/CLAUDE/L2+] Improve sorting` or `[REVIEW/ANY/L2+] Check ordering`. Use uppercase ASCII in the tag. `DEV` covers writers and helpers. `REVIEW` covers advisory reviewers only. The approval owner is pinned independently and cannot be selected by a title. `L1` is bounded, `L2` standard and `L3` complex. A plus permits a higher independently approved level. Without a plus the level must match exactly. Levels never select model effort.

`parseHint(title)` returns a frozen hint or null. Missing, malformed, changed and incompatible hints on new work go to triage. The tag is compared verbatim with the pinned tag. `ANY` permits only a specific previously approved selection. The supported combinations are `CLAUDE` with `claude-enterprise` and provider `anthropic`, and `GO` with `opencode-go` and provider `opencode`. `CODEX` parses but has no supported profile here. No fallback is attempted.

### What comes from the host

Only the trusted embedding may supply the third argument. It must authenticate that immutable projection independently before constructing the client. Never construct it from the inbox. The projection is local comparison data. It does not define an authority protocol. The five existing methods verify the release and session, but cannot independently attest to an assignment's model, effort or staffing. If the embedding cannot verify those, it must withhold the snapshot.

The following field sets are exact. Use plain data records, dense ordinary arrays and the same digest format as the release intent below. The synthetic `planning()` fixture in `fleet.test.mjs` illustrates the complete shape.

| Record | Fields and constraints |
| --- | --- |
| Snapshot | `authenticated, capacityVerified, packageVerified, approvalCurrent` all true. Positive `revision`, distinct `dispatcher, manager` digests, `capacity` from 1 to 64, zero-based `cursor`, immutable `packageDigest` and 1–64 ordered `entries`. Include all occupied and held work in the shared pool. |
| Entry | `assignment, tag, phase, exclusive, ledgerRevision, previous, completion`. Require an exclusive assignment claim, the pinned tag and the expected release-ledger revision. This assignment claim is distinct from a later release effect claim. |
| Assignment | Digest fields `id, slice, writer, approver, manager, requestedBy, capability, approval, claim`. Nonempty `scope` array of unique atomic scope digests. Positive integer `revision, attempt, budget`, integer `level` from 1 to 3, explicit `family, provider, model, effort`, full lowercase 40-hex `head, base` and the complete `intent` below. The target digest must match the approved package. |
| Untrusted inbox row | `title, assignment`. Supply a separate exact copy of the proposed assignment. Every assignment and intent field is compared. The title body is discarded. |

The dispatcher is the sole requester. The manager owns the outcome through verified acceptance. Helpers cannot dispatch additional work. Within a slice, pin the same head, base, revision, writer and distinct approver. `intent.recipient` identifies the individual and a ready `intent.role` must be `writer`, `helper` or `advisor`. A ready `approver` entry holds both bootstrap and allocation. Independently assigned approval work may appear as active, held or complete for accounting. Each occupied or proposed individual has one slot. Across ready, active and held entries, recipient, session, operation and task digests must all be distinct, even across different fields or slices. Writer and helper scopes must be disjoint across the pool. The host must expand overlapping work into shared atomic scope IDs before comparison. Allow up to three helpers and two advisors per slice. Reviewers cannot use a title to change role. The manager, dispatcher, writer and approval owner are distinct.

### Rotation, review and retry

`bootstrap(row)` checks the approved row, package, profile, capacity and existing session through read-only preflight. It does not advance the cursor. `allocate(rows)` compares exactly the full set of ready entries, irrespective of inbox order. The client examines the approved ring from the cursor and selects up to free capacity. Active and held entries consume slots. A held slice cannot add workers. Refilling a slot requires a new authoritative snapshot. A complete entry must supply `completion` containing a unique `receipt` digest, the original `assignment` ID, `operation` and `claim`, `verified: true`, `outcome: "complete"` and `reservation: false`. Other phases require null completion. Supported phases are `ready`, `active`, `held` and `complete`. For accounting, the pinned tag of each active, held or complete entry must match its role, approved family and level. A REVIEW tag on an independently assigned approval owner only describes existing work. It cannot grant or route approval.

Before bootstrap or allocation, the client checks prior observations across the pool, including entries outside the requested set. A conflicting or uncertain observation blocks its slice and retains the slot once, together with the original identity and scope exclusions. Unrelated work can use independently free slots. An unresolved operation without an exact pool binding holds the comparison. A previously observed completion must agree with the original binding and ledger revision. Local observations alone never free capacity.

Only one allocation comparison is available per client. Any failed selected preflight withholds the whole proposal. A held result carries unknown billing and no usage. A triage result requires human routing review. A proposed result contains frozen assignments, snapshot revision, package digest and a suggested next cursor. The authority must compare the exact snapshot and commit its cursor only with canonical admission. Retain the original release client and all of its refusal memory. Use the read-only planning interface above for new snapshots only after the authority has reconciled the preceding snapshot. Never construct a fresh client to clear an unresolved hold. Never give a caller a path to dispatch using these results. The authority retains global deduplication, exclusive claim enforcement, receipts and the right to refuse stale work.

First attempts require `previous: null`. A later attempt requires a host-verified `previous` record with `assignment, tag, receipt, outcome, reconciled, reservation`. Require the actual prior assignment, unchanged tag, unique receipt digest, reconciliation and no outstanding reservation. A definite `failed` outcome permits comparison of the next attempt only with a fresh operation, claim and approval and otherwise identical work. A focused `changes-requested` correction additionally requires a new head and the next work revision. Preserve the same writer, approval owner, assigned reviewer and scope. No automatic retry occurs. Unknown outcomes, changed providers or attempts to promote a role stay held.

### Verified integration reporting

`summarizeIntegrations(receipts)` consumes up to 4096 independently authenticated events. It reads no system state. An integration row has `kind: "integration"`, unique digest fields `receipt, assignment`, a selected `branch`, matching `head, reviewedHead` and `base, liveBase`, true `verified, approved, checksPassed`, safe integer UTC epoch milliseconds `startedMs, integratedMs` and a `defects` array of verified resolved defect digests. A deployment row has `kind: "deployment"`, its own `receipt`, an existing `integration` receipt digest and `verified: true`. The current summary accepts one deployment per integration. Exact repeats count once. Conflicting or unverified events hold the report.

The result gives verified integration counts by UTC day, unique resolved defects, integration latencies in input order and a separate deployment count. A source change, test pass or review alone does not count as integration. The accountable manager records the selected branch or marks it unconfirmed, links each blocking requirement to evidence and names the next owner and action. Separate nonblocking observations from follow-up work. Promote a draft only after independent exact-head review, a current base assessment, required checks and verified acceptance on the selected branch. This client cannot promote or deploy.


## Queue comparison and append sizing

Use the named exports from `fleet.mjs` in a trusted embedding. Both functions are synchronous and pure. A refusal is the frozen object `{state:'held'}`. Neither function reads a host, issues a claim, checks credentials or commits a change.

```js
import { reconcileBatches, planAppend } from './fleet.mjs';

export function checkSize(snapshot, pages, references, limits) {
  const view = reconcileBatches(snapshot, pages);
  if (view.state !== 'compared') return view;
  return planAppend(snapshot, references, limits);
}
```

The existing watcher supplies an independently authenticated snapshot and every page at that revision. Reject duplicate JSON keys before decoding. Use exact ordinary records, dense arrays and safe integers. Preserve array order. A pin is a lowercase 64-hex digest. The launcher rejects zero identity pins. The host resolves canonical repository aliases, authenticates the complete task mapping and verifies time, original claims and the absence of unknown prior effects. Do not copy prompts, credentials, personal records or issue bodies into this format.

### `reconcileBatches(snapshot, pages)`

Use the following fields in the listed order for canonical serialization. A root is the lowercase SHA-256 of UTF-8 compact `JSON.stringify({version:1,revision,batches})` without a byte order mark or trailing newline.

| Record | Ordered fields and checks |
| --- | --- |
| Snapshot | `revision, root, active, batches, checkpoint`. Positive queue revision, current root, ID of the last batch, oldest-first nonempty batch list and a trusted checkpoint. |
| Batch | `id, authority, label, references, events`. Unique batch ID and authority pins. The same authority and public label must persist across batches. Label length is at most 1,024 UTF-16 units with no lone surrogates. |
| Reference | `id, revision, task, scope, repository, issue, pin, authority`. Positive work revision and canonical positive numeric repository ID and product issue number. The other fields are pins. Task must be nonzero. The scope pin resolves the exact work units. The issue pin commits to an immutable issue revision. Authority must match the batch. No assignment ID, task or repository/issue pair can recur anywhere in the history. |
| Event | `id, sequence, assignment, revision, task, actor, kind, claim`. Unique event digest, gapless batch sequence from 1, original assignment ID, work revision, task and exclusive lane incarnation. A `claim` points at its own ID. A terminal `complete` or `blocked` must reference that original claim with the same actor. |
| Checkpoint | `revision, root, counts`. The trusted prefix contains one `{batch,references,events}` per previously observed batch in order. The latter two fields count retained rows. Reconstruct the prior root from the prefix. Only the active batch may grow. Preserve every archived predecessor. |
| Page | `revision, root, batch, stream, offset, total, next, items`. Supply `references` then `events` for every batch, oldest first. Start at offset zero. The next offset must be contiguous, ending in null. Empty streams still require a page with zero offset and total, null next and an empty array. |

A frozen success contains `state: 'compared'`, `revision`, `root` and frozen `eligible` records with `id, revision, task, scope` for unclaimed active rows. The comparison cannot authorize a dispatch. An outstanding claim remains reserved. Completed and permanently blocked keys never reenter the eligible set. A supervised retry is possible only for an unclaimed queue key with separately reconciled prior attempt evidence, fresh approval and no outstanding reservation. A confirmed blocked terminal cannot represent an uncertain delivery.

### `planAppend(snapshot, references, limits)`

Compare the same verified snapshot first. Require a nonempty list of fresh references. Supply the verified `revision` and `root`, confirmed host `count` convention and positive integer `headroom`. Optional `ceiling` defaults to 48,000 and must exceed headroom. Select `utf16` for code units, `codePoints` for Unicode scalars or `utf8` for bytes. Reserve enough space for external envelope overhead. Provide a fresh `nextBatch` ID if rotation is possible. Never guess the host convention.

Measure the entire compact body `JSON.stringify({version:1,batch,authority,label,references})` including escaping, existing rows and all additions. At or below the ceiling less headroom the result is `append`. Otherwise measure the whole new set in a fresh batch. Return `rotate` only if it fits. An oversized set stays held without splitting. The frozen proposal contains `state, revision, root, active, batch, count, ceiling, headroom, appendSize, size, bodyDigest, requiresDrain, ids`. The digest covers the proposed UTF-8 bytes. The body stays with the host.

A rotation with `requiresDrain` is a sizing warning. Reconcile all outstanding effects and preserve the exact drained checkpoint before replanning. Only one new batch may follow a checkpoint. Verify every intervening revision and predecessor after restart. Never reset a checkpoint, rewrite prior records or migrate legacy bodies to make a comparison succeed. The host must fence old writers, authenticate the proposed source revision and root, target ID and digest, compare and commit atomically, and verify exact readback. Missing confirmation means hold without replay.

## Capacity-aware planning

For queue work use `createFleet(authority, adapter, approved, scaling)`. Include the independent `queue` binding in the approved planning snapshot. A missing fourth argument with that binding, an incomplete argument or an invalid comparison holds the queue path. A scaled client cannot perform refresh or rollback. Never strip a binding or switch to legacy planning to clear a refusal.

The existing watcher supplies complete observations. The launcher calls `reconcileBatches` itself. Caller-supplied comparison flags are rejected. Neither direct command has a queue connection. No code here fetches pages, starts a watcher or changes a queue.

### Host example

```js
import { createFleet } from './fleet.mjs';

// Call only inside a trusted embedding with independently verified inputs.
export function planOnce(authority, adapter, approved, verifiedLimits, snapshot, pages, inbox) {
  const client = createFleet(authority, adapter, approved, { ...verifiedLimits, snapshot, pages });
  return client.allocate(inbox);
}
```

Use one comparison per approved planning revision. The trusted mapping must bind the canonical product, issue, work revision, atomic scope, authority pins, original task and recipient. Never construct this mapping from the title. A frozen object or a true flag alone cannot establish provenance. Reject stale, incomplete or unverifiable data upstream. A new process must recover the canonical history before comparing anything. In-memory refusal checks cannot coordinate independent processes.

### Independent planning pins

The third argument uses the planning snapshot above with one extra `queue` field. Supply exactly `root, checkpointRevision, checkpointRoot, bindings`. The current queue root and trusted prior checkpoint pins must come from the authority independently of the watcher pages. For each planning entry, include one binding with `id, scope, units, actor, repository, issue, pin, authority`. Use the assignment ID, queue scope pin, ordered atomic scope digest array matching the assignment, approved actor pin and the exact canonical issue and authority fields. Live actor incarnations must be unique.

All ready entries must match exactly the unclaimed eligible references. An active or held entry requires the original queue actor and claim. A confirmed blocked terminal may be accounted for as held. A completed entry needs the exact original terminal receipt. Missing outstanding claims, contradictory stages or reuse of a spent event as a fresh claim hold the comparison. The assignment's queue claim remains separate from the release ledger's effect claim.

### Required configuration

All limits and scheduling signals are independently verified host inputs. The examples below are starting values for review. The planner supplies no silent defaults.

| Input | Meaning |
| --- | --- |
| `verified, revision` | Require true and the exact positive planning revision. |
| `snapshot, pages` | Complete queue inputs described above. The queue, approved planning and scaling revisions must agree. Bind the independent root, checkpoint, reference identity, work revision, task and scope before scheduling. |
| `caps` | Both `claude-enterprise` and `opencode-go` must specify available pool limits from 0 to 64. The approved snapshot's global capacity also applies. Zero closes the profile to new work. |
| `helperLimit, budget` | Shared helper cap from 0 to 64 and total nonnegative safe integer budget in the same units as assignments. Active, held and disputed slots count toward these and profile limits. An already exceeded limit holds the comparison. |
| `developersPerAdvisor, reservesPerLane, maxWait` | Use a positive review target up to 64, a reserve target from 0 to 64 and a positive aging threshold in confirmed eligible rounds. Suggested initial values are 4, 3 and 5. |
| `pressure` | Nonnegative integer depths `review, integration`, thresholds `low, high` with low below high, and the previous confirmed boolean `paused`. |
| `lanes` | One record per eligible reference. Use its `id, revision, task` plus exact `recipient, capability`, integer `competency, risk, riskLimit` from 1 to 3, nonnegative integer `workload, workLimit, wait` and boolean `blocker`. |

Supply the complete set of ready inbox rows for title and assignment checks. Eligibility filters can reduce the set selected for preflight. Each candidate must meet the approved level, fit its risk ceiling and have room below its workload limit. No substitution of profile, provider, model, effort or budget is allowed. A review hint can only route an advisor.

The larger review or integration depth pauses routine intake at the high threshold. It stays paused until depth falls to or below the low threshold. When paused, eligible relief gets the first available slot ahead of aged routine intake. At most one aged routine assignment can then enter, or take an otherwise unused slot. Outside pressure, aging boosts the oldest eligible work. The planner prioritizes focused corrections and blockers and boosts advisory review when developer load reaches the configured ratio. The approved cursor breaks ties. A continuous one-slot emergency can defer routine work. Age never bypasses a guard.

A scaled proposal includes the queue `root`, `paused`, `reserves` and `reserveSlots`. A lane here means one selected capacity slot. For each selected assignment, allocation reports its `assignment` ID, `kind` of developer or advisor, distinct alternative IDs and `shortfall` against the requested target. Bootstrap reports no reserves. A capacity hold reports the pressure state when available.

Reserve matching works in rounds and may move a flexible match to fill a constrained slot. Writers and helpers can be developer alternatives. Only an advisor can cover an advisory slot. Each alternative must fit individually on the same approved profile within the remaining budget and helper cap after replacing that slot. Simultaneous substitutions require a fresh comparison. Each reserve uses its own approval and preflight. It acquires no slot, claim or right to inherit work. A failed preflight withholds the proposal. Refill requires a fresh authenticated snapshot after confirmed release of the original slot. Only the authority can advance the cursor, preserve pressure and age, and reject competing claims across clients.

### Session checks and troubleshooting

| Decision | Operator action |
| --- | --- |
| `bootstrap(row, 'create')` | Cold creation stays held in planning on both profiles. A planning result cannot authorize local opening. |
| `bootstrap(row, 'attach')` | Verify an already visible, attached, eligible, idle and exclusive session. This default check cannot perform attachment. |
| `bootstrap(row, 'refresh')` | Require an original refresh intent and all existing preflight proofs. Planning cannot deliver a refresh. |
| `triage` | Have the accountable owner reconcile the pinned hint and assignment. Never edit a title to grant a role. |
| `planning-evidence-required` | Check authentication, exact queue and planning revisions, complete task mapping, verified limits and pinned ports. Keep the original operation held. |
| `capacity-or-lane` | Check availability, reservations, pressure and aging. Wait for a newly confirmed snapshot. |
| `planning-mismatch` | Reconcile the original claim, ledger revision, session, eligibility, limits and receipt. Preserve uncertainty and never replay. |

The synthetic `scaled()`, `ledger()` and `pagesFor()` fixtures in `fleet.test.mjs` pass complete in-memory pages through the real comparison functions. The queue suite includes a portable example. No fixture establishes production custody or settlement.

## Embedding boundary

The optional planning and release entry is `fleet.mjs`. A future authorized embedder would import `createFleet` and supply two trusted in-process objects. The CLI has no injection switch. No production transport, native client integration, SDK replacement or approved public Plugin² binding ships here. In a Plugin² integration, Rust would have to retain lifecycle and durable effect control behind a separately approved gRPC interface. No such interface is assumed available. The records below describe only the local comparison inputs.

```js
import { createFleet } from './fleet.mjs';

// The embedding would retain this instance across commands.
export function bindFleet(authority, adapter) {
  const fleet = createFleet(authority, adapter);
  return (profile, command, targets) => fleet.reconcile(profile, command, targets);
}
```

Use one instance for the authority's lifetime. Each release method takes the same original intent. The caller chooses `refresh(original)` or `rollback(original)` only under an independent authorization for that action. Both methods repeat the checks. Status and preflight are read-only. Readiness is a snapshot, never a transferable permission. With neither object, a valid request yields a plan. An incomplete pair is held.

### Multi-role reconciliation

Use `fleet.reconcile(profile, command, targets)` for a single call over an explicit set of targets. The profile must come from an authorized local mapping. The command is status, preflight, refresh or rollback. Targets are 1–64 original intents in stable order. Every target must have the same profile, action and pair of releases. Refresh and rollback require their matching action. Reject duplicate roles or repeated recipient, session, operation or task identities before any host call. The binding includes the role. Never infer identity from a display name.

The result includes `state` and an ordered `results` array with role, state, reason, billing and usage per target. An invalid batch or overlapping call returns a single held result without echoing untrusted roles. A complete target stays read-only. Independent targets are checked sequentially. Each role has its own outcome. A held role does not authorize or veto a separate, independently verified role. The aggregate stays held if any target is held. Active reentry invalidates the current comparison and stops remaining targets. Preserve earlier receipts. Never repeat a whole batch to repair one uncertain target.

Each target requires an already visible, idle, attached, interactive, exclusive and eligible session. Both session inspection and the independent authority proof must supply the exact local eligibility labels below. These are comparison values for this library. External API field names and available subscriptions remain unverified.

| Profile | client | provider | subscription |
| --- | --- | --- | --- |
| claude-enterprise | claude-code | anthropic | enterprise |
| opencode-go | opencode | opencode | go |

The host would have to validate the actual client, provider and entitlement, the authorized recipient, original task and generation independently of the profile name. Missing, mismatched or fallback coverage is held. No host adapter, provider lookup, automatic session creation or alternative shell is supplied.

### Intent and port records

Use plain objects with exactly the listed enumerable own data fields. Methods may return a record or a promise for it. No arbitrary commands, endpoint strings, client prompts, credentials or message bodies are accepted. The task is an opaque reference resolved only by the host. A digest here is a **nonzero, lowercase, 64-character hexadecimal** SHA-256 value. The six digests in an intent must be distinct.

| Intent field | Requirement |
| --- | --- |
| profile, action | Exact profile and either `refresh` or `rollback` |
| role | Distinct lowercase role label, starting with a letter, up to 32 ASCII letters, digits or hyphens |
| recipient, session, generation | Host-issued recipient and session digests and a positive safe integer generation |
| operation, task | Original operation and approved task digests |
| from, to | Current and desired immutable reviewed package digests. Rollback must target the ledger's prior release. |

The library freezes the intent and adds `binding`, the SHA-256 of UTF-8 JSON for the ordered array `["fleet/v2",profile,action,role,recipient,session,generation,operation,task,from,to]`. The host must independently recompute and authenticate it. A caller-supplied digest or set of true flags does not establish trust. The trusted objects must independently verify custody, the original task and recipient, release bytes, authority and session provenance. Only inject reviewed implementations. Supply all five methods as stable own data properties. A missing method, accessor or detected replacement closes the client to further operations. Identical callback references cannot establish host continuity. The host must enforce it independently. Untrusted JavaScript cannot be isolated by these checks.

| Required method | Exact return fields |
| --- | --- |
| `authority.read(q)` | binding, revision, stage, current, previous, claim, receipt, settled, lock, unlocked, laneOpen, draftFree, reservationsSafe, historyIntact, handoverSafe, billingOpen |
| `adapter.inspect(q)` | binding, client, provider, subscription, visible, interactive, attached, eligible, exclusive, idle, pending, receipt |
| `authority.verify(q, view, session)` | binding, revision, capability, from, to, client, provider, subscription, billingVerified, authenticated, delegated, packageVerified, sessionVerified, quotaCurrent, includedOnly, fallback |
| `authority.claim(q, view, proof)` | binding, revision, claim |
| `adapter.deliver(q, grant)` | binding, claim, native |

**Authorize disclosure before each read.** The host must authenticate the caller and authorize disclosure for this exact recipient, session, generation and operation before returning protected data from either `authority.read(q)` or `adapter.inspect(q)`. Recheck that permission on every invocation, including status, preflight and reconciliation after a lost grant or delivery reply. If permission is missing, revoked or uncertain, refuse without returning protected data. The client calls `authority.verify(q, view, session)` only after both reads. That later check cannot prevent disclosure that already occurred.

- **Read.** Supply the exact binding and a monotonic nonnegative safe integer revision. Require lock to be exactly `current` and every control from unlocked through billingOpen to be true. They cover competing locks, held lanes, drafts, reservations, prior evidence, exclusive handover and the spending gate. Release digests must match the request. Previous may be null for a first refresh. Stages are `absent` with null claim, `claimed` with an original claim digest, and `complete` with that claim and independent settlement. Other stages hold. An unresolved, failed or missing record cannot be reported as absent.
- **Session.** Require every flag from visible through idle to be true and pending to be false. Inspect the authenticated attached session, original recipient and generation, including pending and delivered work. Never use a title, focus or shell for delivery. Preserve the active session and its drafts. A busy session stays held.
- **Verify.** Independently verify the exact binding, view revision, action as capability and both release digests. Require an independently verified billing gate before any claim, all flags from billingVerified through includedOnly to be true and fallback false. Verify the entire package closure and compatibility, approved model and route, original reservations, current limits and withdrawal. Reject unknowns. Keep authentication in the host.
- **Claim.** Atomically compare the verified revision and acquire one durable claim for the original operation. Return its distinct digest and strictly newer revision. Reject duplicates globally, even across instances or profiles. The library then reads and verifies the claimed view again. Only that same claim and revision may proceed.
- **Deliver.** The adapter must route the original task through the existing host's single authorized effect boundary. Revalidate authority, fences and cancellation atomically at the write. Return the same binding and claim with a distinct native request digest. No implicit retries, redirects, process starts or alternate routes. Preserve the original receipt even on interruption.

### Confirmation and recovery

Completion requires a ledger revision of at least 2. Before completion both receipt fields must be null and settled must be false. After delivery, read fresh authority and session evidence. Require the current digest to equal the target, previous to equal the original source, and independent settlement to be true. Both records must agree exactly on `binding, claim, native, task, outcome, units, costMicros, coverage`. Require `applied`, nonnegative safe integer units, zero costMicros and `included` coverage. The authority must source settlement independently. An acknowledgment, displayed zero, aggregate quota or a copy of the adapter record cannot establish it.

A malformed or contradictory claim reply or delivery acknowledgment leaves the operation disputed in this client. A thrown error or rejected promise can mean that a reply was lost. Keep the original operation held until a fresh independent read resolves it. Never reissue it.

The instance pins the original accepted claim and remembers the highest valid bound ledger revision, including status and preflight reads. Only authority reads and claim replies can advance this floor. A conflicting claim cannot lower or bypass that revision floor. A stale claim observation still reserves its identity against reuse by another role. Equal revisions may repeat the same stage. Advancing from absent to claimed or from claimed to complete requires a strictly higher revision. Later revisions cannot change the original claim, known acknowledgment or pinned final receipt. These checks occur before subsequent session and authority comparisons.

Within one instance, each observed claim and native request digest belongs to its first bound operation. All five port replies are checked for bound identities before downstream validation, including stale, interrupted and rejected observations. Only enumerable own data fields are considered. A nested receipt must also match the binding and task. These reservations only prevent reuse. A reservation cannot select a claim, confirm a receipt, attribute usage or change the revision floor. A fresh independent match for the original operation is still required.

A second binding presenting the same claim is held before delivery. A native request collision may surface only after delivery. The conflicting target then stays held with unknown billing and no usage, even if a replacement receipt arrives. The first owner's record is preserved. These checks cover read-only recovery, interrupted calls and unsettled results. The host must enforce durable global uniqueness before effects and settlement across processes, restarts and instances.

Only a complete match returns usage. All other outcomes retain unknown billing and null usage. A successful response exposes no task or session references. The host owns minimal durable receipt retention, independent billing and any wake or handover. This library never writes a ledger or emits a wake.

On overlap, withdrawal, lost reply, partial failure or contradictory evidence, stop. A conflict or incomplete comparison fences replacement work sharing the role on that profile or any recipient, session, operation or task identity. A later absence cannot clear the fence. Only independent matching completion can clear a local hold. If there is no such evidence, leave the target held for host review. Keep the same instance and inspect **only the original** with `status(original)` after independent reconciliation. Never create a replacement operation to clear uncertainty. The local refusal memory cannot survive restart. The host must preserve spent attempts, conflicts and unresolved delivery across restart and prohibit replay until independently resolved. A rollback is a separately approved operation against the verified previous release. It cannot erase an attempt, reverse billing or substitute for recovery.

## Optional offline checks

After independent file verification, run each synthetic suite separately with native Node permissions. Choose the commands for the exact trusted runtime. No external test runner is needed. A version declaration alone does not establish that a specific machine has passed these checks.

**Node 22.20.0 or 22.22.2 only**

```text
node --permission --allow-fs-read=. --test --experimental-test-isolation=none fleet.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none bootstrap-profile.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none fleet-scheduler.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none queue.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none standalone.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none claim-ledger.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none delivery.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none operator.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none authority.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none operator-authority.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none built-in-operator.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none native-host.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none native-observation.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none native-pull.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none storage.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none github-app.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none operator-issues.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none release.test.mjs
node --permission --allow-fs-read=. --test --experimental-test-isolation=none isolation.test.mjs
```

**Node 24.2.0 or newer**

```text
node --permission --allow-fs-read=. --test --test-isolation=none fleet.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none bootstrap-profile.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none fleet-scheduler.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none queue.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none standalone.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none claim-ledger.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none delivery.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none operator.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none authority.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none operator-authority.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none built-in-operator.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none native-host.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none native-observation.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none native-pull.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none storage.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none github-app.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none operator-issues.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none release.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none isolation.test.mjs
```

Both options run the tests in one process. Keep process and worker creation denied. If a flag is unavailable, stop and report the exact runtime and option. Do not remove the restrictions or enable a fallback.

The native host suite imports the built-in operator, controller and standalone fixtures. Count each check once. The final suite clears executable lookup, checks that child and worker creation are denied, and traps process calls before importing the entry. It runs the planning, queue, ledger, delivery and simulated local suites under process and network tripwires, including both profiles, offline planning, receipt summaries, injected multi-role delivery, partial failure, reentry and recovery. One positive control calls a denial stub with zero arguments. The real process function is never called during testing. The local suite uses in-memory files and process events and starts no real or substitute executable. These checks cover only synthetic behavior and process isolation within this test. They cannot qualify a real host, provider, session or payment.
