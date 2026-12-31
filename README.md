# Fleet Launcher

Inspect or reconcile a reviewed release for one or more already attached interactive sessions. The standalone command runs **offline**. It returns a plan unless you explicitly select the in-memory demonstration. It cannot start a client, download a release, send a task or change a machine.

| Profile | Intended external session |
| --- | --- |
| `claude-enterprise` | Claude Code Enterprise on a work laptop |
| `opencode-go` | OpenCode Go on a desktop |

Both profiles use the same checks. A profile identifies a target class. It grants no permissions and carries no account or model configuration.

## One request for either machine

> Identify the single local profile independently authorized for this machine, either claude-enterprise or opencode-go. Stop if that mapping, the reviewed commit, the five verified files, the approved host integration or any original assignment is unavailable. Use the same host-owned Fleet Launcher instance and the same original role targets throughout. Call fleet.reconcile(profile, 'status', targets) and then fleet.reconcile(profile, 'preflight', targets). Report results by role. If all are already complete, stop. Only with explicit refresh authority and an overall ready preflight, call fleet.reconcile(profile, 'refresh', targets) once. Report each outcome. Leave held or uncertain work untouched and reconcile only original records through authorized read-only status. Do not retry, install, start sessions, switch profiles or change permissions.

**Availability is unknown.** No approved production connection is established by this project. Without an independently authorized embedding, the request stops at that prerequisite. The standalone command can only show a plan or synthetic example.

## Start with a clean copy

1. Obtain the exact full commit ID and reviewed SHA-256 list through an independent trusted review channel. If either is missing, stop. A branch, tag or checksum downloaded alongside an untrusted file cannot establish approval.
2. In the public **STRATCOM-Labs/fleet-launcher** repository, select that exact commit. Confirm the full ID. Retrieve the five individual files from that revision as original bytes into a fresh empty directory. Avoid archive extraction, generated wrappers, link targets and line-ending conversions.
3. Before loading the package, use an already trusted independent SHA-256 verifier. Check `README.md`, `package.json`, `fleet.mjs`, `fleet.test.mjs` and `isolation.test.mjs` individually against the approved list. Require exactly these regular files, no links and no extra entries. Keep the approved list separate. Stop on any difference. A verifier is independent of the launcher and cannot grant host authority.
4. Use a trusted, already available Node.js **22.20.0**, **22.22.2** or **24.2.0 and newer** in a clean environment without injected startup options. Check the exact release with `node --version`. Other Node 22 releases, all Node 23 releases and Node 24 before 24.2.0 are outside the declared range. If Node or the verifier is unavailable, stop. No dependency installation, package manager, shell profile, external module or platform wrapper is required. Invoke Node directly from the verified directory.

## Offline command

```text
node fleet.mjs status claude-enterprise
node fleet.mjs preflight opencode-go
node fleet.mjs refresh claude-enterprise --demo
node fleet.mjs rollback opencode-go --demo
```

Choose one of `status`, `preflight`, `refresh`, `rollback`, followed by one profile and optionally `--demo`. No other arguments are accepted. Each call prints one JSON result.

| Exit | Meaning |
| --- | --- |
| 3 | Plan only. The standalone command has no trusted host. Session, release availability and billing remain unknown. |
| 2 | Held or invalid invocation. Stop. |
| 0 | Synthetic demonstration only. The result carries `demo: true`. |

Every demo starts with a new fictional, visible session and a preselected task. Status returns `pending`, preflight returns `ready`, and refresh or rollback returns `complete` within that example alone. Demo usage is invented for comparison tests. It has no standing as evidence. There is no host discovery, credential handling, background process, remote access or automatic launch.

## Embedding boundary

The only entry is `fleet.mjs`. A future authorized embedder would import `createFleet` and supply two trusted in-process objects. The CLI has no injection switch. No production transport, native client integration, SDK replacement or approved public Plugin² binding ships here. In a Plugin² integration, Rust would have to retain lifecycle and durable effect control behind a separately approved gRPC interface. No such interface is assumed available. The records below describe only the local comparison inputs.

```js
import { createFleet } from './fleet.mjs';

// The embedding would retain this instance across commands.
export function bindFleet(authority, adapter) {
  const fleet = createFleet(authority, adapter);
  return (profile, command, targets) => fleet.reconcile(profile, command, targets);
}
```

Use one instance for the authority's lifetime. Each method takes the same original intent. The caller chooses `refresh(original)` or `rollback(original)` only under an independent authorization for that action. Both methods repeat the checks. Status and preflight are read-only. Readiness is a snapshot, never a transferable permission. With neither object, a valid request yields a plan. An incomplete pair is held.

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
node --permission --allow-fs-read=. --test --experimental-test-isolation=none isolation.test.mjs
```

**Node 24.2.0 or newer**

```text
node --permission --allow-fs-read=. --test --test-isolation=none fleet.test.mjs
node --permission --allow-fs-read=. --test --test-isolation=none isolation.test.mjs
```

Both options run the tests in one process. Keep process and worker creation denied. If a flag is unavailable, stop and report the exact runtime and option. Do not remove the restrictions or enable a fallback.

The second suite clears executable lookup, checks that child and worker creation are denied, and traps process calls before importing the entry. It runs the same behavior suite under the tripwire, including both profiles, injected multi-role delivery, partial failure, reentry and recovery. One positive control calls a denial stub with zero arguments. The real process function is never called. These checks cover only synthetic behavior and process isolation within this test. They cannot qualify a real host, provider, session or payment.
