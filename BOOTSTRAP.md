# Fleet Launcher setup and supervised delivery

| Profile | Intended external session |
| --- | --- |
| `claude-enterprise` | Claude Code Enterprise on a work laptop |
| `opencode-go` | OpenCode Go on a desktop |

Both profiles use the same checks. A profile identifies a target class. It grants no permissions and carries no account or model configuration.

## One request for either machine

> Follow https://github.com/STRATCOM-Labs/fleet-launcher/blob/main/BOOTSTRAP.md for this machine. Resolve main once and verify independent approval for that exact revision. Read the instructions and code at that same revision. Use the existing approved local profile to set up or refresh eligible lanes and continue authorized queue work. Preserve sessions, assignments, receipts and holds. Stop on any missing approval or uncertain state.

**Check local prerequisites first.** Native startup is unqualified on both profiles. No production Plugin² binding is included. Local opening is independent of the optional planning and delivery integration.

## Start with a clean copy

1. Obtain the exact full commit ID and reviewed SHA-256 list through an independent trusted review channel. If either is missing, stop. A branch, tag or checksum downloaded alongside an untrusted file cannot establish approval.
2. In the public **STRATCOM-Labs/fleet-launcher** repository, select that exact commit. Confirm the full ID. Retrieve the fourteen individual files from that revision as original bytes into a fresh empty directory. Avoid archive extraction, generated wrappers, link targets and line-ending conversions.
3. Before loading the package, use an already trusted independent SHA-256 verifier. Check `BOOTSTRAP.md`, `README.md`, `delivery.mjs`, `delivery.test.mjs`, `claim-ledger.mjs`, `claim-ledger.test.mjs`, `package.json`, `fleet.mjs`, `fleet.test.mjs`, `queue.mjs`, `queue.test.mjs`, `standalone.mjs`, `standalone.test.mjs` and `isolation.test.mjs` individually against the approved list. Require exactly these regular files, no links and no extra entries. Keep the approved list separate. Stop on any difference. A verifier is independent of the launcher and cannot grant host authority.
4. Use a trusted, already available Node.js **22.20.0**, **22.22.2** or **24.2.0 and newer** in a clean environment without injected startup options. Check the exact release with `node --version`. Other Node 22 releases, all Node 23 releases and Node 24 before 24.2.0 are outside the declared range. If Node or the verifier is unavailable, stop. No dependency installation, package manager, shell profile, external module or platform wrapper is required. Invoke Node directly from the verified directory.

## Local interactive opening on Windows

This path needs a trusted local operator, a verified Node runtime, an already approved native client and an existing protected local policy. It works independently of Plugin², messaging, usage telemetry, queue access and runtime services. It never accepts a task, issue, prompt, credential, executable path or optional client flag. The original host keeps native authentication. If a client requires an environment value, login, plan selection, paid route, extension or permission outside the approved setup, stop. The launcher cannot qualify those requirements.

### One visible console per lane

1. Confirm the fourteen files and the existing machine policy through independent local review. Use only a roster explicitly approved for this machine. Check that the selected profile, exact role, level, lane, installed executable, native configuration, model, applicable effort, bare interactive behavior and local hold status all agree. Never derive them from a title. Do not copy the roster, host configuration or terminal contents into a prompt.
2. Select a separate, already visible foreground Windows console for one lane. Verify working terminal input and output and that no buffered commands or redirected streams are present. Do not run through a task runner or background job. Obtain the exact local invocation values from the authorized operator. Resolve the reviewed Node executable independently. In the syntax below, replace the uppercase placeholders locally. Do not type placeholders literally.
3. Invoke the direct entry once in that console. Keep it open. It hands all three console streams to the client and never sends input. From another authorized interactive console, use the read-only status form for the original lane after independent observation. Continue to the next roster lane in its own console only after the current lane is confirmed or independently confirmed as already open. Stop on any uncertainty.

```text
node standalone.mjs open PROFILE ROLE LEVEL LANE ROSTER_SHA256 LOCATION
node standalone.mjs status PROFILE ROLE LEVEL LANE ROSTER_SHA256 LOCATION
```

The forms take five required values after the action and an optional location selector. PROFILE is `claude-enterprise` or `opencode-go`. ROLE and LANE are approved lowercase labels of at most 31 ASCII letters, digits or hyphens starting with a letter. LEVEL is exactly L1, L2 or L3. ROSTER_SHA256 is the independently verified lowercase SHA-256 of the entire approved roster. LOCATION is exactly `system` or `adjacent`. Omit it only for the system location. Never supply a path. Each lane needs its own console binding and operation. An existing window title or matching process ID alone proves nothing.

| Result | Meaning and operator response |
| --- | --- |
| `requested` | Windows reported process creation. The client owns the foreground console and the launcher stays attached. No status text is written over the interface during normal startup. Exit 3 on return cannot prove readiness or successful work. |
| `ready` | A read-only status comparison matched fresh independent evidence of an attached, visible, idle console with working input and output. Exit 0. |
| `skipped` | An explicit open found the independently confirmed original session. Nothing else was started. Exit 0. |
| `held` or missing confirmation | Stop the roster. A hold returns exit 2. Preserve any running session, claims and state. Have the original operator reconcile the exact operation, hold, policy and observed session. Never clear a file, substitute a lane, edit the configuration or repeat an uncertain open. |

### Obtaining local clearance

The existing designated local operator supplies clearance using the machine's approved offline policy process. Ask that operator for the verified roster digest, location selector, approved lane values and a fresh clearance for the foreground console. Keep these values local. The operator checks existing locks, exclusive assignment, boot, console identity and the native configuration selected by the bare client in the approved workspace. The operator supplies or refreshes the protected permit through the original local process. The user never writes a permit or self-certifies a session. No Plugin² connection, telemetry, account request, new service or installation is required.

After a confirmed process request, the operator independently identifies the actual original client and native session and records the first observed incarnation once. For a readiness check, ask for a fresh observation of that original session, including its effective role, level, model and applicable effort. The operator can revoke clearance by withholding or invalidating the permit. A renewed observation cannot change the original session. If the existing process cannot supply these facts, leave the lane held. Do not retry an uncertain start.

### External policy v1

The approved roster selects exactly one existing local policy directory on the protected C: volume. The `system` selector uses `C:\Program Files\Fleet Launcher\Local-v1`. The `adjacent` selector uses the directory named `Fleet-Local-v1` beside the verified package directory, outside the fourteen public files. Its parent and contents must already be independently protected and pinned. The selector and directory identity must match the roster. No path argument, search or fallback is supported. Never switch locations to evade a hold or duplicate an original store. No location is created by the launcher.

The operator verifies immutable ancestry, trusted time, single-writer updates, exclusive console custody and durable create-only state. Prior clients, reservations, holds, locks and competing openers must be fenced before clearance. The caller must be unable to alter policy, replace the binary, rewrite the original observation or change prior state. Node checks local component identities, paths, links and bytes. It cannot certify access controls, exclude every path race or inspect the client's private configuration. A digest alone grants nothing.

Use compact canonical UTF-8 JSON with the fields in the listed order. No BOM, formatting whitespace, duplicate keys, trailing newline or additional fields. A pin is a nonzero lowercase 64-hex digest. File identities are decimal `dev:ino` pairs from the exact Windows Node binding. Times are positive UTC epoch milliseconds. Inputs below are relative to the selected directory. This is a format reference only. Missing fields in an earlier policy cause a hold.

| Existing input | Required format |
| --- | --- |
| `roster.sha256` | Exact ASCII digest of `roster.json` without a newline. Require the independent invocation pin to match. |
| `roster.json` | `version, profile, owner, generation, client, clientId, sha256, storeId, lanes, location, rootId, clearanceMs`. Version 1, exact approved profile, opaque owner pin, positive generation, absolute approved native executable on the protected C: volume, file identity, binary SHA-256, store identity, 1–64 unique lanes, location selector, policy directory identity and maximum clear interval from 1 to 300,000 milliseconds. |
| Each lane | `lane, role, level, operation, workspaceId, config, model, effort`. Exact approved role and level, unique operation pin, distinct identity of empty `work\LANE`, immutable native configuration digest and exact model and effort. Use null for effort only when independently established as inapplicable. Model and non-null effort are bounded identifiers. |
| `LANE.permit` | `policy, operation, state, console, parent, issued, expires, exclusive, legacyClear, unreserved, visible, input, output, attached, idle, receipt, pid, boot, bootStart, native, session, created`. Policy is the roster digest. Console and boot are independent incarnation pins. Parent is the original approved console parent PID. |
| Permit native record | `supported, profile, role, level, client, workspaceId, config, model, effort`. Require supported true, client image digest and all other fields exactly equal to the authorized mapping. For clear, independently verify the approved native defaults will be selected. For present, independently measure the effective configuration of the actual original session. |
| `LANE.origin` | Protected write-once original observation with `policy, operation, boot, bootStart, receipt, pid, session, created`. Bind the exact original native session incarnation pin, client PID, observed process creation time and digest of `state\LANE.started`. The operator supplies this after first verified observation. The launcher never writes it. |
| `state` | Original durable store. Each lane, operation and console has an exclusive create-only marker. The launcher flushes and checks the records before requesting a process and retains startup and exit markers. It never removes or reclaims them. |

The validity interval includes issued and excludes expires. The six fields from exclusive through output must be true. Never infer them from a label or window. For `clear`, the interval cannot exceed the roster's clearanceMs. Require the current parent to match, attached and idle false, and receipt, pid, session and created null. Any prior origin or startup marker blocks opening.

For `present`, require a fresh interval of at most 30 seconds, matching origin fields, observed attachment and idle state, and independent confirmation of working visible input and output. The original process creation time must fall between the start request and the process event. The observation must follow or coincide with that event. A matching PID alone cannot qualify a session.

The current boot start must agree with local uptime within two seconds. Issuance must be more than two seconds after boot. Clock regression, elapsed-time expiry, revocation or ambiguous boot identity holds the comparison. The launcher checks the permit and time again after final ownership reads. Every nested check preserves the latest wall and elapsed samples. The last confirmed sample immediately before opening starts the observed creation interval. Independent boot and session evidence remain necessary even when wall time looks plausible.

Neither a native setting nor a role is injected. Only a client whose approved bare invocation already selects the required configuration is eligible. If defaults cannot be verified independently or the resulting role, model or effort differs, stop. The launcher does not guess flags or send a prompt.

### Profile qualification

| Explicit profile | Only allowed image | Evidence in this package |
| --- | --- | --- |
| `claude-enterprise` | Approved `claude.exe` with no arguments | Synthetic console and startup checks only. Enterprise access and installed client behavior remain unverified. |
| `opencode-go` | Approved `opencode.exe` with no arguments | Synthetic console and startup checks only. Go eligibility and installed client behavior remain unverified. |

Both use an absolute verified image, inherited foreground console streams and a fixed empty working directory. Only Windows system root and drive values are supplied. Standard Windows user, search and temporary environment keys are explicitly blanked. A client that cannot operate within this boundary is unsupported. No configuration is loaded or copied from either host by the launcher. Independently qualify the exact build, working directory, terminal and effective environment before real use. The client may have its own startup behavior, including network activity. The local opening path never makes a network request or authorizes a provider, purchase, role promotion, task pickup, campaign, billing decision or delivery.

## Refresh at a safe boundary

Resolve the default branch once to a full commit ID before trusting any instruction, including this page. Use that ID throughout retrieval and approval. Re-read this file from the verified copy. Stop if the approved revision or any byte differs. No self-update, automatic code loading or activation is supplied.

For a refresh, leave every existing console, lock, receipt, draft, reservation, queue key and ambiguous attempt intact. Have the original operator compare the exact session with `status`, verify the new copy separately and confirm a quiet handover with no competing consumer. Do not mix files between revisions, change the policy root, replace a running instance or start a second watcher. Continue only after exclusive custody, earlier ledger continuity and the next invocation are independently authorized. Keep using the original session. If its identity is unresolved, stop.

## Optional supervised work

**Scope.** The clean checkout includes decision logic and a local IPC client. It contains no production operator, GitHub client, approval issuer, client plug-in or native session transport. Both profiles have synthetic tests only. Opening a local window alone never enables queue work. Neither Plugin², messaging nor usage telemetry is required. The existing operator must independently establish entitlement, included-only quota, no fallback, workload and spending limits, an approved immutable assignment, sole monitoring and exclusive delivery for each operation. Unsupported or unverified capability means hold.

The only work entry has this shape in an already supervised interactive Windows console.

```text
node standalone.mjs work PROFILE ROLE LEVEL LANE ROSTER_SHA256 LOCATION
```

The existing designated operator must supply an inherited, dedicated Node parent IPC channel with independently protected process ancestry, parent incarnation, boot, policy and package identity. A plain terminal invocation without the channel holds before opening anything. Never create an ad hoc parent, grant access, load a module, pass an endpoint or enable a channel to make the check pass. A process ID and an echoed hash cannot authenticate a parent. The operator must fence older consumers across hosts and reject duplicate owners, including on restart. If a normal operator cannot provide these prerequisites, use only a separately authorized local status or opening. There is no automatic fallback.

1. The operator checks prior actions, existing holds and branch identity. Only an already approved private ledger with atomic expected-head writes and all consumers fenced is eligible. Issue comments cannot reserve a task. No branch creation, history rewrite, migration or release of unknowns is supported.
2. The operator supplies a separate protected `LANE.delivery` beside the permit, using the same canonical JSON rules and this key order. `version, policy, operation, config, boot, parent, refId, queue, channel, limit, emptyLimit, budget, issued, expires`. Version is 1. Bind the roster digest, lane startup operation, native config digest, current boot, exact controlling parent PID, approved branch node ID and queue digest. Use positive safe integers for a limit of 1–64 tasks, 1–8 consecutive waits per quiet round, the total budget in agreed integer units and the issue and expiry times in epoch milliseconds. Each initial window is at most five minutes. Longer observations require a separately verified successor before expiry. Never put secrets in this projection. Revocation, expiry, replacement of policy bytes or clock regression stops new work. The original, independently refreshed console evidence remains mandatory.
3. For `claude-enterprise`, require a previously enabled, supported [Claude Code channel](https://code.claude.com/docs/en/channels) independently bound to this exact session. Select `claude-channel`. For `opencode-go`, select `opencode-session` only with a verified [OpenCode session prompt](https://opencode.ai/docs/build/api) and independently observable original message identity. The operator resolves the approved task pin and binds it once to the native operation and recipient. Never use titles, issue prose, shell text, focus, keystrokes or clipboard input. Native acceptance can at most acknowledge queuing.
4. The entry validates the original policy and authenticated ledger before any opening. It reuses the original matching session or requests one authorized foreground client through the same exclusive startup path. The parent must independently observe the original session and attest attachment. No session is inferred from spawn. An outstanding claim, intent or pickup is for original-operation reconciliation only.
5. The same consumer runs a bounded loop. A queued task requires a durable independent pickup and a separate durable terminal receipt binding the result. The operator must enforce current exclusive custody, task, budget, role, level, model, effort, approval and included status again at the actual effect. Hold on any change. During observation only, the original session may be busy. Require verified idle before new delivery and before accepting a return to service. Full confirmation permits immediate refill. Empty reads ask the parent for quiet waits of 250, 500, 1000, 2000 and then at most 4000 ms per wait. No timer or scheduled service is installed.

### Trusted local operator protocol v1

The local port implements request/reply framing for an existing operator. These messages are internal to the launcher boundary. They do not define a provider API. No real transport is qualified by these tests. The operator owns deadlines and must disconnect on silence, ambiguity or withdrawal. Without a response or disconnect the single outstanding await remains pending and cannot authorize further work.

Each request contains `version, owner, serial, request, method, payload`. Send exactly one final reply with `version, owner, serial, request, value` on the same connection. Echo version 1, the fresh process-incarnation digest, increasing serial starting at 1 and request digest. The digest covers UTF-8 compact JSON of `["delivery/v1","local",owner,serial,method,payload]`. Require authenticated, unambiguous records with no extra fields. Digest checks correlate replies only. The operator must independently authenticate disclosure and effects. All digest pins are nonzero lowercase SHA-256 hex. Heads are nonzero lowercase 40-hex commit IDs.

| Method | Request and reply obligations |
| --- | --- |
| `admit` | Receive `approval, channel, owner, binding`. Approval pins the exact delivery bytes. Binding carries `profile, role, level, lane, queue, owner, policy, session, config, boot, generation, limit, emptyLimit, budget`. Only cold admission has a null session. Reply in order with `owner, channel, approval, enabled, supported, exclusive, legacyClear, authenticated, ledger, priorClear, included, fallback, quota, capacity, paused`. Echo the first three. Require all flags true except fallback and paused, both false. |
| `attach` | Receive `owner, approval, session`. Return `owner, session, receipt` in order. Bind to the original independently observed session and startup receipt, even on cold start. |
| `snapshot` | Receive null. Return `head, revision, history` for the one pinned ledger. Revision is a positive safe integer. Supply the entire ordered event history including completed assignments. |
| `verify` | Receive `refId, owner, head, revision, digest, history, transition`. Independently verify the history, immutable product mapping, request, prior identities and legacy fencing. Return `refId, owner, head, digest, decision, authenticated, historyVerified, legacyFenced, exclusive, approved, clear, products`. Products are distinct stable product identity digests in first occurrence order. Digest covers compact JSON of `{version:1,revision,history}`. Decision covers `{refId,owner,head,digest,transition}` in that order. A null transition requests a read. Only an authenticated clear result permits progression. |
| `compareAndSet` | Receive the exact branch ID, expected head and single fixed ledger file update constructed by `claim-ledger.mjs`. Independently recompute, validate and atomically fence the exact approved transition before writing. Return `{state:'committed',head}` or `{state:'conflict'}`. Any uncertainty stops progression. The entry independently reads back the new history. |
| `authorize` | Receive `owner, session, step, head, entry, challenge`. Return `current, authorized, exclusive, legacyClear, authenticated, included, fallback, capacity, quota, supported, paused, challenge, cost`. Require the current original binding, echoed challenge, positive safe cost fixed per task, all checks true, fallback and paused false. Only a fully authorized pause with verified clear history and no unresolved transition returns paused. A contradictory decision or outstanding claim takes precedence and returns held. Never derive authorization from an echo. |
| `deliver` | Receive `entry, head, binding, session` for this owner’s confirmed intent. Check that the exact original intent is still current, authorized and has not been consumed. Atomically consume the single-use dispatch right before the one native call. Reply `{state:'queued',binding}` only on exact acknowledgment. No automatic resend. |
| `observe` | Receive `stage, entry, head, binding, previous`. Return `stage, binding, previous, authenticated, durable, independent, receipt, result`. Bind the first three to the original delivery and immediately preceding receipt. All flags must be true. Each receipt is a fresh independent pin. Result is null at pickup and a distinct result digest at completion. The operator retains the authenticated underlying receipt, terminal result and native correlation. No raw content or billing inference. |
| `extend` | Receive `owner, session, head, revision, round, completed, remaining, challenge`. Echo those exact fields with `authenticated: true` and an explicit boolean `approved`. Only true permits one more bounded round. |
| `wait` | Receive `owner, ms`. After the approved quiet interval return `{state:'awake',owner,ms}` only for the same exclusive owner. Recheck all admission conditions on wake. |

The shipped `createLedger(port)` exposes `read()`, `advance(expectedHead, transition)` and read-only `reconcile(originalOperation)`. Each history row carries exactly `id, revision, task, scope, queue, profile, role, level, lane, operation, stage, owner, receipt`. Assignment revision is a positive safe integer. The original assignment, task, scope, queue and task operation are distinct pins. Owner and receipt are null only at ready. The only sequence is ready → claimed → intent → pickup → complete. The launcher verifies replay and unique product ownership. It never writes a local shadow ledger. Snapshot comparisons are bounded to 4096 current entries per loop read.

### Continued waiting with one watcher

A quiet round is at most `emptyLimit` consecutive waits. After the last wait the same consumer checks for work again. If empty, it obtains a fresh `authorize` decision for step `extend`, then asks the parent for a separate, one-use continuation. The parent must check the same original operator, live policy, exclusive watcher and verified cursor before approving. An explicit decline ends with `idle`. A malformed, missing, stale or untrusted reply holds progress. An embedded host without `extend` stops after one round. The supervised IPC parent must handle the request or disconnect.

Each approval adds one round. The maximum is 32 additional rounds in the entire invocation. Backoff stays capped at 4000 ms across rounds. Only confirmed completion resets the current empty count and delay. The original task limit, spent budget, authenticated ledger history, receipt exclusions and extension count persist. Completed rows from an earlier queue retain their identities and receipts. Only ready candidates for the selected profile and lane need to match the current queue, level and role. An unresolved predecessor for that lane or owner still blocks progression.

### Longer observations under fresh approval

The original `LANE.delivery` stays byte-identical. A time extension does not authorize another wait round, task, transfer or watcher. For a pending `observe`, `wait` or `extend` only, the independently approved operator can authorize a replacement time window before expiry. The independent local policy issuer must verify the live operator, original assignment and operation, process owner, session incarnation, role, configuration, boot, ledger, limits, usage and all remaining authority. The parent must enforce deadlines and current authority continuously, including on restart. The client cannot establish that trust or issue a renewal itself.

1. The existing policy issuer supplies a separate protected record beside the original, named `LANE.renewal-OWNER-N`. OWNER is the original watcher incarnation digest and N is the next decimal sequence from 1 through 32 for this invocation. Use the same canonical JSON encoding and key order as the other policy files. Keep every original and earlier seal intact. If the protected path is unsupported, stop.
2. The exact keys are `version, original, previous, owner, session, sequence, request, issued, expires`. Version is 1. Original is the SHA-256 of the entire initial delivery policy. Previous is that same digest on the first renewal, then the digest of the immediately preceding renewal. Bind the exact original owner and session, the next sequence and the outstanding IPC request digest. Issuance must advance and already be effective. Expiry must strictly advance and be at most 300000 ms after issuance. All times are integer epoch milliseconds. The original lease must still be live when accepting its successor.
3. Before the old deadline the same parent may send an intermediate frame with exactly `version, owner, serial, request, renewal` using the outstanding request header. Renewal is the digest of the separately verified record. Each frame requires fresh local evidence and a matching predecessor. It neither settles the pending request nor starts another. The original request still requires exactly one final reply with `value`.
4. The client checks the prior wall-clock and monotonic deadline again after reading the evidence. It extends elapsed allowance only by the difference in expiration times. The immutable initial policy and latest accepted seal remain checked. Missing evidence, a gap, time regression, substituted session, stale sequence, replay, withdrawal or uncertain acknowledgment means hold. A fresh console permit remains mandatory. Neither renewal nor a terminal response can restore expired authority.

### Stop and recovery

`runLoop(ledger, host)` returns a frozen state and confirmed completion count. `bounded` means task or budget limit reached. `idle` ends quiet waiting at a clean round boundary. `paused` confirms a clean authorized stop. Neither permits another attempt. `held` or no reply requires operator reconciliation. The foreground work entry keeps console output with the client. A process exit code cannot prove task completion. Never repeat an intent, even on lost acknowledgment. Inspect the original authority read-only. Conflicts, missing results and uncertain effects stay reserved until independently resolved.

For rollback, pause through the original operator and obtain independent proof of a quiet boundary. Preserve every session and prior record. Verify a separately approved earlier package and its compatibility with the same authority, holds, history and receipts before any future adoption. If it cannot enforce current fences, remain held. Never downgrade a running process, delete markers, reset a branch or replay a task.
