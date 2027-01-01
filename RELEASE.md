# Fleet Launcher v0.12.0

**Unreleased source candidate for v0.12.0.** v0.10.0 remains on distribution hold. Stop without independent approval matching the exact revision and profile. No managed operation is authorized.

**Managed operation is on hold.** Do not use the managed sources for live work. The Windows sources compiled in memory and passed synthetic checks. This package contains no qualified operator binary. The existing independent supervisor owns process identity, protected streams, the restricted worker and the original output handle. Both profiles require separate build review, Windows integration checks, authenticated enrollment, exclusive custody, independently verified receipts and explicit operational approval.

This candidate adds `WindowsSupervisor.cs` and the separate `WindowsSupervisor.Tests.cs` fixtures. The [supervisor handoff](./BOOTSTRAP.md#supervisor-handoff-and-evidence) checks cold startup and reattachment against original session custody. Matching reports still hold if a task contradicts the approved lane, owner or approval. Synthetic checks covered both profiles, including direct and shared-service OpenCode. The existing supervisor must supply authenticated evidence and interrupt blocked reads on withdrawal.

The operator checks original permit and lease evidence before enrollment and at guarded registration. A separately observed worker needs its own live registration guarantee from the authenticated supervisor. The release selector refuses v0.10.0 even if a catalog lists it. Read-only preview remains available.

This source candidate combines the [protected Windows command](./BOOTSTRAP.md#protected-windows-command) with the existing [offline backend planner](./BOOTSTRAP.md#optional-backend-planning). The permanent setup prompt, planner and synthetic home and work examples are unchanged. The planner checks role counts and shared capacity without reserving work or creating containers.

The protected Windows operator source includes enrollment checks, signing restricted to a machine key, and a local pipe client and handler. Managed integration has only been simulated. No binary or CLR projection is shipped. Existing Windows endpoint custody, a distinct authenticated worker launch facility, direct operator ownership of the original MCP output writer, protected enrollment and installation exchange remain external gates. No profile is live-qualified.

This source candidate requires an independently authenticated operator-only GitHub App capability for managed delivery. Both profiles hold on missing custody, broader permissions or an uncertain result. The operator must approve the new manifest and installation binding separately. There is no automatic transition, authentication setup or fallback to a local CLI. The original authority retains ledger and receipt custody. Storage admission, diagnostics and the read-only reclamation estimate remain in place. A missing allocation blocks new work. Existing evidence remains available for reconciliation. The launcher cannot reclaim space, release claims or grant authority.

This version also includes operator-owned native startup and attachment, plus a separate Issues capability for approved managers and delegated coordinators. The trusted operator must already support the protected exports, authentication, durable single-use submission decisions and receipt recording. No profile is live-qualified.

The release tools produce a deterministic portable ZIP, a SHA-256 list for every member, a provenance record and these notes. No provider, deployment or installation is included. Both profiles still require independent operator custody and native qualification. Use [BOOTSTRAP.md](./BOOTSTRAP.md) for adoption, recovery and rollback.

## Shared offline source and native release

The draft native inventory contains all 54 existing members and four shared JavaScript files. The additions are `bootstrap-profile.mjs`, `bootstrap-profile.test.mjs`, `fleet-scheduler.mjs` and `fleet-scheduler.test.mjs`. They cover read-only profile selection and offline scheduling. The existing managed sources, native prerequisites and distribution holds still apply.

The Compose runtime, R4 inventory, pre-import verifier and its byte fixtures have a separate approval and inventory. The combined [bootstrap guide](./BOOTSTRAP.md) retains the permanent setup prompt. Exact guide bytes are part of approval. A prior guide digest or review is stale for this draft. The Compose path requires fresh independent release and deployment evidence for the combined guide, even where the task prompt and dependency closure agree.

## Verification before a release

The read-only workflow allows 45 minutes for each Windows job and runs one combined isolation suite for each runtime on pull requests and pushes to main. It performs no distribution. Record the pull request head, current base, approval and required checks separately. After integration, the independent reviewer must verify the exact main commit and its actual Git tree in the public repository. Compare the workflow bytes with the reviewed workflow. Require all three successful main jobs for that same commit, workflow and attempt. Reject missing, cancelled, skipped, superseded or unverified runs. A pull request run cannot qualify a release.

Use an already verified local copy of `release.mjs` matching the reviewed commit. Never execute a verifier from an unchecked download. The manual command is offline. The reviewer must independently authenticate the current GitHub facts, including run and job identities, before issuing the review digest. Offline comparisons cannot establish who supplied an input or whether a newer revision has been approved.

1. In a separate controlled staging directory, place the **exact** reviewed regular Git blobs under `source/`, preserving the workflow directory, names and LF bytes. Exclude Git metadata and links. Verify modes are 100644 and the Git tree is complete. Keep inputs immutable during use. Place an empty, exclusive `artifacts/` beside it. Run the following from the staging directory, replacing the verifier path with the independently verified copy.

   `node reviewed/release.mjs preview`

   Preview reports version, Git tree, ZIP digest and manifest digest without writing any output files. Independently compare the computed tree to the commit's public tree and compare all source bytes against the review. The tree uses Git blob and tree headers and raw 20-byte object IDs. Archive entries are stored in ASCII path order with fixed timestamps and no platform extras. The UTF-8 manifest uses lowercase SHA-256, two spaces, a relative name and LF per member.

2. Obtain two independent inputs from the approved review process. Serialize each as a compact JSON object in UTF-8, no BOM, one final LF. Preserve the exact bytes when transporting these records. Use only public identifiers and review facts.

   - `checks.json` contains exactly `repository, workflow, workflowSHA256, event, branch, commit, tree, run, attempt, status, conclusion, jobs`. Use `STRATCOM-Labs/fleet-launcher`, `.github/workflows/ci.yml`, the workflow SHA-256, `push`, `main`, full commit and tree OIDs, positive numeric run ID and attempt, `completed`, `success` and three job records. Each contains exactly `id, name, commit, conclusion` with its distinct numeric job ID, exact display name, matching head and `success`. Use matrix order `Windows Node 22.20.0`, `Windows Node 22.22.2`, `Windows Node 24.2.0`.
   - `review.json` contains exactly `repository, main, releases`. Use the same repository and the independently resolved full main OID. List only currently independently approved stable releases. Each entry contains exactly `version, commit, tree, profiles, approved, archive, manifest, checks`. Use a numeric three-part version without a prefix, the exact commit and tree, the approved profile array, literal true, SHA-256 of the canonical ZIP, SHA-256 of its member manifest and SHA-256 of the independent checks record. Use lowercase hexadecimal throughout. Approve both profiles only where their compatibility has been reviewed. Approval for a package does not qualify its native provider.

3. The independent approver distributes the **current SHA-256 of review.json** and exact resolved main commit through the established trusted channel. Stop if review is withdrawn, a mandatory check changes or either pin becomes stale. No file in the release can supply that trust. Stage the two records beside `source/`. Choose one approved PROFILE and substitute the independent MAIN and REVIEW_SHA256 pins. Use the same verifier and inputs for all commands.

   `node reviewed/release.mjs discover PROFILE MAIN REVIEW_SHA256`

   `node reviewed/release.mjs prepare PROFILE MAIN REVIEW_SHA256`

   `node reviewed/release.mjs verify PROFILE MAIN REVIEW_SHA256`

   Discovery selects the highest approved stable version for the requested profile and requires that exact main revision. It cannot authorize execution. Preparation checks every pin and the completed matrix before exclusive creation of four files inside the empty output directory. Verification recomputes every byte from the independent source and checks all four assets without extraction or writes. A partial set, extra member or mismatch returns held. Preserve failed staging evidence and start any separately authorized preparation in a fresh directory. The provenance record contains the checked review digest, commit, tree, workflow and exact run and job facts. It is reproducible evidence, not a signature.

4. Only the authorized publisher may distribute the verified versioned ZIP, SHA256SUMS, PROVENANCE.json and RELEASE.md together after independent approval. Recheck the live branch, CI and approval immediately before distribution. The command has no publication path. Never repoint a release, replace files in use or automatically promote a successful build.

## After publication

An independent reviewer must check the actual public release at adoption time. Resolve the final tag to the approved commit and confirm its release ID, current asset IDs and SHA-256 digests. Supply `published.json` alongside the checks and review files using the same JSON encoding. Include exactly `repository, release, commit, review, tag, draft, prerelease, assets`. Use the same repository, positive numeric release ID, exact commit, independent review digest, `v` followed by the approved version, two literal false flags and exactly four asset records. Each record contains exactly `id, name, digest` with the distinct numeric asset ID, exact filename and lowercase SHA-256. Independently transmit the current digest of this file. Never derive either trust pin from the download.

The bootstrap `confirm` command repeats source, CI and asset verification and checks those published facts. It cannot determine that a local record is fresh without the independent current pins. No change of permissions, installation or activation follows from verification.
