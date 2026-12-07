# Release checklist

The steps for every SoiréeHost release, starting with the first real one (Phase 7). The release workflow is `.github/workflows/release.yml`; the design is ADR-0004, and the signing key is described in `docs/UPDATE_KEY.md`. Phase 6 ran the workflow as a dry run only (owner decision, 16 Nov 2026).

Written at the end of Phase 6 from the deploy-checklist review (20 Nov 2026). Items marked **(enforced)** fail the workflow if they do not hold; the rest are the owner's to check.

## Once, before the first release

- [x] (21 Nov 2026: key `229bc25eefe83c4a`, two offline backups kept by the owner.) The update-signing key exists, its offline backup is stored, and `internal/update/keys.json` holding its public half is merged (`docs/UPDATE_KEY.md`). **(enforced:** the manifest job refuses to sign when the binary's embedded key file differs from `keys.json`, and `update.Open` refuses an empty key list**)**
- [x] (21 Nov 2026.) The `release` environment exists, limited to `v*` tags, with the owner as required reviewer, holding the secret `UPDATE_SIGNING_KEY`.
- [x] (Ruleset `release-tags`, read back 21 Nov 2026.) The tag ruleset lets only the owner create `v*` tags.
- [x] (20 Nov 2026.) The `main` ruleset requires a pull request and the green checks ADR-0004 lists.
- [x] (Unset, 21 Nov 2026.) `SIGNING_ENABLED` is unset (or `false`) until the SignPath steps exist. **(enforced:** the Authenticode job fails when it is `true`, and the manifest and the draft release then do not run**)**

## Before tagging

The ticks and the dated notes below are for `v1.1.0` (1.0.2's, 1.0.1's, 1.0.0's and rc.1's are in `docs/HISTORY.md`). Clear them and check each item again for the next release.

- [x] Everything for the release is merged to `main`, and CI on that `main` commit is green: Go checks, frontend checks, build, secret scan, Semgrep, Isolation (with the timed first-site check and the S-42 capture), CodeQL. **(enforced:** a tag run refuses a commit that is not on `main` or has no successful CI run, and one whose every successful CI run skipped the quick-share test, the tunnel half of the S-42 capture or the first-site check (`build/releasegate`, PR3-5)**)** (1.1.0, 7 Dec 2026: pull requests 56 (Doctor with EN-32), 58 (MCP server), 92 (the owner's VM checks) and 93 (Doctor's stopped-service wording) are merged; `main` is at `a703023`. The commit to tag is the merge of the pull request that prepares 1.1.0 (this one); the box stays open until its CI run is green and the release gate passes on it.) (1.1.0, 7 Dec 2026: pull request 96, the preparation, merged as `9d3508b`; CI run 47779834198 and CodeQL passed on it, and release run 47782595842 passed on the tag.)
- [x] No high-severity finding is open (`docs/SECURITY_CHECKLIST.md`, the Dependabot and code-scanning pages). (1.1.0, 7 Dec 2026: the open Dependabot, code-scanning and secret-scanning alert lists are all empty (GitHub API); `govulncheck` finds nothing; `code-review` (high) and `differential-review` of pull requests 56 and 58 left nothing at Medium or above open. S-38 is Partial until the AI app check after publishing (below); it is not a finding. Look at the alert pages again on the day of the tag.) (1.1.0, 7 Dec 2026, read again after publishing: no open Dependabot, code-scanning or secret-scanning alert (GitHub API).)
- [x] The version is newer than the last published release. Installs refuse an older or equal version (S-62), so a reused number would reach nobody. (1.1.0, 7 Dec 2026: the latest release is `v1.0.2`, and `1.1.0` is newer.)
- [x] `MIN_FROM` in `release.yml` is still right: raise it when this release can no longer read settings written by older ones. (1.1.0, 7 Dec 2026: `0.1.0`; `config.SchemaVersion` is still 1 and `internal/config` is unchanged since `v1.0.2`.)
- [x] Key rotation: if `keys.json` changed, the release follows the three-release plan in `docs/UPDATE_KEY.md`. (1.1.0, 7 Dec 2026: not needed; `keys.json` is unchanged since `0383256`, 21 Nov.)
- [x] `go.mod` and `go.sum` are tidy and `go.mod` has no `replace` directive. **(enforced** by CI's Go checks on the tagged commit**)** (1.1.0, 7 Dec 2026: no `replace` directive; `go.mod` and `go.sum` unchanged since `v1.0.2`; the MCP server added no Go module.)
- [x] The Go toolchain in `go.mod` is the current stable release (the upstream watcher proposes it), and no `godebug` entry pins a behaviour Go has removed. (1.1.0, 7 Dec 2026: `go 1.27.4`, and `https://go.dev/VERSION?m=text` answers `go1.27.4`. No `toolchain` or `godebug` line. cloudflared 2026.12.0 and CRS 4.31.0 are the newest releases.)
- [x] The release notes name what changed, state the platform (Windows 11 x64 only), say the binary is not Authenticode-signed yet (until SignPath), and list known limits. (1.1.0, 7 Dec 2026: `docs/release-notes/v1.1.0.md`, with how to turn MCP on, what it can and cannot do, and the limits: raw values in approval requests (EN-36), MCP revisions 2025-03-26 to 2025-11-25, no real AI app check yet. Put it on the draft before publishing: `gh release edit v1.1.0 --notes-file docs/release-notes/v1.1.0.md`.)

## Release

1. Tag `vX.Y.Z` (an annotated tag, full semantic version, leading `v`) on the `main` commit and push the tag. Never move or reuse a tag: installs and the provenance attestation are tied to the bytes first released under it.
2. The workflow builds twice from separate clones and compares the hashes (S-74) **(enforced)**, checks ASLR, DEP and high-entropy VA (S-24) **(enforced)**, writes the SBOMs and `SHA256SUMS` (S-73), and attests the build provenance (S-73).
3. Approve the `manifest` job when GitHub asks (the `release` environment). It signs `manifest.json` and verifies it with the app's own code **(enforced)**.
4. The workflow creates a **draft** release. Nothing reaches installs yet: `releases/latest` ignores drafts.

## Before publishing the draft

VirtualBox on this PC runs on top of Hyper-V. Take snapshots with the VM powered off (a live snapshot froze it), and give it host I/O cache, the VMSVGA display and 2 CPUs. A restart inside the VM sometimes hangs on a black screen; a reset recovers it.


- [ ] Download the draft's files. `SHA256SUMS` matches every file. (1.1.0: no result of this check with the draft is recorded.)
- [ ] `gh attestation verify soireehost.exe --repo TheAlsaadi/SoireeHost` passes, and `manifest.json` is signed with key `229bc25eefe83c4a`, names 1.1.0 and matches the exe's size and SHA-256. (1.1.0: no result of `gh attestation verify` is recorded. The manifest part was checked after publishing, 7 Dec 2026: signed with key `229bc25eefe83c4a`, names 1.1.0, and its size (120793088 bytes) and SHA-256 (`d7737215…`) match the release's exe as GitHub lists it.)
- [ ] Install the draft's `soireehost.exe` on a clean Windows 11 VM: install window, Windows prompt, Apps entry, a site live through quick share in under 5 minutes. (1.1.0: no result with the draft is recorded yet. On 7 Dec 2026 the owner's VM checks for 1.1 installed, repaired, uninstalled and installed again build `1.1.0-check`, a local unsigned build of `main` `5fee010`, with a static site and a quick share; Doctor (S-77) and setup turning MCP off (S-37) passed (`docs/HISTORY.md`, 1.1). The installer window is unchanged since 1.0.2.)
- [ ] Uninstall on the VM leaves no service, firewall rule, Apps entry or program file (moved files are gone after a restart). (1.1.0: as above. The 7 Dec 2026 check's uninstall kept the data and removed all three services and `config\mcp.json`.)

## Publish

A release candidate (`vX.Y.Z-rc.N`) is published as a GitHub pre-release (owner decision, 21 Nov 2026). `releases/latest` skips pre-releases, so installs on a candidate are not offered a later candidate; they are offered the next full release. A later candidate is installed by hand over the earlier one. A full release (`vX.Y.Z`) is published as the latest release, not a pre-release.

- [x] Publish the draft. From now on, every install's daily check finds it. (1.1.0, 7 Dec 2026: published as the latest release, 2026-12-07T08:53:39Z.)

## After publishing

- [x] `https://github.com/TheAlsaadi/SoireeHost/releases/latest/download/manifest.json` serves the new manifest. (1.1.0, 7 Dec 2026: it names 1.1.0.)
- [x] On a PC or VM running the previous release: Check now finds the update ("Update ready"), Install update raises one prompt, the new version runs, the control panel reopens, and the settings are kept (S-64). Do this at once after publishing: installs look for updates only at `releases/latest` (`update.ManifestURL`), which ignores drafts and pre-releases, so it cannot be checked earlier. If it fails, it is a rollback trigger: mark the release as a pre-release at once (below). **For 1.1.0:** the owner runs it on their own PC, which runs 1.0.2: Settings > Updates > Check now, then Install update, one Windows prompt, and the panel reopens on 1.1.0 with the site, token and settings kept. Then open **Doctor**: no problem is expected, and the Updates row shows no unfinished update. **Settings > Connect an AI app** shows the switch Off. Record the result in `docs/HISTORY.md`. (1.1.0, 7 Dec 2026: done on the owner's PC. It first installed 1.0.2 over 1.0.1 (09:01:56 UTC), then found and installed 1.1.0 (09:06:55 UTC), audit chain OK; the site and token were kept, and MCP was off after the update. S-64 held. No result of opening Doctor afterwards is recorded.)
- [x] HISTORY.md records the release, its workflow run and the checks above. (1.1.0, 7 Dec 2026: `docs/HISTORY.md`, "1.1".)

**For 1.1.0 (S-38, the real AI app check):** the owner chose on 7 Dec 2026 to run it after the in-app update to 1.1, on the PC that then runs 1.1.0, rather than in the VM. Do it after the update check above, so that check sees MCP off as installed. The steps are in pull request 58, "Owner's check 2: a real AI app": run Claude Desktop as the owner, never as administrator (the `mcp` role refuses to run elevated); turn on **Let an AI app on this PC connect** (one confirmation) and **Copy settings** into Claude Desktop's `claude_desktop_config.json`, then quit and restart it; then the nine asks in that table: status and Doctor are read and nothing changes; a quick share is only a request under **Waiting for your approval** until **Approve**, and **Decline** drops it; stopping the quick share happens at once, with no approval; the tunnel token can be neither shown, set nor removed; a firewall change only waits as a request (decline it); with the switch off, calls fail. **Security > Change history** then shows the calls with the origin `mcp` and the decisions as `approval.decide`. Afterwards remove the `soireehost` entry from Claude Desktop if not wanted, and leave MCP off. It closes S-38, Partial until then; record the result in `docs/SECURITY_CHECKLIST.md` and `docs/HISTORY.md`. MCP is off unless someone turns it on, so whether a failure here is a rollback trigger is the owner's call.

- [x] S-38: the real AI app check with Claude Desktop on the owner's PC, after the in-app update to 1.1.0. (7 Dec 2026: Pass. A status read, a quick share that waited for approval, and a refused request for the tunnel token; `docs/HISTORY.md`, 1.1. The table's other asks have no recorded result. When this was recorded, the audit log showed no `mcp.set` turning MCP off again.)

## If a published release is bad

There is no downgrade path, by design (S-62): installs refuse anything older than what they run.

- **Stop it spreading:** mark the release as a pre-release or delete it. `releases/latest` then points at the previous release again. Installs that have not updated yet find nothing newer. Installs that already staged it keep the staged file until they install it or a newer one replaces it.
- **Fix forward:** release `X.Y.Z+1` with the fix. Installs on the bad version update to it.
- **A release that cannot start** is rolled back on each PC by setup itself (ADR-0010: the previous binary, its cloudflared and the settings snapshot come back, exit code 22).
- **A leaked signing key:** follow "If the key is stolen" in `docs/UPDATE_KEY.md`.

## Rollback triggers

Decide these before publishing:

- the update check after publishing fails, or setup rolls the update back on the VM, other than the one UPD-1 rollback from rc.1 that installing again fixes;
- the S-42 capture or the timed first-site check fails on the release commit;
- a report of a failed update or a lost setting, from anyone, before the release has been out a week.
