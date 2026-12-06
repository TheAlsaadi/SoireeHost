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

The ticks and the dated notes below are for `v1.0.1` (1.0.0's and rc.1's are in `docs/HISTORY.md`). Clear them and check each item again for the next release.

- [x] Everything for the release is merged to `main`, and CI on that `main` commit is green: Go checks, frontend checks, build, secret scan, Semgrep, Isolation (with the timed first-site check and the S-42 capture), CodeQL. **(enforced:** a tag run refuses a commit that is not on `main` or has no successful CI run, and, from 1.0.1, one whose every successful CI run skipped the quick-share test, the tunnel half of the S-42 capture or the first-site check (`build/releasegate`, PR3-5)**)** (1.0.1: pull request 81, the PR3-1 to PR3-5 fixes and these notes, merged as `0833f60`; the commit to tag is the later `main` commit that records the owner's acceptance of ADR-0006's downgrade amendment, which changes only records. Check its CI run on the day.) (1.0.1, 6 Dec 2026: everything merged up to pull request 86 (`f9c3fda`). Release run 47582233368 passed on the tagged commit, and the tag gate refuses a commit with no successful CI run.)
- [ ] No high-severity finding is open (`docs/SECURITY_CHECKLIST.md`, the Dependabot and code-scanning pages). (1.0.1, 5 Dec 2026: the open Dependabot, code-scanning and secret-scanning alert lists are all empty (GitHub API); `govulncheck` finds nothing; the post-Stage-3 review's five Low findings are fixed in pull request 81 and its four Info findings need no change. Look at the alert pages again on the day of the tag.) (1.0.1, 6 Dec 2026: Dependabot alert 5 (`minimatch`) is fixed in pull request 84. The alert pages were not read again for this record, so the box stays open.)
- [x] The version is newer than the last published release. Installs refuse an older or equal version (S-62), so a reused number would reach nobody. (1.0.1, 5 Dec 2026: the latest release is `v1.0.0`, and `1.0.1` is newer.)
- [x] `MIN_FROM` in `release.yml` is still right: raise it when this release can no longer read settings written by older ones. (1.0.1, 5 Dec 2026: `0.1.0`; `config.SchemaVersion` is still 1 and `internal/config` is unchanged since `v1.0.0`.)
- [x] Key rotation: if `keys.json` changed, the release follows the three-release plan in `docs/UPDATE_KEY.md`. (1.0.1, 5 Dec 2026: not needed; `keys.json` is unchanged since `0383256`, 21 Nov.)
- [x] `go.mod` and `go.sum` are tidy and `go.mod` has no `replace` directive. **(enforced** by CI's Go checks on the tagged commit**)** (1.0.1, 5 Dec 2026: no `replace` directive; `go.mod` and `go.sum` unchanged since `v1.0.0`; every direct module is at its newest version (`go list -m -u`).)
- [x] The Go toolchain in `go.mod` is the current stable release (the upstream watcher proposes it), and no `godebug` entry pins a behaviour Go has removed. (1.0.1, 5 Dec 2026: `go 1.27.4`, and `https://go.dev/VERSION?m=text` answers `go1.27.4`. No `toolchain` or `godebug` line. cloudflared 2026.12.0 and CRS 4.31.0 are the newest releases.)
- [x] The release notes name what changed, state the platform (Windows 11 x64 only), say the binary is not Authenticode-signed yet (until SignPath), and list known limits. (1.0.1, 5 Dec 2026: `docs/release-notes/v1.0.1.md`. Put it on the draft before publishing: `gh release edit v1.0.1 --notes-file docs/release-notes/v1.0.1.md`.)

## Release

1. Tag `vX.Y.Z` (an annotated tag, full semantic version, leading `v`) on the `main` commit and push the tag. Never move or reuse a tag: installs and the provenance attestation are tied to the bytes first released under it.
2. The workflow builds twice from separate clones and compares the hashes (S-74) **(enforced)**, checks ASLR, DEP and high-entropy VA (S-24) **(enforced)**, writes the SBOMs and `SHA256SUMS` (S-73), and attests the build provenance (S-73).
3. Approve the `manifest` job when GitHub asks (the `release` environment). It signs `manifest.json` and verifies it with the app's own code **(enforced)**.
4. The workflow creates a **draft** release. Nothing reaches installs yet: `releases/latest` ignores drafts.

## Before publishing the draft

VirtualBox on this PC runs on top of Hyper-V. Take snapshots with the VM powered off (a live snapshot froze it), and give it host I/O cache, the VMSVGA display and 2 CPUs. A restart inside the VM sometimes hangs on a black screen; a reset recovers it.


- [x] Download the draft's files. `SHA256SUMS` matches every file. (1.0.1, 6 Dec 2026: all four files match.)
- [x] `gh attestation verify soireehost.exe --repo TheAlsaadi/SoireeHost` passes. (1.0.1, 6 Dec 2026: built by `release.yml` from `refs/tags/v1.0.1`. `manifest.json` is signed with key `229bc25eefe83c4a`, names 1.0.1, and matches the exe's size (120305664 bytes) and SHA-256.)
- [ ] Install the draft's `soireehost.exe` on a clean Windows 11 VM: install window, Windows prompt, Apps entry, a site live through quick share in under 5 minutes. (1.0.1: no result for this check is recorded for 6 Dec 2026.)
- [ ] Uninstall on the VM leaves no service, firewall rule, Apps entry or program file (moved files are gone after a restart). (1.0.1: no result for this check is recorded for 6 Dec 2026.)

## Publish

A release candidate (`vX.Y.Z-rc.N`) is published as a GitHub pre-release (owner decision, 21 Nov 2026). `releases/latest` skips pre-releases, so installs on a candidate are not offered a later candidate; they are offered the next full release. A later candidate is installed by hand over the earlier one. A full release (`vX.Y.Z`) is published as the latest release, not a pre-release.

- [x] Publish the draft. From now on, every install's daily check finds it. (1.0.1, 6 Dec 2026: published as the latest release, 2026-12-05T23:46:02Z.)

## After publishing

- [x] `https://github.com/TheAlsaadi/SoireeHost/releases/latest/download/manifest.json` serves the new manifest. (1.0.1, 6 Dec 2026: it names 1.0.1.)
- [x] On a PC or VM running the previous release: Check now finds the update ("Update ready"), Install update raises one prompt, the new version runs, the control panel reopens, and the settings are kept (S-64). Do this at once after publishing: installs look for updates only at `releases/latest` (`update.ManifestURL`), which ignores drafts and pre-releases, so it cannot be checked earlier. If it fails, it is a rollback trigger: mark the release as a pre-release at once (below). **For 1.0.1 (owner's decision, 5 Dec 2026):** the owner runs it on their own PC, which runs 1.0.0 (upgraded from rc.1 through the installer window): Settings > Updates > Check now, then Install update, one Windows prompt, sites and settings kept. It closes S-64, Partial until then; record the result in `docs/SECURITY_CHECKLIST.md` and `docs/HISTORY.md`. (1.0.1, 6 Dec 2026: done on the owner's PC, which ran 1.0.0. Check now found 1.0.1, Install update raised one Windows prompt, and the site, token and settings were kept. S-64 is Pass.)
- [x] HISTORY.md records the release, its workflow run and the checks above. (1.0.1, 6 Dec 2026: `docs/HISTORY.md`, "1.0.1".)

**For 1.0.2 (EN-34):** on a PC or VM that runs 1.0.1 with its control panel open in the tray, start the 1.0.2 `soireehost.exe` from another folder, choose Upgrade, and check that the old panel closes by itself and the new one opens showing 1.0.2, with the site and token kept. It needs its own run, apart from the update-by-clicking check above, because either one upgrades the PC: use the draft's `soireehost.exe` on a VM that runs 1.0.1, or do it on the owner's PC before the in-app update.

- [ ] EN-34: the installer window's upgrade closes the open panel and opens the new one on 1.0.2.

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
