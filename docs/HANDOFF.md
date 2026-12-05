# Hand-over

Hand-over written 29 Nov 2026, updated 5 Dec 2026. The owner's Claude account was renewed, so there is no switch to another account; this file stays the status doc for fresh sessions until 1.0.0. Read this after `CLAUDE.md`, then load the `soireehost-conventions` skill before changing code. Keep this file current until 1.0.0 is released, then delete it.

**The split (owner, 28 Nov 2026):** the old account does everything that does not need the soak result. The new account does the rest, in the order below: soak result, records, `v1.0.0-rc.1`, the held pull requests, sign-off, `v1.0.0`.

**Usage hand-over:** the old account stops at about 90% of its weekly limit, or on 30 Nov at the latest (71% used on 28 Nov at about 21:30 UTC; the week resets 3 Dec 06:00 UTC, after the plan ends).

## 1. Current state (5 Dec 2026)

- Phases 0 to 7 are done (the owner signed off Phase 7 on 5 Dec 2026, on condition that S-64 passes in the `v1.0.0` VM check). Phase 7: stages 1 to 4 done, and **`v1.0.0-rc.1` is published** as a pre-release: https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.0-rc.1 (tag on `976d47000be23921d3ba6ed37d6200b8284d6730`, release run 46600542295).
- **Pull request 45 is merged** (merge commit `6cb260c`, 1 Dec 2026), with the fixes of 40, 39, 41 and 44. Its checks were green.
- **Done 3 to 4 Dec 2026:** pull requests 68 to 73 merged (records, coverage, EN-1 and EN-4 with the owner's screen approval, installed setup tests with fixes SF-1 to SF-3, the fuzz job cap); the long fuzz run passed. See `docs/HISTORY.md`.
- **Done 5 Dec 2026:** the tunnel-token check with a real hostname passed (all five checks; `docs/HISTORY.md`).
- **Done 5 Dec 2026:** the owner's sign-off on Phase 7 (conditional on S-64), recorded in `docs/HISTORY.md` and `docs/PLAN.md`; the release checklist cleared for 1.0.0 and `docs/release-notes/v1.0.0.md` written; the pre-tag checks run.
- **Done 5 Dec 2026:** a security review of every program change since pull request 32 found nothing High or Medium; five Low and four Info findings, with a recommendation for 1.0.1: [docs/reviews/2026-12-05-post-stage3-review.md](reviews/2026-12-05-post-stage3-review.md). For the VM check, see PR3-3: an audit break is expected if the update from rc.1 rolled back and was applied again. The owner decided to fix PR3-1 to PR3-5 for 1.0.1: pull request 81, with a draft of `docs/release-notes/v1.0.1.md`.
- **Next:** the owner tags `v1.0.0`, approves the release run, checks and publishes the draft, then runs the S-64 update check in the VM. Steps and commands are in section 4.
- **Held until `v1.0.0` is released** (section 5): drafts [56](https://github.com/TheAlsaadi/SoireeHost/pull/56) (Doctor, now based on `main`) and [58](https://github.com/TheAlsaadi/SoireeHost/pull/58) (MCP server, stacked on 56).
- Seen in the rc.1 VM check, not failures: the Apps entry shows no icon; the permission prompt says "Unknown publisher" (unsigned); SmartScreen was not exercised. Evidence on the owner's PC: `C:\Users\moham\SoireeHost-review-artifacts\rc1-vm`.

## 2. The soak

**Passed, recorded 1 Dec 2026** (`docs/HISTORY.md`; results in `C:\Users\moham\SoireeHost-soak-results\run`). What follows is kept for a rerun. Still open: restoring the owner's PC (below), if the owner has not done it.

- **Where:** the VirtualBox VM "SoireeHost-check" on the owner's PC, started from its "clean" snapshot. It runs without Claude.
- **Candidate:** Release dry run 46011058681 on `03f57bb` (`0.0.0-dryrun.24`). Kit: `C:\Users\moham\SoireeHost-soak-kit` (`soireehost.exe` SHA-256 `aeb0f84c2c2e16a7066585613190fb68ae8dc6fdadd7fe16e6a3d48d212dea91`, `e2e.test.exe` SHA-256 `c29c2868ecf1430a762ffc1a61fc44992dcb4714f551d1a7a7deed0c0f1b9bfd`, `SHA256SUMS`, `SOAK-INSTRUCTIONS.md`).
- **Times:** started 28 Nov 2026 00:29:44 UTC (03:29:44 local, +03:00), writing to `C:\soak` in the VM. **Ends about 1 Dec 2026 00:30 UTC** (03:30 local).
- **Progress (owner's report, 28 Nov 23:07 local, 20:07 UTC):** 19.6 of 72 hours; 2,329 of 2,335 probes returned 200; 4 tunnel drops, all recovered; one 530 at 17:05. The VM clock lags (VirtualBox "snail mode"), so check that the run has ended before judging it.
- **While it runs:** keep the PC light (no local builds or full test runs; CI does that), do not sleep it, power off the VM or click in the VM's admin PowerShell window. Earlier trials: one failed at 98.65% (VM stalls on Hyper-V), then a 2-hour trial passed at 99.574%.

### Collect the results (before powering off the VM)

Follow section E of `SOAK-INSTRUCTIONS.md`. The owner brings `output.txt`, `probes.csv`, `samples.csv`, `faults.csv` and `events.txt` from `C:\soak` to a folder under `C:\Users\moham\SoireeHost-soak-results` (the section uses `run`), through a temporary writable VirtualBox share that is removed afterwards, plus notes on any interruption. `trial` and `trial2` there are the earlier trials.

### Judge it

- **Pass** only if `output.txt` ends in `--- PASS: TestSoak` and `PASS`, and the run lasted the full 72 hours (about 259,200 s).
- The test (`internal/e2e/soak_test.go`) fails on availability under 99% outside the 10-minute window after each fault, a fault the site does not recover from, or memory or handle growth within one process's life.
- A partial run is not a pass.

### If it fails

- Read `faults.csv` (when each fault happened), `probes.csv` (status and error of each probe), `samples.csv` (private bytes and handles per process) and `events.txt` (the services' event log).
- **Caused by something outside the test** (host slept, VM restarted, network down): ask the owner to run it again.
- **Caused by SoiréeHost:** reproduce on a CI runner (never install the services on the owner's PC), fix on a branch with a test, and ask the owner how to proceed. A program change means a new candidate (Release dry run from `main`), a new `e2e.test.exe` from the same commit, and a new soak. Decide then which held fixes go into it.
- Possible harness weakness: the first probe, made before quick share has a link, counts against the 99%.

### Afterwards: restore the owner's PC (owner's step, needs administrator rights)

Memory integrity, virtualization-based security and hypervisor launch were turned off for the soak; Docker and WSL do not work until they are back. After the files are collected:

1. If BitLocker is on: `manage-bde -protectors -disable C: -RebootCount 1`.
2. In Terminal (Admin):

   ```powershell
   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard" /v EnableVirtualizationBasedSecurity /t REG_DWORD /d 1 /f
   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\WindowsHello" /v Enabled /t REG_DWORD /d 1 /f
   reg add "HKLM\SYSTEM\CurrentControlSet\Control\DeviceGuard\Scenarios\HypervisorEnforcedCodeIntegrity" /v Enabled /t REG_DWORD /d 1 /f
   bcdedit /set hypervisorlaunchtype auto
   ```

3. Restart. `(Get-CimInstance Win32_ComputerSystem).HypervisorPresent` is True and Memory integrity is on.
4. Resume Windows Update (paused on the host until 2 Dec, in the VM until 4 Dec), set the sleep timeout back if it was changed, and restore the VM snapshot "clean".

### Record Stage 4

One small pull request: the soak result (dates, availability, peak memory per role, candidate hashes) in the Phase 7 section of `docs/HISTORY.md`; the rows of `docs/SECURITY_CHECKLIST.md` whose evidence includes a fuzz target, naming run 46010926821; the Status section of `CLAUDE.md`; this file. Pull request 45 also edits `docs/HISTORY.md`, so expect to keep both sides when it is merged.

## 3. Tag `v1.0.0-rc.1`

**Done, 1 Dec 2026:** tagged, checked, tried in the VM and published. What follows is kept as the pattern for `v1.0.0`.

**Needs: a passed soak and the owner's go-ahead.** The standing go-ahead does not cover a release, and only the owner may create `v*` tags.

### Which commit: the tip of `main` (owner, 28 Nov 2026)

Owner decision, 28 Nov 2026 ("Tag main's tip"): **`v1.0.0-rc.1` is tagged on the tip of `main` at tag time, not on the soaked `03f57bb`,** so it ships with SE-03 fixed. This replaces the earlier wording "ship rc.1 exactly as soaked" for the choice of commit. The condition: the only program change since `03f57bb` is the SE-03 move, the removal of the uncalled `SetFolderSDDL`.

**Do not merge pull request 45 before the tag.** (39, 40, 41 and 44 are closed as superseded by 45.) Pull request 56 waits for `v1.0.0`.

Run this before tagging:

```powershell
git fetch origin
```

```powershell
git diff --stat 03f57bb origin/main -- ':!docs' ':!*_test.go' ':!.github'
```

The only program code it may show is the SE-03 move: `internal/winsec/acl_windows.go` (`SetFolderSDDL` removed, nothing added) and the test-only package `internal/winsec/winsectest/`. The command also lists four files that are not part of the program. At `b741d0b` (28 Nov 2026) the whole list was these 7 files:

| File | What it is |
| --- | --- |
| `internal/winsec/acl_windows.go` | SE-03: removal only |
| `internal/winsec/winsectest/fixture_windows.go` | SE-03: test-only package |
| `internal/testutil/leak.go` | test helper, imported only by tests |
| `build/check-coverage.ps1` | run by CI only |
| `CLAUDE.md` | notes for Claude sessions |
| `.claude/skills/soireehost-conventions/SKILL.md` | notes for Claude sessions |
| `.claude/skills/soireehost-conventions/references/windows-security.md` | notes for Claude sessions |

**Result on 1 Dec 2026, `main` `eb1a993`: stopped, no tag.** The 7 files above are unchanged since `b741d0b`, but six more appear: `README.md` (pull request 64, documentation) and `build/spikes/toast/{activator,main,shortcut,toast,winrt}.go` (the toast spike, a separate `main` package that nothing imports and `build/build.ps1` does not build). Neither is a program change: `build/build.ps1`, which `release.yml` runs, compiles only `./cmd/soireehost`, whose dependencies hold no spike package.

**Owner decisions, 1 Dec 2026** (answers relayed by the orchestrating session):

- "Yes, tag it": the six files above are accepted extras.
- "Fix first": `cross-spawn` is updated for GHSA-ghv9-86vm-4v8m before the tag, so `frontend/package-lock.json` is an accepted extra too (`package.json` is unchanged).

So the accepted list is the 7 files above and these 7. Any other file still stops the tag.

**If any other file appears, or one of these has changed again, stop and ask the owner.** To see the program change itself:

```powershell
git diff 03f57bb origin/main -- internal/winsec/acl_windows.go
```

### Checklist items left (`docs/RELEASE_CHECKLIST.md`)

1. Tick the first "Before tagging" item: CI and CodeQL green on the commit being tagged.
2. Look again at the Dependabot, code-scanning and secret-scanning pages on the day.
3. Run the commit check above. "No high-severity finding is open" holds on the tip of `main`, which has the SE-03 fix.
4. All of "Before publishing the draft" (the update item starts with the second release) and "Publish". Decide the rollback triggers before publishing.
5. "After publishing": the first two items cannot hold for a candidate, because `releases/latest` skips pre-releases. An rc.1 install's update check reports "Could not reach GitHub" until 1.0.0, as the release notes say. Record the release in `docs/HISTORY.md`.

### Commands

One PowerShell window, in an up-to-date checkout of `main` (stay on `main`, so the release notes are the current file). `gh` is at `C:\Program Files\GitHub CLI\gh.exe`, signed in as the owner.

```powershell
git switch main
```

```powershell
git pull --ff-only
```

Take the tip of `main`, after the commit check above:

```powershell
$sha = git rev-parse origin/main
```

```powershell
gh run list --workflow ci.yml --commit $sha
```

Only after the soak has passed and the owner says so. Never move or reuse a tag: if the tag run fails after the push, fix the cause and release `rc.2`.

```powershell
git tag -a v1.0.0-rc.1 $sha -m "v1.0.0-rc.1"
```

```powershell
git push origin v1.0.0-rc.1
```

```powershell
$run = gh run list --workflow release.yml --branch v1.0.0-rc.1 --limit 1 --json databaseId --jq '.[0].databaseId'
```

The owner approves the `manifest` job ("Review deployments", environment `release`):

```powershell
gh run view $run --web
```

```powershell
gh run watch $run --exit-status
```

The run creates a draft pre-release. Put the release notes on it:

```powershell
gh release edit v1.0.0-rc.1 --notes-file docs/release-notes/v1.0.0-rc.1.md
```

Download the draft into a new folder and check it. Every hash line must end in `True`:

```powershell
$d = "$env:USERPROFILE\Downloads\soireehost-rc1"
```

```powershell
gh release download v1.0.0-rc.1 --dir $d
```

```powershell
Get-Content "$d\SHA256SUMS" | ForEach-Object { $h, $n = $_ -split '\s+', 2; "$n $((Get-FileHash (Join-Path $d $n)).Hash -eq $h)" }
```

```powershell
gh attestation verify "$d\soireehost.exe" --repo TheAlsaadi/SoireeHost
```

Then, in the VM restored to "clean": install the draft's `soireehost.exe` and check the checklist's install and uninstall items. When they pass and the owner says so:

```powershell
gh release edit v1.0.0-rc.1 --draft=false --prerelease
```

```powershell
gh release view v1.0.0-rc.1 --json isDraft,isPrerelease,url
```

## 4. After the tag

1. **Done (1 Dec 2026):** pull request 45 merged with a merge commit, `6cb260c`.
2. **Done (4 Dec 2026):** the long fuzz run 47126362606 on `main` `d21d8f7` passed (26 targets × 8 hours, 53 jobs, no crasher). The first run, 47056179019, was cancelled on 3 Dec because it held all 20 job slots. Recorded in `docs/HISTORY.md`.
3. **Both answered, done (owner, 3 Dec 2026), recorded in `docs/HISTORY.md`:**
   - the *Audit anchor* section of ADR-0006 is Accepted with option 1 (the DPAPI secrets store, as implemented); options 2 and 3 are not chosen;
   - the Low findings SE7-4, SE7-5, S12V-1 and S12V-4 are accepted for 1.0 without a fix.
4. Phase 7 items settled (3 to 4 Dec 2026), details in `docs/HISTORY.md`:
   - `docs/SECURITY_CHECKLIST.md`: S-03, S-04, S-06, S-21 and S-73 are Pass. Only **S-64** reads "Partial": it needs the update from rc.1 to 1.0.0 checked in the VM. S-03 and S-06 record the owner's tunnel-token check of 5 Dec 2026 (a real hostname, `v1.0.0-rc.1`, all five checks passed), so they have no owner-accept note.
   - Coverage (GOE-5): `internal/ipc` 85.5% and `internal/secrets` 93.9%, floors 85 and 93 (pull request 69).
   - EN-1 (change-history wording) and EN-4 (first run, "My own domain"): done, screen approved by the owner (pull request 70).
   - The stop check of install and repair and the whole setup rollback now have installed-system tests (pull requests 71 and 73).
   - Owner answers (ADR-0006 anchor accepted, Low findings accepted): done.

5. **Done (5 Dec 2026):** the owner's sign-off on Phase 7, on condition that S-64 passes in the `v1.0.0` VM check. Recorded in `docs/HISTORY.md` and the Phase 7 checkboxes in `docs/PLAN.md`.

**Remaining steps, in order:**

6. **`v1.0.0`** (owner: tag, approval, publish). The checklist (`docs/RELEASE_CHECKLIST.md`) is cleared and its "Before tagging" items are checked, except CI on the commit to tag. The release notes are `docs/release-notes/v1.0.0.md`. Note that rc.1 contains UPD-1, so the one update from rc.1 can be rolled back for nothing; installing again works.
7. After 1.0: section 5.

### `v1.0.0` commands

The pattern is section 3. One PowerShell window, in an up-to-date checkout of `main`. Tag the tip of `main` once the pull request with the 1.0.0 release notes has merged; check that its CI and CodeQL runs are green (every job, Isolation included), and look at the Dependabot, code-scanning and secret-scanning pages once more.

```powershell
git switch main
```

```powershell
git pull --ff-only
```

```powershell
$sha = git rev-parse origin/main
```

```powershell
gh run list --commit $sha
```

Never move or reuse a tag: if the tag run fails after the push, fix the cause and release `1.0.1`.

```powershell
git tag -a v1.0.0 $sha -m "v1.0.0"
```

```powershell
git push origin v1.0.0
```

```powershell
$run = gh run list --workflow release.yml --branch v1.0.0 --limit 1 --json databaseId --jq '.[0].databaseId'
```

Approve the `manifest` job ("Review deployments", environment `release`):

```powershell
gh run view $run --web
```

```powershell
gh run watch $run --exit-status
```

The run creates a draft release (not a pre-release, since the tag has no `-`). Put the release notes on it:

```powershell
gh release edit v1.0.0 --notes-file docs/release-notes/v1.0.0.md
```

Download the draft into a new folder and check it. Every hash line must end in `True`:

```powershell
$d = "$env:USERPROFILE\Downloads\soireehost-1.0.0"
```

```powershell
gh release download v1.0.0 --dir $d
```

```powershell
Get-Content "$d\SHA256SUMS" | ForEach-Object { $h, $n = $_ -split '\s+', 2; "$n $((Get-FileHash (Join-Path $d $n)).Hash -eq $h)" }
```

```powershell
gh attestation verify "$d\soireehost.exe" --repo TheAlsaadi/SoireeHost --source-ref refs/tags/v1.0.0
```

In the VM restored to "clean": install the draft's `soireehost.exe` and check the install and uninstall items of the checklist. Then restore "clean" again, install rc.1 (its `soireehost.exe`, from `gh release download v1.0.0-rc.1 --pattern soireehost.exe` on the host, hash checked against its `SHA256SUMS`), set up a site and change a few settings, and take a snapshot "rc1-installed" with the VM powered off, ready for the update check.

Publish as the latest full release:

```powershell
gh release edit v1.0.0 --draft=false --prerelease=false --latest
```

```powershell
gh release view v1.0.0 --json isDraft,isPrerelease,url
```

```powershell
Invoke-WebRequest https://github.com/TheAlsaadi/SoireeHost/releases/latest/download/manifest.json -UseBasicParsing | Select-Object -ExpandProperty Content
```

The manifest must name version `1.0.0`. Then, **at once**, the S-64 check in the VM started from "rc1-installed": Settings > Updates > **Check now** finds 1.0.0 ("Update ready"); **Install update** raises one Windows prompt; 1.0.0 runs (Settings > About), the control panel reopens, and the site and the changed settings are still there. An install can find an update only at `releases/latest`, which ignores drafts, so this check cannot run before publishing. If setup rolls the update back once (UPD-1 in rc.1), install it again and note it. If it fails otherwise, stop it spreading:

```powershell
gh release edit v1.0.0 --prerelease
```

When it passes: S-64 becomes Pass in `docs/SECURITY_CHECKLIST.md`, and `docs/HISTORY.md` records the release, its run and the checks. Then delete this file (it is the status doc until 1.0.0) and move on to section 5.

## 5. After 1.0.0

ADR-0011 to ADR-0017 (`docs/adr/`) are all **Accepted** (owner, 28 Nov 2026), as designs. Build them in this order (`docs/PLAN.md`, Phase 7, "After 1.0"); each ships as an ordinary signed update:

| Order | Item | ADR | State |
| --- | --- | --- | --- |
| 1 | Doctor | 0012 | Built, in draft pull request 56 |
| 2 | MCP server | 0011 | Built, in draft pull request 58 |
| 3 | Tailscale Funnel | 0013 | **The next build**; see the upstream issue below |
| 4 | Notifications | 0014 | Design; toast spike passed 29 Nov 2026 (`build/spikes/toast/`); amendment to section 6 (shortcut and in-process click handler) accepted by the owner |
| 5 | Password-protected sites | 0015 | Design |
| 6 | Scheduled backups | 0016 | Design |
| 7 | App runner | 0017 | Design |

- **Doctor (56):** `code-review` at `high` and a security review done, CI green, and the screen approved by the owner on 29 Nov 2026 (the pull request's text, written before the approval, still lists it as awaiting). Left, from its description: installed-system tests (tag `e2e`) with the no-outbound capture, and the owner's VM check.
- **MCP server (58):** all seven slices built (stdio role, fourth pipe with allow-list, summary-only read tools, audited reduce tools, approval requests in the panel, the off-by-default switch, docs), `differential-review` done, CI green including isolation (run 46225014815). Left, from its description: the VM check that setup turns MCP off, and a test with a real AI app against an installed copy.
- **Merge order:** pull request 45 after the rc.1 tag; then 56, then 58, **only after `v1.0.0` is released**. Before that, change its base to `main`, bring it up to date and confirm CI. Never merge 56 into `after-rc1-integration`.
- **Funnel:** ADR-0013 needs an issue on `tailscale/tailscale` about where certificate keys are stored. Existing issue [#4597](https://github.com/tailscale/tailscale/issues/4597) covers it, so the draft is a comment for it: `docs/upstream/tailscale-cert-key-storage.md`. Tailscale issue drafted; the owner posts it. It is a public post: get the owner's go-ahead first.

General enhancement backlog: [docs/BACKLOG.md](BACKLOG.md), after 1.0.0.

## 6. Owner decisions on record

All decisions are in `docs/HISTORY.md`. The ones that bind the steps above:

- 21 Nov 2026: soak in the VM, long fuzz in CI, private vulnerability reports, `1.0.0-rc.1` as a pre-release, no paid audit, S-17 (Cloudflare Access) out of scope for 1.0.
- 28 Nov 2026: `v1.0.0-rc.1` is tagged on the tip of `main` at tag time, so it has the SE-03 fix, provided that is the only program change since the soaked `03f57bb` (section 3).
- 28 Nov 2026: rc.1 takes no other fix; SE-02, SE-04, SE-06, SE-08, SE-09, SE-13, SE-15, UPD-1 and the Low findings are fixed after the tag, before 1.0.0. The seven Medium findings and UPD-1 are known issues in the rc.1 notes.

## 7. How to work here

- **Standing go-ahead (owner, 20 Nov 2026):** merge on green, change repository settings and run workflows without asking. Hand back credentials, administrator steps on the owner's PC, releases and other irreversible or serious matters.
- **Ask before any administrator step on the owner's PC**, and never install the services there. Use CI runners or the VM.
- **Before every commit:** `gitleaks dir --redact . >/dev/null 2>&1 && git commit …` (chained with `&&`, never piped). CI scans the full history. Use `set -o pipefail` with pipes.
- **No AI attribution** in commits, pull requests or release notes. Nothing paid.
- `main` requires 8 checks and auto-merge is on, so `gh pr merge --auto --merge` waits for green CI. Before pushing to an open pull request, check it is not already merged.
- **Keep the PC light while the soak runs.**
- **How the old account worked:** one orchestrator session started fresh sessions with narrow briefs, at most 4 at once, and checked usage between batches. Each session's model fit its task: Haiku for mechanical or read-only work, Sonnet for well-scoped changes with tests, Opus for security, design, fuzz triage and release decisions. Keep each context small.
- **VM notes:** VirtualBox normally runs on Hyper-V on this PC: snapshot with the VM powered off; a restart in the VM can hang on a black screen, and a reset recovers it.
- The Workflow tool was not available; the fp-check skill's stop hook looped after use.
- Release prerequisites exist: update-signing key `229bc25eefe83c4a` (two offline backups with the owner), the `release` environment and its secret, the tag ruleset.
