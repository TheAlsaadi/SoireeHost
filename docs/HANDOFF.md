# Hand-over

Final hand-over from the old account, 29 Nov 2026. The Claude subscription that built SoiréeHost so far ends around 1 Dec 2026, and another Claude account continues. Read this after `CLAUDE.md`, then load the `soireehost-conventions` skill before changing code. Keep this file current until 1.0.0 is released, then delete it.

**The split (owner, 28 Nov 2026):** the old account does everything that does not need the soak result. The new account does the rest, in the order below: soak result, records, `v1.0.0-rc.1`, the held pull requests, sign-off, `v1.0.0`.

**Usage hand-over:** the old account stops at about 90% of its weekly limit, or on 30 Nov at the latest (71% used on 28 Nov at about 21:30 UTC; the week resets 3 Dec 06:00 UTC, after the plan ends).

## 1. Current state (1 Dec 2026)

- Phases 0 to 6 are done. Phase 7: stages 1 to 3 done, stage 4 passed (fuzzing and **the 72-hour soak**), and stage 5: `v1.0.0-rc.1` is **tagged on `976d470` and waits as a draft pre-release** (release run 46600542295). Next: the VM install and uninstall checks, publish, then section 4. `docs/HISTORY.md` has the record.
- **Merged:** everything up to pull request 55, including SE-03 (35), the five GOE test gaps (38), the rc.1 notes (37), the test fix 42, the hand-over and tag decision (46, 48, 50) and the post-1.0 designs (section 5).
- **Held until `v1.0.0-rc.1` is tagged.** All are drafts without auto-merge. Do not merge any of them before the tag:

  | Pull request | Branch | Content |
  | --- | --- | --- |
  | [45](https://github.com/TheAlsaadi/SoireeHost/pull/45) | `after-rc1-integration` | **40, 39, 41 and 44 merged together. Merge this one** (section 4). Those four were **closed as superseded by 45** on 29 Nov 2026 (owner); their branches are kept. |
  | 40 | `claude/winsec-medium-fixes-323c28` | SE-02, SE-04, SE-06, SE-08, SE-09 |
  | 39 | `claude/audit-medium-fixes-e66f53` | SE-13, SE-15 |
  | 41 | `claude/update-restart-race` | UPD-1 |
  | 44 | `claude/after-rc1-low-findings` | the Low findings and CR-4 to CR-7 |
  | [56](https://github.com/TheAlsaadi/SoireeHost/pull/56) | `claude/doctor-build` | Doctor, stacked on 45. **Held until `v1.0.0` is released**, not only the rc.1 tag (section 5). |
  | [58](https://github.com/TheAlsaadi/SoireeHost/pull/58) | `claude/clever-rubin-fc307a` | MCP server (ADR-0011), stacked on 56. **Held until `v1.0.0` is released**, and merged after 56 (section 5). |

- **CI:** the fuzz run 46010926821 on `03f57bb` passed (23 targets, 47 jobs, no crash). Pull requests 45 and 56 were green on 29 Nov; look again with `gh pr checks 45`.
- **Combining the four:** two places needed code changes, listed in pull request 45 and in the `docs/HISTORY.md` on its branch (`winsec.applyDescriptor` and `setup` `rollback`).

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

**State, 1 Dec 2026: tagged, draft verified, not published.** Done below: the commit check, the tag, the approval, the release notes on the draft, the hash and attestation checks (files in `%USERPROFILE%\Downloads\soireehost-rc1`). **Left:** in the VM restored to "clean", install the draft's `soireehost.exe` and check the two install and uninstall items of the checklist (owner); then publish with the last two commands of this section; then section 4 (pull request 45 is still unmerged). After publishing, update the Status section of `CLAUDE.md`.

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

1. **Preferred route: merge pull request 45** with a merge commit (not squash). 39, 40, 41 and 44 are closed as superseded, so nothing else needs merging; 39's branch has one extra empty commit (a CI trigger) that 45 does not need. If `main` has moved (the records pull request), merge `main` into the branch, keeping both sides in `docs/HISTORY.md`.

   ```powershell
   gh pr ready 45
   ```

   ```powershell
   gh pr checks 45 --watch
   ```

   ```powershell
   gh pr merge 45 --auto --merge
   ```

   **Fallback only, if 45 cannot be used:** reopen the four closed drafts and merge them one at a time, in the order 40, 39, 41, 44, resolving each conflict with `main` on its branch. The drafts do not hold the two code changes pull request 45 describes: make them when merging 44 (`winsec.applyDescriptor` conflicts; the `setup` `rollback` change merges without a conflict, so it is easy to miss). Copy them from `after-rc1-integration`. The fix for the S-41 audit-entry test race is already on 39.
2. Run the long fuzz workflow (`fuzz-long.yml`) from `main`: the merged fixes change code that fuzz targets read.
3. Ask the owner (record each answer in `docs/HISTORY.md`):
   - accept the *Audit anchor* section of ADR-0006 (Proposed; the DPAPI secrets store is implemented, alternatives are listed there);
   - confirm the Low findings pull request 44 accepts without a fix: SE7-4, SE7-5, S12V-1, S12V-4.
4. Settle the remaining Phase 7 items:
   - S-03, S-04, S-06, S-21, S-64 and S-73 read "Partial" in `docs/SECURITY_CHECKLIST.md`. S-73 needs the tag run; S-64 needs the update from rc.1 to 1.0.0.
   - Coverage below the 85% target (GOE-5): `internal/ipc` 80.1% (floor 80), `internal/secrets` 83.3% (floor 83) in `build/check-coverage.ps1`.
   - The user guide no longer says the change history "cannot be rewritten" and now points to the releases page. After pull request 45 merges SE-13, update the guide's change-history text and its known-issues section, and check the same claim in the app (`security.audit.what`, EN-1 in `docs/BACKLOG.md`).
   - Not covered by a unit test (needs installed services): the stop check of install and repair, and the whole setup rollback.
5. **The owner's sign-off on Phase 7**, recorded in `docs/HISTORY.md` and the Phase 7 checkboxes in `docs/PLAN.md`. Phase 7 is done only when every S-requirement links to a passing test or a recorded manual check, no high finding is open, and the owner signs off.
6. **`v1.0.0`**, once the candidate has run without problems (owner, 21 Nov 2026). Clear the ticks in `docs/RELEASE_CHECKLIST.md` and go through it again, with new release notes. The VM check now includes the update from rc.1: found, installed with one prompt, settings kept (S-64). Note that rc.1 contains UPD-1, so that one update can be rolled back for nothing; installing again works.
7. After 1.0: section 5.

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
