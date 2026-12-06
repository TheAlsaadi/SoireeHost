# Security review of the changes after the Phase 7 security pass

5 Dec 2026. A read-only differential review of every program-code change between pull request 32's merge commit (`03f57bb`, 27 Nov 2026, the Phase 7 security pass) and `ed3c5c4`, the commit tagged `v1.0.0`. About 15 pull requests changed program code in that range, and each was reviewed only on its own. This review looks at how they fit together. Nothing here changes code: the owner chooses what goes into 1.0.1.

## Scope and method

- **Diff:** `git diff 03f57bb ed3c5c4`, without docs. That is 101 files, +6277/-476 lines, most of it tests.
- **Pull requests:** 35 (SE-03), 38 (GOE test gaps), 39 to 41 through 45 (SE-02, SE-04, SE-06, SE-08, SE-09, the SE-13 audit anchor, SE-15, UPD-1), 44 (Low findings, CR-4 to CR-7), 62 (toast spike, `build/spikes/`), 69 (coverage floors), 70 (EN-4 first run), 71 and 73 (setup SF-1 to SF-3, EN-23), 72 and 76 (CI), 74 (cloudflared 2026.12.0), and the Dependabot action bumps.
- **Skills:** `differential-review`, with risk-first triage. `fp-check` was used on the three findings this review was least sure of (PR3-1, PR3-2 and PR3-3). All three are real defects: the code path was traced and re-read. Under fp-check's gates, though, all three are **false positives as security vulnerabilities**. No attacker can trigger them, and the harm is to robustness (a missing program file, a mixed install, a false audit alarm), not code execution, privilege or disclosure. They are kept here as Low robustness findings, not as vulnerabilities. The full fp-check record (Step 0, phases 1 to 5, the six gates) is kept with the session notes outside the repository (`fp-check-pr3.md`). `sharp-edges` was used on the APIs that changed shape: `keepStopped`, `retryRestore`, `requireStopped`, `winsec.OpenPlainFile`, `weakenings.addVarying` and `audit.Open`.
- **Earlier reviews read first:** the shared notes of the SE-13/SE-15 differential review (28 Nov), the winsec Medium-fix review (28 Nov) and the Phase 6 review (20 Nov). Their findings that were since fixed are listed under "Checked and fine". Nothing from them is repeated as new.
- **Evidence:** the code and its tests, git history, ADR-0006 and ADR-0010, and the CI run and annotations for `ed3c5c4` (run 47520642326).
- **Nothing was run on this PC.** Every finding comes from reading the code, with the reachability traced by hand.

### Risk triage

| Risk | Area |
| --- | --- |
| HIGH | `internal/setup/update_windows.go` (swap, `restoreFiles`, `rollback`, `recoverUpdate`, `keepStopped`, `moveProgramFile`); `internal/setup/setup_windows.go` (`Install`, `Repair`, `requireStopped`, `Uninstall`, `stopAndWait`); `internal/audit` and `internal/supervisor/auditanchor.go`; `internal/winsec` (`acl_windows.go`, `sdparse`, `plainfile_windows.go`, `authenticode_windows.go`) |
| MEDIUM | `internal/supervisor` (`control.go`, `protection.go`, `confirm.go`, `update.go`); the CI and release workflows; `build/check-coverage.ps1`; `internal/testutil/refusal.go`; the e2e quick-share sharing |
| LOW | The EN-4 frontend (`FirstRun.svelte`, `Settings.svelte`, `App.svelte`, `status.ts`); the SE-06 and SE-15 type changes; the cloudflared pin; the toast spike; tests |

## Summary

Nothing High or Medium was found, and no finding is an exploitable vulnerability. PR3-1 to PR3-4 are robustness defects in error paths, and PR3-5 is a process gap. The fixes fit together well where they meet. Four places need more care: a rollback that fails partway, the audit anchor across a version that predates it, the service manager's restart timer, and the release gate's view of skipped CI tests.

| ID | Severity | Where | Finding |
| --- | --- | --- | --- |
| PR3-1 | Low | `internal/setup/update_windows.go:411-431` | A restore that fails halfway deletes the new program and leaves no `soireehost.exe` |
| PR3-2 | Low | `internal/setup/update_windows.go:688-704`, `:751`; `setup_windows.go:156` | A retried rollback finished by the new binary skips the restored version's install steps but reports success |
| PR3-3 | Low | `internal/audit/audit.go:136`, `:331` | After a rollback to `v1.0.0-rc.1` and a second update, the audit log shows a lasting break |
| PR3-4 | Low | `internal/setup/update_windows.go:117-127`, `:685-704` | UPD-1 narrows the service manager's restart race but does not close it |
| PR3-5 | Low | `.github/workflows/release.yml:85` | The release gate accepts a CI run whose quick-share and S-42 tunnel tests skipped |
| PR3-6 | Info | `internal/audit/audit.go:218`; `internal/supervisor/control.go:647` | Each audit page view re-verifies the whole, never-rotated log while holding the lock that every change waits on |
| PR3-7 | Info | `internal/audit/audit.go:106` | `audit.Open` returns a usable log together with a non-nil error |
| PR3-8 | Info | `internal/supervisor/protection.go:41` | `addVarying` lets a caller bind a confirmation to any text |
| PR3-9 | Info | `internal/winsec/acl_windows.go:560`; conventions skill reference line 32 | `ForceSDDLUnlessLinked` still has no caller, and the conventions skill still points to it |

**Status, 5 Dec 2026:** the owner decided to fix PR3-1 to PR3-5 for 1.0.1; all five are fixed in pull request 81 (see each finding). PR3-6 to PR3-9 stay in the backlog.

## Findings

### PR3-1 (Low): a restore that fails halfway deletes the new program

**Status:** Fixed for 1.0.1 (pull request 81, 5 Dec 2026): a `.failed` file whose original name is empty is moved back instead of deleted, so the program that was there stays runnable and the error keeps the journal for Repair. Test: `TestRestoreFilesKeepsProgramWhenKeptCopyHeld`, which holds the kept copy between the two moves through a hook on the move.

**Where:** `restoreFiles`, `internal/setup/update_windows.go:411-431`.

**Problem:** for each program file, `restoreFiles` moves the current file to `.failed`, then moves `.previous` into its place. If the second move fails, the loop records the error and moves on. After the loop, every `.failed` file is deleted (or deleted at restart), whether or not its file was restored. When the program file is the one that failed, `soireehost.exe` no longer exists. The new program is deleted and the old one is still at `.previous`.

**Failure scenario:**

1. An update rolls back, for example because `confirmVersion` timed out.
2. `restoreFiles` checks the hash of `soireehost.exe.previous` and moves `soireehost.exe` to `.failed`.
3. Between those two steps, another program opens `soireehost.exe.previous` without delete sharing and holds it for longer than `programMoveWait` (20 s). An antivirus scan triggered by the hash read is the likely cause.
4. The move back fails. The loop then deletes `soireehost.exe.failed`.
5. `retryRestore` is true, so `rollback` tries `startSupervisor`, which fails because the service's binary is gone.

The result: the services, the sign-in tray entry and the Apps entry's Repair all point at a missing file. The panel's own advice, "run Repair", cannot work. Recovery needs a downloaded installer: `Install`, then `recoverUpdate`, then `restoreFiles` moves `.previous` back.

A damaged journal makes this more likely. That path sets `OldHash` to "", which skips the hash check, so a lock that is already held when the restore starts is enough.

The same sequence can delete `cloudflared.exe`. That one is recoverable through Repair, which unpacks cloudflared again.

**Tests:** `TestRetryRestore` holds `.previous` before the call, which fails at the hash check before anything is moved. No test holds it after the first move.

**Suggested fix:** in `restoreFiles`, when `.previous` cannot be moved back, move `.failed` back to the original name (best effort). Never delete a `.failed` file whose original name is empty. Test this with a hold placed between the two moves, through a hook in `moveProgramFile`.

### PR3-2 (Low): a retried rollback skips the restored version's install steps

**Status:** Fixed for 1.0.1 (pull request 81, 5 Dec 2026): the suggested fix, not the fallback. After a rollback another version finished, setup checks the restored program against the journal's `OldHash`, releases the setup lock and runs that program's own `setup repair`; when it cannot be checked or its repair fails, setup exits with code 1 and asks for Repair once more. The setup lock now keeps its goroutine on the thread that owns the mutex, so it can be released early. ADR-0010 records it. Tests: `TestFinishRestoredReportsPendingSteps`, and a subtest of `TestUpdateRollbackRestoresSystem` (CI isolation job) that finishes a rollback after 1.2.0's own setup with the 1.2.0 program.

**Where:** `rollback` at `internal/setup/update_windows.go:688-704`, `inProcess` at `:751`, and `Repair` at `internal/setup/setup_windows.go:156`.

**Problem:** CR-7 (pull request 44) keeps the journal at `rolling_back` when a restore can be retried, so that the next Repair tries again. The program that runs that Repair is whatever `soireehost.exe` is at that moment. That is usually the new version, because the first restore failed before moving it.

In that case, `recoverUpdate` computes `inProcess = selfHash == j.OldHash`, which is false. `rollback` then restores the files and the settings, deletes the journal and starts the old supervisor, but it never runs `installSteps` for the restored version. `Repair` returns `CodeRolledBack` with the message "run Repair again if anything is still wrong". The user has no way to tell whether anything is wrong.

**Failure scenario:**

1. The 1.0.1 update reaches `runNewRepair`. The new release's service settings, firewall rules, folder descriptors and Apps entry (`DisplayVersion` 1.0.1) are now applied.
2. `confirmVersion` fails, and the in-process restore fails on a held file. This is the retry case.
3. The user presses Repair. The program at `soireehost.exe` is still 1.0.1. It restores 1.0.0's files and starts 1.0.0, but the 1.0.1 install steps stay in place.
4. The Apps entry still says 1.0.1. A downloaded 1.0.0 installer is then refused with "a newer SoiréeHost (1.0.1) is already installed" (`decideInstall`).

Each release owning its own install steps is the rule in ADR-0010's decision table. This path breaks it quietly. With today's releases, whose install steps barely differ, the impact is small.

**Suggested fix:** after a rollback run by a program that is not the restored one, run the restored program's own `setup repair` as a child, as `runNewRepair` does for the new one. That program was just hash-checked against `OldHash`. If that is too much for 1.0.1, at least return `CodeFailed` with "run Repair once more" instead of `CodeRolledBack`.

### PR3-3 (Low): audit break after a rollback to rc.1 followed by a second update

**Status:** Fixed for 1.0.1 (pull request 81, 5 Dec 2026), as a code change after all (owner's decision to fix all five). The supervisor reads setup's update journal at start; when its `from` version is below 1.0.0, `audit.Open` accepts entries that follow the anchor's entry and chain from it, and anchors the log again with an `audit.anchored` entry (reason `older_version`). Truncation, deletion, a rehash, a changed entry and a removal before the anchor are still breaks with this on, and added entries are still caught at every start without such a journal. ADR-0006's *Audit anchor* section records the reasoning. A downgrade by uninstalling and installing rc.1 by hand writes no journal and is still reported once. Tests: `TestAuditAfterRollbackToOlderVersion`, `TestOlderVersionAppendsAccepted`, `TestOlderVersionKeepsDetection`. The VM-check note for 1.0.0 (step 1 of the suggested fix) still applies to 1.0.0 itself.

**Where:** `verifyReader` at `internal/audit/audit.go:331` and `Open` at `:136`, together with `restoreConfig`, which restores `config\` only.

**Problem:** since the anchor is saved before each write (`ad9748b`), any entry after the anchored entry is reported as added by someone else. `v1.0.0-rc.1` predates the anchor (`internal/supervisor/auditanchor.go` is not in the rc.1 tree). It appends to the same `audit.log` and never moves `secrets\audit_anchor.bin`, which a rollback does not touch.

**Failure scenario, on the owner's VM during the S-64 check:**

1. An rc.1 install updates to 1.0.0. The 1.0.0 supervisor starts once and anchors the log at entry N (`supervisor.start`, plus `audit.anchored` with reason `missing`).
2. `confirmVersion` fails and the update rolls back. rc.1 runs again and appends entries N+1 to M.
3. The update is applied again. 1.0.0's `Open` finds entry N matching the anchor, followed by entries, and reports "entry N+1 was added after the newest entry the supervisor wrote".
4. `Open` sets the head to `{M, hash(N)}`, so the next entry chains from N. That break stays in the file. `audit_ok` is false from then on, and nothing clears it.

Uninstalling 1.0.0 without "remove settings", then installing rc.1, then installing 1.0.0 does the same.

**Impact:** a false tamper report, never a hidden change. It affects only installs that ran a pre-anchor build after a 1.0.0 start. Every later version knows the anchor, so the only such build is rc.1, which is pre-release. A rollback from 1.0.1 to 1.0.0 is unaffected.

**Suggested fix:**

1. Add a note to the 1.0.0 VM check: if the update from rc.1 rolled back and was applied again, an audit break is expected and not a test failure.
2. No code change is needed for 1.0.1, because no pre-anchor build can follow it.
3. In the user guide's Security page text, say that a break can also come from a crash, a power loss or this case (see BACKLOG EN-29).

### PR3-4 (Low): UPD-1 narrows the restart race but does not close it

**Status:** Fixed for 1.0.1 (pull request 81, 5 Dec 2026): Microsoft documents that a queued recovery restart cannot be cancelled, only refused by a disabled service. Apply-update and rollback set the supervisor to disabled before stopping it, and every start setup makes sets it back to automatic (as do install and repair). `keepStopped` stays as the check for a start already under way. What remains: a power cut while the supervisor is held leaves it disabled until the next setup run, which sets it back. Test: a subtest of `TestUpdateRollbackRestoresSystem` (CI isolation job) tries a recovery-style start after the snapshot check and during the rollback and wants both refused.

**Where:** `ApplyUpdate` at `internal/setup/update_windows.go:117-127`, and `rollback` at `:685-704`.

**Problem:** `keepStopped` polls the services and stops them again. The service manager's recovery action (restart after 5, 30 or 60 s, set in `configureService`) can still start the supervisor right after a poll.

There are two windows where that matters:

- **Between the check at `:117` and the end of `snapshotConfig`.** A supervisor started there runs the old program. It may write a revision while the settings are being copied, for example a `config.restored` after a worker refuses its revision. The snapshot is then inconsistent, and a later rollback restores it with `prune` set.
- **In `rollback`, between `keepStopped` at `:685` and `restoreConfig`/`installSteps`.** A supervisor started there runs the restored program on settings that are being replaced underneath it.

Both windows are seconds long. They need a supervisor failure just before the update, which is the pattern of the 28 Nov CI flake.

**Suggested fix:** take the timer away instead of racing it. At `StepStopped`, clear the supervisor's failure actions, or set its start type to disabled. Put them back in `finishUpdate` and at the end of `rollback`. `recoverUpdate`, and any Repair (`configureService`), already rewrite them, so a crash in between heals at the next setup run. Keep `keepStopped` as the check.

### PR3-5 (Low, process): the release gate accepts a run with skipped quick-share tests

**Status:** Fixed for 1.0.1 (pull request 81, 5 Dec 2026): the tag gate reads the check-run annotations of each successful CI run on the tagged commit (`checks: read`) and accepts the commit only when one run has no "Quick share test skipped" or "First live site NOT MEASURED" annotation (`build/releasegate`). Pull request CI keeps the skip. Tests: `TestSkippedTestsRefused`, `TestMarkersMatchCI`, `TestReleaseGateChecksSkips`.

**Where:** `.github/workflows/release.yml:85`, together with pull request 76's skip (`internal/e2e/quickshare_test.go`, `skipRefused`).

**Problem:** when Cloudflare refuses quick tunnels (429 or 503), `TestQuickShareOverInternet`, the tunnel half of `TestOutboundTraffic` (S-42) and the timed first-site check skip with a GitHub warning. The job still succeeds. The tag gate asks only for a CI run on the commit with `status=success`, so a release could be cut from a run in which the S-42 tunnel capture never ran. `docs/RELEASE_CHECKLIST.md` line 19 names that capture as part of a green run.

**The skip itself is sound:**

- The matcher (`testutil.QuickTunnelRefusal`) accepts only cloudflared's own provisioning line, for this test's share.
- Every other cause still fails the test.
- `TestTamperedCloudflaredRefused` (S-65) does not skip on a refusal.

**For v1.0.0 this held.** Run 47520642326 on `ed3c5c4` has no skip warnings, and its first-site notice reads 56 s.

**Suggested fix:** in the gate step, refuse a run whose isolation job carries a "Quick share test skipped" or "First live site NOT MEASURED" annotation (read through the check-runs annotations API with the job's token), or require the owner to re-run it. Alternatively, add a tick to `RELEASE_CHECKLIST.md`: "the CI run has no skip warnings". EN-26 (CI through a named tunnel) would remove the cause.

### PR3-6 (Info): audit verification cost grows with the log and blocks changes

**Where:** `Log.Verify` at `internal/audit/audit.go:218`, and `auditList` at `internal/supervisor/control.go:647`.

**Problem:** since SE-13, `audit.list` calls `s.audit.Verify()`, which holds `l.mu` while it re-reads and re-hashes the whole file. The earlier code used the lock-free `audit.Verify(path)`. Every config change appends under the same lock, and the log is never rotated.

With a log of many megabytes, each page the panel shows delays every pending change by the time a full verification takes. The only caller is a control user, so this is a slowdown they cause for themselves, not an attack.

**Suggested fix:** keep the last verified offset and head in memory, verify only what follows, or cache the report until the next append. See BACKLOG EN-30.

### PR3-7 (Info, sharp edge): `audit.Open` returns a usable log with an error

**Where:** `internal/audit/audit.go:106`.

**Problem:** `Open` returns `(l, rep, ErrBroken)` with a working `l`. Go callers usually discard values when the error is non-nil. A future caller that writes `if err != nil { return err }` stops the supervisor on any damage to the log, which is the denial of service SE-13 set out to avoid. A caller that ignores `rep` hides the break.

The one caller, `supervisor.New`, handles both correctly. No test would catch a new caller that gets it wrong (`TestOpenReportsBrokenChain` checks `Open` itself).

**Suggested fix:** return `(l, rep, nil)` and let callers read `rep.OK()`, or keep the current shape but name the rule in the doc comment of `ErrBroken`. It is already in the comment of `Open`, so this is low priority.

### PR3-8 (Info, sharp edge): `addVarying` binds a confirmation to any text the caller passes

**Where:** `internal/supervisor/protection.go:41`, used once at `:215` (CR-5).

**Problem:** the confirmation token is bound to the call's parameters plus `bound`. A caller that passes a generic `bound` for a weakening whose substance changes lets one confirmation stand for a different weakening on the same parameters.

Today's only use is the incomplete exposure scan, where the parameters fix the folder, and that looseness is deliberate (CR-5). `addSite` prefixes the site to `bound` too, so the rollback case is also correct.

**Suggested fix:** none needed now. If a second caller appears, make `bound` a closed set (constants beside the tags), or add a test that each `bound` names its tag.

### PR3-9 (Info): `ForceSDDLUnlessLinked` is still dead code, and the conventions skill points to it

**Where:** `internal/winsec/acl_windows.go:560`; `.claude/skills/soireehost-conventions/references/windows-security.md:32`.

**Problem:** the winsec review of 28 Nov reported this (its Low 5), and it is still open:

- `takeBack` walks the tree with `WalkTree` and calls `SetKernelObjectSecurity` on each handle.
- The skill's reference still tells new code to use `ForceSDDLUnlessLinked` per entry.
- The exported function has no production caller.

A session following the skill would use the path-based function instead of the handle walk.

**Suggested fix:** point the reference to the `takeBack` pattern, and remove the function or make it unexported.

## Checked and fine

**Setup, install, repair and update**

- **UPD-1 (`keepStopped`, `servicesRunning`).** `running()` answers yes when the service manager cannot be asked, so the code fails toward stopping. It gives up after three rounds, and each caller then aborts (before the swap) or rolls back (after it). Its limit is PR3-4.
- **SF-1 (`requireStopped`).**
  - `restore` restarts the supervisor only if a service was running before.
  - A first install starts nothing.
  - A failed upgrade through `Install` is left stopped, with a message, rather than starting a mixed install.
  - Repair restores, because it rewrites its own files.
  - When the child repair of an update fails, `wasRunning` is false (the parent had stopped everything), so it starts nothing, and the parent rolls back.
- **SF-2.** A service that exists but cannot be opened counts as not stopped, in `stopServices`, `servicesRunning` and `Uninstall`. `stopAndWait` sends the stop again once a starting service is running.
- **SF-3 (`moveProgramFile`).** It retries only on sharing violation and access denied, for 20 s, and names both files in its error. Renaming the running setup image (`.previous`) is allowed, because the loader opens images with delete sharing. Its interaction with `restoreFiles` is PR3-1.
- **CR-7 (`retryRestore`).** Retrying is the default; only a hash mismatch is final. A new error type therefore keeps the journal, which is the safe choice. Its interaction with `inProcess` is PR3-2.
- **`recoverUpdate` and `Decide`.** Every step before the swap cleans up, and every step after it rolls back. `Finished` with the new hash installed is confirmed first. A damaged journal with `.previous` present rolls back.
- **Test hooks.**
  - `testKillAt` and `testRestartAt` exist only under `setuptesthooks`.
  - `guard_hooks.go` breaks a `production` build that has them.
  - `runNewRepair` strips `SOIREEHOST_TEST_*` from the child's environment.
  - Release builds use `build.ps1` without `-Dev`, which adds `production`.
  - No non-test file imports `internal/testutil`.
  - `require_dev.go` is `!production`.
- **Elevated context.** Nothing new runs as SYSTEM. Setup runs as the elevated administrator, and its child repair runs as the same administrator. `takeBack` now parses its descriptor through `sdparse`, and `WriteFileSDDL` does too (the earlier winsec Low 3 is fixed).
- **`openSelf`.** A link in the installer's path now gets its own message (the earlier winsec Low 2 is fixed). The volume-root DELETE case is handled at `acl_windows.go:130` (the earlier Low 1 is fixed).

**Audit anchor (SE-13, SE-15)**

- The anchor is saved before the write, so the tail forgery of the 28 Nov review (its Medium 1) is now detected. The ADR-0006 table matches the code, including the crash case.
- `Open` no longer fails on a missing anchor, an anchor save failure, an `audit.anchored` failure or an unreadable file. Each of these is a reported break (the earlier Low 5 is fixed).
- A failed `secret.replace` records `secret.replace.failed` (the earlier Low 6 is fixed).
- **S-32 still fails closed.** `change`, `rollback` and `secretSet` treat any `Append` error, including a refused anchor save, as not audited.
- No control method can read or write `audit_anchor`: `secretSet` accepts only the tunnel token.
- `WriteAtomic` uses unique temporary names, so the anchor and the token never collide in `secrets\`.
- **Accepted design:** an unreadable anchor is overwritten when the log is re-anchored (the earlier Low 2). ADR-0006 records this.

**Supervisor**

- **CR-4.** Every weakening found by the rollback exposure scan names its site.
- **CR-5.** An incomplete scan binds to fixed text; a complete one binds to its file list.
- **CR-6.** The "at least" count appears only when the report was capped.
- **SE7-3 (`scanRequestFor`).** The check made before a site is switched on is compared against the whole scan request, inside the change.
- **SE7-6.** Negative update times become the defaults.
- **SE-06 role types and SE-15 typed actor and action.** These are refactors with no change in behaviour. The action strings are unchanged, so old entries and store reasons still match.
- **IPC and named pipes.** Only tests changed in `internal/ipc` (`edges_test.go`, `fuzz_test.go`, `robustness_test.go`). The pipe descriptors changed only in their parameter types (`ControlPipeSDDL`, `PipeNameFolderSDDL`, `WorkerPipeSDDL`); the SDDL text they produce is unchanged.
- **EN-4 (S-06).**
  - The hostnames typed at first run are normalised in the panel (`parseHostnames`) and sent through `putSite` with `withConfirmation`. The supervisor validates them with `config.ValidateHostname`, the duplicate checks and the per-site uniqueness check, the same path as the site form.
  - The panel decides nothing about security, and the first-run screen holds no secret.
  - Settings opened from first run is the ordinary Settings screen, so the tunnel token goes through the existing `secret.set`.
- **`winsec.OpenPlainFile`** (S12V-2, used by `accesslog` and `fwevent`). It refuses links, folders, devices and hard links through the open handle. The parent folders are not checked, but the worker cannot replace the log folder, because that needs DELETE on it or DELETE_CHILD on `logs\`.
- **Authenticode `finalPath`.** It reads the signer from the file the handle holds. The staged program is opened without write or delete sharing.
- **`StartConfined`** now refuses a relative path.

**Supply chain and CI**

- **cloudflared 2026.12.0.** The lock file and `pin.go` carry the same SHA-256 (`d0e5…bcba`). The Dependabot action bumps are pinned by commit.
- **Coverage floors.**
  - A package missing from the profile fails the check.
  - The floors only go up.
  - The profile comes from the `-race` run, so a failing test fails earlier.
- **CI lint, vet and scan coverage.** The new `go vet`, `staticcheck`, `gosec` and `govulncheck` passes with `production` and with `e2e` now cover the release build's files and the e2e tests' own files, which were not checked before.
- **e2e and admin tests.**
  - The new e2e and admin tests (`setupstop_test.go`, `sysstate_test.go`, `update_undo_test.go`, `admin_windows_test.go`) build only with `e2e`, and run only under `SOIREEHOST_E2E` and `SOIREEHOST_SETUP_E2E` on the CI runner.
  - Each CI step fails when its named tests do not report PASS, so an accidental skip cannot pass silently.
  - The exception is the deliberate refusal skip in PR3-5.
- **Toast spike.** `build/spikes/toast` is a separate `main` package that is not linked into `soireehost.exe`, and it added nothing to `go.mod`.

## Not verified

- Nothing was run. In particular, the PR3-1 hold-between-moves case, the PR3-4 race and the PR3-3 rollback sequence were traced by reading only. A CI test with a hook in `moveProgramFile` would prove or refute PR3-1. The VM check proves or refutes PR3-3.
- **Installed-service behaviour.** The restricted service token reading parent folders (SE-09), DPAPI across a reinstall for `audit_anchor`, and the service manager's real recovery timing all rest on the CI isolation job and the owner's VM. Neither was observed here.
- **The frontend.** It was reviewed for the EN-4 data flow only. Visual and accessibility changes were not re-checked.
- **cloudflared 2026.12.0's own changes** were not reviewed beyond the pin and the CI run.
- **Draft pull requests 56 (Doctor) and 58 (MCP)** are out of scope; neither is in `ed3c5c4`.

## Recommendation for 1.0.1

- **Include:**
  - **PR3-1,** the restore that deletes the program, with its test. It is small and local, and its failure is the worst outcome on this list: no program at all.
  - **PR3-2,** at least the honest result code: `CodeFailed` with "run Repair once more" instead of `CodeRolledBack`. Running the restored program's own repair is better if there is time.
  - **PR3-5,** as a checklist tick now, and as a gate check in 1.0.1's workflow.
- **Include if time allows:** PR3-4 (clear the recovery actions during an update) and PR3-9 (the skill reference).
- **Leave for later:** PR3-6 to PR3-8, through the backlog.
- **Not a code change:** PR3-3 is a note for the current VM check.
