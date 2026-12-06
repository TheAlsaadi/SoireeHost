# Test plan

Turns plan section 10 into concrete tests per layer and phase. Rule: every security requirement is proven by a test that tries to break it. `docs/SECURITY_CHECKLIST.md` maps each S-ID to its test and latest result.

## Where tests run

| Environment | What runs there | Why |
| --- | --- | --- |
| Every commit, CI (`windows-2025`) | Go unit and table tests with `-race`, frontend tests, lint, static analysis, `govulncheck`, `npm audit`, secret scan, CodeQL, binary flag check, path traversal suite | Fast; no admin rights needed |
| Nightly, CI | Every Go fuzz target for 10 minutes (`build/fuzz.ps1`), dependency scans again | Catches what new advisories and longer fuzzing find |
| CI with admin (from Phase 2) | Service install, ACLs, pipe ACL, job objects, uninstall. GitHub-hosted runners have admin rights and are thrown away after each job | Keeps admin-level tests off the owner's PC (machine rule) |
| Windows 11 VM (from Phase 2) | Second local user, reboot survival, full install-to-live-site, traffic capture, port scan from a second machine | Needs a real Windows 11 desktop and a second machine |
| Before release | 8-hour fuzz per target, 72-hour soak, canary-token sweep, manual checks | Plan section 10 |

**VM note:** this PC runs Windows 11 Home, which has no Hyper-V or Windows Sandbox. The free route is VirtualBox (base package, GPLv2; skip the Extension Pack, whose licence is not free for every use) with Microsoft's free Windows 11 Enterprise evaluation image (90 days, renewable by reinstalling). Installing VirtualBox needs admin rights, so it waits for the owner's go-ahead before Phase 2.

## Layers

### Unit and table tests (Go, Vitest)

Every package. Pure functions get table tests with hostile inputs as well as normal ones: config validation, path rules, hostname rules, header filtering, log redaction, version parsing, manifest verification. Coverage target: 85% of statements in `internal/config`, `internal/sitecheck`, `internal/secrets`, `internal/update`, `internal/ipc`, `internal/audit`; no fixed target elsewhere. CI checks it on the race run's profile (`build/check-coverage.ps1`, which holds the floors; the gaps are in `docs/HANDOFF.md`).

### Fuzzing (Go native)

One target per parser or validator that sees outside data:

| Target | Package | From phase |
| --- | --- | --- |
| Version string | `internal/version` | 0 (exists: `FuzzValid`) |
| Config JSON decode and validate | `internal/config` | 1 |
| Static root and request path rules | `internal/sitecheck` | 1 |
| Hostname validation | `internal/config` | 1 |
| Control-API message decoding | `internal/ipc` | 2 |
| Update manifest parse and verify | `internal/update` | 6 |

Each fuzz finding becomes a seed in `testdata/fuzz/` and a regression test.

### Integration (in-process)

The web worker started in-process on a random loopback port with a test config, driven by `net/http` clients:

- **Path traversal suite** (Phase 1, every commit). Each must return 400 or 404 and never file content: `/../win.ini`, `/..%2fwin.ini`, `/..%5cwin.ini`, `/%252e%252e/`, `/SECRET~1.TXT`, `/index.html::$DATA`, `/index.html.`, `/index.html%20`, `/CON`, `/nul.txt`, `/COM1`, `/.git/config`, `/.ENV`, `/.Env`, `/key.PEM`, a junction pointing outside the root, a symlink pointing outside the root.
- **Headers and limits** (Phase 1): default security headers present, no `Server` header, body over 10 MB refused, rate limit returns 429 after 300 requests a minute from one `CF-Connecting-IP`, spoofed `X-Forwarded-For` ignored.
- **Host check** (Phase 1, Phase 3): unknown `Host` gets 404; quick share port answers only its assigned hostname.
- **Firewall** (Phase 4, ADR-0008): fixed attack set (SQL injection, XSS, traversal, LFI, command injection, PHP wrappers, Log4Shell, scanner user agents) gets 403 and a firewall log entry; fixed normal set (static site browsing, a typical JSON API including PUT, PATCH and DELETE, form posts, a 512 KB and a 15 MB file upload) passes at paranoia level 1. The sets live in `internal/waf/waf_test.go` (`attackSet`, `normalSet`) and run against the real rules, through Caddy (`worker` `TestFirewallInChain`) and on the installed services (`e2e` `TestFirewallOnInstalledSystem`).
- **Log redaction** (Phase 1): requests carrying `Authorization`, `Cookie`, `?token=`, `?password=` produce log lines without those values.

### Isolation (CI with admin, then VM)

From Phase 2. Each attempt must fail:

- Web worker test build starts `cmd.exe`.
- Web worker reads `%ProgramData%\SoireeHost\secrets\`.
- Web worker writes outside its log folder.
- An ordinary user opens the control pipe, `\\.\pipe\soireehost-control-<random>`, or reads its pipe-name file (CI runner, second user: `TestSecondUserLockedOut`).
- An ordinary user starts or stops a worker service.
- Config or secrets folder made writable by Users: supervisor refuses to start.
- Supervisor killed: both workers exit within 5 seconds.

### UI (Vitest, then manual)

- Lint rules for S-34 are themselves tested (`frontend/src/lint-rules.test.ts`, exists).
- Phase 5: component tests render hostile strings (`<script>`, `<img onerror>`, RTL override characters, 10 KB lines) from paths, hostnames, user agents and site names, and assert they appear as text.
- Phase 5: accessibility review at WCAG 2.1 AA, full keyboard pass, Windows high-contrast and 200% text size, manually and with the `design:accessibility-review` skill.

### Exposure (from Phase 3)

- The socket table of every SoiréeHost process and every cloudflared: only TCP listeners on `127.0.0.1` or `::1` (`internal/e2e` `TestQuickShareOverInternet`, while a real quick share runs).
- Port scan of the PC from a second machine on the LAN: no open port belonging to SoiréeHost. Until a second machine is available, CI scans every TCP port on the runner's own non-loopback addresses instead (owner decision, 14 Nov 2026); the second-machine scan stays open for a release check.
- Traffic capture (Phase 6): only Cloudflare tunnel endpoints and the GitHub update URL.

### Updates (Phase 6)

Tampered binary, manifest signed with a wrong key, truncated download, older version, same version, signature missing, interrupted install (kill during swap), supervisor fails to start after swap (rollback).

### Secrets (each release)

Plant canary tokens as the tunnel token and in site config, run the app through a session, then search logs, config, backups, crash dumps and process command lines (`Get-CimInstance Win32_Process`).

### Soak (before release)

72 hours serving a static site and a proxied app under steady load, with tunnel drops and service restarts injected every few hours. Pass: no crash, memory and handle counts flat after warm-up, every request served or cleanly failed.

Last run: passed, ended 1 Dec 2026, on `03f57bb`, with one static site through quick share (`TestSoak`; figures in `docs/HISTORY.md`).

## Phase 3 plan (tunnel, ADR-0007)

| Area | Type | What |
| --- | --- | --- |
| Config: tunnel block, quick shares, own ports (S-10, R-06) | Unit, fuzz | Ports SoiréeHost owns never repeat and are never a loopback proxy target; at most four shares; old configs get defaults (`TestSiteValidation`, `TestTooManyQuickShares`, `TestOldConfigGetsTunnelDefaults`, `FuzzDecode`) |
| Tunnel token format (S-50) | Unit, fuzz | Only cloudflared's token format; API keys, API tokens and other text refused without echo (`TestTunnelTokenFormat`, `FuzzTunnelToken`) |
| Worker messages per role (SE-21) | Unit, fuzz | Each pipe accepts only its role's payloads; tunnel plans and reports validated against closed sets (`TestWorkerMsgValidate`, `TestDecodeIsRoleAware`, `FuzzDecodeWorkerMsg`) |
| cloudflared output (R-21, S-06) | Unit, fuzz | Recorded 2026.11.0 lines: quick share hostname only from the first table row before any connection, connection counts, dashboard ingress check, token scrubbing (`TestQuickShareHostnameFromOutput`, `TestScrubber`, `TestIngressCheck`, `FuzzOutput`) |
| Launcher (S-21, S-23, S-01) | Integration, in-process | The test binary plays cloudflared: quick share, token in the environment only, scrubbed log, tampered or missing binary refused, restart after exit, a UDP socket stops it, offline stops everything (`tunnel` launcher tests); `winsec` `TestStartConfinedChild` |
| Quick share host gate (S-06) | Integration, real Caddy | A share's port answers 404 until the hostname is known, then serves only it (`TestQuickShareHostGate`) |
| Supervisor (GO-6, R-21, S-32) | Integration, real pipes | Token handed over before `secret.set` returns; concurrent first sets serialised; launcher text never echoed; quick share flow end to end; offline switch; Repair in status (`supervisor` tunnel tests) |
| Setup (S-02) | Unit, then e2e | netsh command lines block inbound only; rules present after install, none allowing inbound, gone after uninstall |
| Installed system (CI only) | e2e | Real cloudflared: quick share fetched over the internet, socket table and port scan, canary token in process list and logs, tampered binary refused and recovered, firewall rules (`internal/e2e/tunnel_test.go`) |
| Phone over mobile data | Manual, owner | A hand-started CI run (`phone_minutes` input) prints a quick share link as a notice and keeps it up; the owner opens it on a phone |
| Tunnel token with a real hostname | Manual | Passed 5 Dec 2026 (owner, `v1.0.0-rc.1`, a domain the owner registered): site over HTTPS from a phone, unlisted hostname 404, online with its address, stopped after Stop serving, only loopback listeners |

## Phase 4 plan (protection, ADR-0008)

| Area | Kind | Tests |
| --- | --- | --- |
| Firewall rules (S-14) | Unit, real CRS | `waf`: attack and normal sets in Block mode, Detect only, every paranoia level, size limits (16 MB, 128 KB of text), multipart text count, body budget and inspection slots, the Windows path fix, the vendored rule set |
| Firewall in the chain | Integration, real Caddy | `worker` `TestFirewallInChain`, `TestFirewallModes`; events read back with the supervisor's reader |
| Event log (S-18, S-31) | Unit, fuzz | `fwevent` clean/validate/parse/read tables, `FuzzParseLine`, `FuzzClean`; `waf` `TestEventsHoldNoSecrets`; `redact` `FuzzURI` |
| Weakening and exposure (S-32) | Integration, real pipes | `supervisor` `TestFirewallWeakeningNeedsConfirmation`, `TestExposureCheckBeforeLive`, `TestExposureCheckFailsClosed`, `TestFirewallEventsMethod`; `sitecheck` exposure scan tables |
| Guard (R-13, R-19, SE-26) | Unit, fuzz | `worker` `TestGuardRefusesTargets`, `TestStripForwardedTable`, `FuzzStripForwarded` |
| Memory (S-21) | Integration, then e2e | `worker` `TestFirewallMemory`, `TestRefusalBeforeBodyIsAnswered` (a refused upload gets its answer, not a reset); `e2e` `TestFirewallOnInstalledSystem` (installed worker's peak committed memory) |

Every Go command needs the `no_fs_access` tag; CI sets it in `GOFLAGS`.

## Phase 6 plan (setup and updates, ADR-0004, ADR-0010)

| Area | Type | What |
| --- | --- | --- |
| Signed manifest (S-60, S-62) | Unit, fuzz | Signature before decoding, strict JSON (no unknown, duplicate or case-folded keys), canonical base64, key id bound to its key, empty key list refuses, version precedence with pre-releases (`update` `TestVerifyAccepts`, `TestVerifyRefusesForgeries`, `TestVerifyRefusesTruncated`, `TestVerifyVersions`, `TestVerifyRefusesPayloads`, `TestCheckFile`, `TestParseKeys`, `TestEmbeddedKeys`; `version` `TestCompareOrder`; `FuzzVerify`, `FuzzDecodePayload`, `FuzzParseKeys`, `FuzzCompare`) |
| Update check and staging (S-42, S-63) | Integration, local TLS server | Verified download only; redirects only to the three GitHub hosts over HTTPS; an older manifest never replaces a newer one; a failed check keeps a staged update; restore after restart (`supervisor` `TestUpdateStagesVerifiedFile`, `TestUpdateRefusesForgedManifest`, `TestUpdateRefusesBadDownload`, `TestUpdateRefusesOlderVersions`, `TestUpdateStagedSurvivesFailedCheck`, `TestUpdateStaysOnGitHub`, `TestUpdateRestore`, `TestUpdateSetCheckNeedsConfirmation`) |
| Setup decisions (ADR-0010) | Unit, fuzz | Arguments, exit codes, install decision, Apps entry, journal and recovery, rollback result, S-61 rule, event log entries (`setup` `TestParseArgs`, `TestExitCodes`, `TestDecideInstall`, `TestAppsEntry`, `TestDecide`, `TestRollbackResult`, `TestSignatureAllows`, `TestEventFor`, `FuzzDecodeJournal`) |
| Elevated file handling | Unit | Upgrade over a running program, self-removal while running, settings snapshot and restore through handles that never follow links (`setup` `TestReplaceProgramWhileRunning`, `TestRemoveProgramFolderWhileRunning`, `TestStoreSnapshotAndRestore`, `TestStoreRestoreRefusesJunction`; `winsec` `TestDirNeverFollowsLinks`, `TestFileSignature`) |
| Control panel setup windows | Unit | Window mode, closed action set, relaunch after an update (`gui` `TestSetupState`, `TestSetupActions`, `TestSetupRun`, `TestWaitForPredecessor`, `TestRelaunchStopsOldPanelFirst`, `TestStopWindowOwner`, `TestPanelWindowNames`, `TestImageIsSoireeHost`; `frontend/src/screens/SetupWindow.test.ts`) |
| Upgrade over an open control panel (EN-34) | Manual | The installed-system job has no signed-in desktop and no WebView2, so it cannot show a panel. On a PC or VM with the previous version installed and its panel open in the tray, open the new copy, choose Upgrade, and check that the open panel closes and the new one opens showing the new version. Listed in `docs/RELEASE_CHECKLIST.md` for 1.0.2 |
| Installed system (CI isolation) | E2E | Timed first site under 5 minutes; Apps entry; event log; updates good, tampered, wrong key, truncated, equal, older, failing to start, killed at the swap; signed updates; S-42 traffic capture; uninstall from the installed program with self-removal (`e2e` `TestFirstSiteWithinFiveMinutes`, `TestAppsEntry`, `TestSetupEventLog`, `TestSetupRefusesOtherCopiesAndArguments`, `TestApplyUpdate`, `TestSignedUpdates`, `TestOutboundTraffic`) |
| Release and watcher tools | Unit, workflow | Manifest signing refuses test-key builds; key generation refuses paths in the repository; SBOM; watcher hash agreement (`signmanifest` `TestSignVerifies`, `TestSignRefuses`; `updatekey` `TestGenAndCheck`, `TestGenRefusesInsideRepository`; `sbom` `TestSBOMOfTestBinary`; `upstream` `TestNotesHashAndAgree`, `TestEditsOnRepositoryFiles`); release dry run on every pull request that touches the release path |
| Owner's VM check | Manual | Windows 11 evaluation in VirtualBox: install, Windows prompts, Apps entry, Resource Monitor capture, uninstall. Done 20 Nov 2026 (pull request 25): all pass; the update by clicking needs a previous signed release and is on `docs/RELEASE_CHECKLIST.md` |

## Current coverage (16 Nov 2026, end of Phase 5)

| Area | Tests |
| --- | --- |
| Role dispatch | `cmd/soireehost/main_test.go`: valid roles, unknown roles, unbuilt roles exit 2 |
| Version | `internal/version`: table tests, malformed link-time value, `FuzzValid` |
| UI version binding | `internal/gui/gui_test.go` |
| Version label in UI | `frontend/src/lib/version.test.ts`, including HTML payloads |
| S-34 lint rules | `frontend/src/lint-rules.test.ts` |
| S-24 binary flags (ASLR, DEP, high-entropy VA) | `build/pecheck` in CI; unit tests in `build/pecheck/main_test.go` |
| Records (every S-ID maps to a test) | `build/docscheck` `TestDocumentedTestsExist`: every Go test, fuzz target and frontend test file named in this file, `SECURITY_CHECKLIST.md`, `PLAN.md` or an ADR exists |
| Config schema and validation (S-01, S-03, S-06, S-10) | `internal/config`: table tests with hostile values, strict decoding, fuzz targets `FuzzDecode`, `FuzzHostname`, `FuzzTarget`, `FuzzRootSyntax`. Coverage 94.8% |
| Path rules and static roots (S-11, S-12, S-13) | `internal/sitecheck`: path tables, `FuzzCheckStatic`, `FuzzCheckProxy`, root checks against fake and real system folders, junctions. Coverage 85.2% |
| Web worker (S-01, S-04, S-05, S-06, S-12, S-15, S-16, S-18) | `internal/worker`: in-process worker on a random loopback port with a static site, a proxy site and a listing site, driven by raw TCP requests (path traversal suite, headers, limits, forwarding, host check, log redaction, listener self-check); unit tests for the limiter, filters, file system and config builder. Coverage 86.0% |
| Worker role CLI | `cmd/soireehost/main_test.go`: `worker` needs `-config` in development builds; release builds refuse the role until Phase 2 |
| Windows security helpers (S-20 to S-24, S-30) | `internal/winsec`: service SIDs against Windows' own, descriptor parsing, the S-22 writer check, confinement in a re-run copy of the test binary (no `cmd.exe`, one privilege, System32-only DLLs) |
| Stores (S-36, S-40, S-41) | `internal/audit` (chain and tamper cases), `internal/secrets` (DPAPI round trip, nothing in clear on disk, tampered blob refused), `internal/config` store (history, rollback, damaged file) |
| Control API and pipes (S-30, S-31, S-35) | `internal/ipc`: strict decoding tables, `FuzzDecodeRequest`, `FuzzDecodeWorkerMsg`, real pipes for caller identity, owner check against squatting, exclusive creation |
| Supervisor (S-22, S-32, S-40, S-41) | `internal/supervisor`: the real supervisor in-process with real pipes and real Caddy (web worker) and a stand-in tunnel worker: control flow, blocked folders, confirmation, rollback of a refused config, token canary, worker restart, workers ending with the supervisor, folder refusal |
| Installed system (CI admin runner only) | `internal/e2e` (build tag `e2e`), run by the `isolation` CI job between `setup install` and `setup uninstall --purge`: service configuration, serving through the installed services, a second local user locked out, workers in job objects, token canary in files and command lines, killing and stopping the supervisor ends both workers, ACL drift refused, and nothing left after uninstall |
| Control panel (S-33, S-34, S-35) | `internal/gui` (CSP and nosniff on every asset response, closed links, write-only tunnel token, typed errors), `frontend` (`Activity.test.ts` acceptance check, `source-rules.test.ts`, `lint-rules.test.ts`, `lib.test.ts`), `scripts/check-bundle.mjs` on every build, and `e2e` `TestControlPanelOpensNoPort` on the isolation job |

Gap: that the window opens and shows the version is still checked by hand; that it owns no TCP or UDP endpoint is automated since Phase 5 (`TestControlPanelOpensNoPort`). The accessibility pass on the built app (contrast theme, text size, keyboard) was done by the owner on 16 Nov 2026, with a scripted keyboard and accessibility-tree pass on the development fake; no person has yet run a screen reader over it.

Two kinds of test run only on CI runners, which have admin rights and no desktop:

- `TestSelfCheckStopsPublicListener` binds `0.0.0.0`, which on a desktop makes Windows Firewall ask to allow the test binary (machine rule). It skips unless `CI` is set.
- The symbolic-link cases in `TestPathTraversalSuite` (`/link.txt`, `/rellink.txt`) need Developer Mode or admin to create the links. Without them the test logs that the links were not created; the junction cases run everywhere.

Test fixtures that must be publishable live in `testsite-*` folders created in the package directory (`testutil.SiteDir`), because `t.TempDir()` is under `AppData`, which S-11 refuses.
