# SoiréeHost history

What was built, when, and through which pull request, with the CI runs that proved it and the owner's decisions along the way. Moved here from the Status section of `CLAUDE.md` on 16 Nov 2026 (QR-31); `CLAUDE.md` now keeps only the current status. Add a section for each phase as it completes.

Pull request numbers refer to `github.com/TheAlsaadi/SoireeHost`. "Isolation" is the CI job that installs the services on the runner.

## Phase 0: foundations (12 Nov 2026)

- Built and pushed to GitHub on 12 Nov 2026; CI and CodeQL green on Windows runners. CI failures are also published as annotations, readable through the public API without signing in.
- The owner applied the GitHub repository settings: an Actions allow list with SHA pinning, the security features, and a `main` ruleset. A check on 16 Nov 2026 found some of these no longer matched `docs/REPO_SETUP.md` (SHA pinning and Dependabot among them). The owner fixed them the same day, and a second read found every line as recorded (QR-32).
- Threat model accepted 12 Nov 2026.

## Phase 1: web worker (12 Nov 2026)

- Merged through pull request 1; CI green on the pull request and on `main`.
- ADR-0005 accepted 12 Nov 2026.

## Phase 2: supervisor, pipes, stores, services, setup (12 Nov 2026)

- Every acceptance check passed, including the CI isolation job on pull request 2 (run 43281534909). Merged into `main` through pull request 2.
- ADR-0006 accepted 12 Nov 2026.
- Owner decisions:
  - admin tests run on CI only;
  - the control pipe is open to the installing user only;
  - the control panel grants the worker read access to site folders.
- Code review and security review done and their findings fixed.

## Skills review and backlog (12 to 14 Nov 2026)

- Skills review of Phases 0 to 2 (`docs/reviews/2026-11-12-skills-review.md`): its eight verified true positives were fixed with regression tests and merged through pull request 3 (14 Nov 2026). Every CI job was green, including isolation (run 43571470671).
- The rest of the Phase 1-2 backlog and the owner's decisions of 13 Nov 2026 were cleared before Phase 3 and merged through pull request 5 (14 Nov 2026). Every CI job was green, including isolation (run 43591585223).
- SE-21, GO-6, R-06 and R-21 were moved to Phase 3.

## Phase 3: tunnel (14 Nov 2026)

- Built and merged through pull request 7 (14 Nov 2026). Every CI job was green, including isolation with the real cloudflared (run 43620617955).
- ADR-0007 accepted 15 Nov 2026.
- Owner decisions of 14 Nov 2026:
  - no domain, so the tunnel-token check is not yet verified;
  - installed-system checks run on CI plus the owner's phone;
  - a CI port scan stands in for a second machine.
- The phone check passed on 14 Nov 2026: the owner opened a quick share link over mobile data (run 43641413086). The phone-check CI steps were merged through pull request 9, and the records through pull request 8.
- Every Phase 3 check passes except tunnel-token mode with a real hostname, not yet verified for want of a domain.

## Phase 4: protection (15 Nov 2026)

- Owner decision of 15 Nov 2026: the firewall blocks from day one on every new site.
- Built on branch `phase4-protection`. ADR-0008 accepted 15 Nov 2026.
- Owner decisions of 15 Nov 2026:
  - Core Rule Set v4.30.0, pinned and vendored;
  - exposure findings that would be served need confirmation;
  - Detect only counts as weakening;
  - bodies over 16 MB and body text over 128 KB get 413 in Block mode.
- Every CI job green on pull request 11 (run 43704274901), isolation included; all four Phase 4 checks pass. Merged through pull request 11 (15 Nov 2026), CI green on `main`.
- Merged 15 Nov 2026:
  - OpenTelemetry raised to v1.47.0 for GHSA-q7gw-24fr-5p69 (pull request 12);
  - the `TestFirewallMemory` flake fixed (pull request 13).
- Before Phase 5 (pull request 14, 15 Nov 2026):
  - backlog item SE-25 fixed: one typed request path, `sitecheck.Path`;
  - `frontend-design` vetted and declared for Phase 5;
  - records brought up to date.

## Phase 5: control panel (16 Nov 2026)

- Owner decisions of 15 Nov 2026:
  - English only, with one message catalogue;
  - a fixed accent colour;
  - Fluent icons;
  - closing the window hides it to the tray, and the panel starts at sign-in.
- Static screens approved 15 Nov 2026.
- Built and merged through pull request 15 (16 Nov 2026). Every CI job was green, including isolation (run 43764597327).
- ADR-0009 accepted 16 Nov 2026.
- Accessibility checked 16 Nov 2026:
  - the owner checked the contrast theme, text size and keyboard use;
  - keyboard and accessibility-tree checks pass on the development fake;
  - no screen reader run by a person.
- Records and accessibility fixes merged through pull request 16 (16 Nov 2026).

## Quality review after Phase 5 (16 Nov 2026)

- Whole-repository quality and maintainability review (`docs/reviews/2026-11-16-quality-review.md`, findings QR-01 to QR-33). Merged through pull request 17 (16 Nov 2026), every CI job green, isolation included.
- Owner decisions of 16 Nov 2026:
  - shorten this history out of `CLAUDE.md`;
  - enable the five proposed linters;
  - raise ESLint to 10.15.0;
  - remove the unused exposure-report message keys;
  - accept ADR-0001 and ADR-0003;
  - remove the leftover worktrees and merged branches;
  - Dependabot version updates: first deferred, then added the same day (`.github/dependabot.yml`);
  - the owner brought the GitHub settings back in line with `docs/REPO_SETUP.md`; read back and ticked the same day.

## Phase 6: setup, signing and updates (16 to 20 Nov 2026)

- Owner decisions of 16 Nov 2026:
  - ship unsigned, with SHA-256 checksums and build provenance; the Authenticode step is built switched off, and SignPath Foundation is asked after the first release (Certum's €49 excluded by the budget rule);
  - updates install with one click and the Windows prompt (`setup apply-update`, S-64); no unattended updater;
  - the update-signing key is made offline on the owner's PC, backed up offline, and held only in a GitHub `release` environment limited to `v*` tags with the owner's approval;
  - the manifest is hosted on GitHub Releases; the update check is on by default, daily and on "Check now", with a switch in Settings;
  - the upstream watcher uses a free GitHub App owned by the owner;
  - Phase 6 releases are dry runs only; the first real release is in Phase 7;
  - uninstall asks before removing settings, the token and logs, and keeps them by default;
  - the five-minute check is timed in CI on every pull request and repeated once by the owner in a VirtualBox VM.
- ADR-0004 (updates) and ADR-0010 (setup role) accepted 19 Nov 2026. The owner approved the four new screens (install, uninstall, already installed, Settings > Updates) on 19 Nov 2026, added the four GitHub actions to the allow list, and created the watcher's GitHub App with its variable and secret the same day.
- Built on branch `phase6-setup-updates`, pull request 22:
  - the signed-manifest verifier (`internal/update`) and the supervisor's update check;
  - setup's install, repair, apply-update with journal and rollback, uninstall with self-removal, and the S-61 offline Authenticode check;
  - the control panel's setup windows;
  - the release workflow (reproducible double build, SBOMs, checksums, provenance, signed manifest, draft release);
  - the upstream watcher, the S-42 traffic capture, and the timed first-site check (57 s on Windows Server 2025).
- Found and fixed on the way: a data race in `ipc.serveConn` (R-24 code) and a flaky `TestLargeBody`.
- Stage 4 verification (20 Nov 2026):
  - the full local check set passed;
  - the five new fuzz targets ran 10 minutes each with no crasher: `FuzzVerify` 58.0 M runs, `FuzzDecodePayload` 69.4 M, `FuzzParseKeys` 46.7 M, `FuzzCompare` 124.6 M, `FuzzDecodeJournal` 4.9 M.
- Stage 4 reviews:
  - **code-review (high):** 10 findings; 9 fixed with tests and 1 explained. The most important: an upgrade by `setup install` failed while the tray control panel ran, the control panel did not come back after an update, and a rollback that failed still reported success.
  - **security-review:** one high finding, confirmed by a second check and fixed (`winsec.Dir`). Elevated rollback copied settings by path through a folder the supervisor can turn into a junction.
  - **differential-review:** S-61 now compares the issuer too.
  - **insecure-defaults (run by hand, as before):** a signature check that failed no longer counts as "unsigned".
  - **supply-chain-risk-auditor:** the four new actions, recorded in `docs/DEPENDENCIES.md`.
  - **deploy-checklist and go-release:** `docs/RELEASE_CHECKLIST.md`; a tag run now requires a `main` commit with green CI; CI checks that `go.mod` is tidy and has no `replace`.
  - Setup now writes its results to the event log under `SoireeHost Setup`.
  - Review fixes in `b7ce967` (CI run 44622599331, Release run 44622599048, both green), the rest in `7304f42` (CI run 44699040829, Release run 44699040833, CodeQL 44699040656, all green).
- Merged through pull request 22 as `fe68854` (20 Nov 2026), on the owner's standing go-ahead of that day ("do everything that needs my approval").
- The same day:
  - the `main` ruleset now requires a pull request and the eight checks in `docs/REPO_SETUP.md`;
  - the supervisor joined a job object with no child processes (S-21), so nothing it starts outlives a service stop (follow-up to the security review; e2e `TestWorkersAreConfined` now covers it);
  - the watcher's first run from `main` (run 44704294806) found cloudflared 2026.11.1 and its three hashes agreed, but the App token failed: the secret `WATCHER_APP_KEY` does not hold a valid private key.
- The owner replaced `WATCHER_APP_KEY`; the watcher's run 44706420028 opened pull request 24 (cloudflared 2026.11.1), merged after green CI as `bd4cf34` (20 Nov 2026).
- The owner's VM check (20 and 21 Nov 2026): Windows 11 Enterprise evaluation (build 26100) in VirtualBox 7.2.22, with the dry-run build of Release run 44713776968 on `bd4cf34`; its SHA-256 matched `SHA256SUMS`.
  - From double-clicking the download to the page served over quick share: about 2 minutes, under 5. Install window, the Windows prompt, the first-site screen; the page fetched over the internet.
  - The Settings > Apps entry (SoiréeHost 0.0.0-dryrun.16), the three services running, the `SoireeHost Setup` event-log entry.
  - S-42 by hand: only cloudflared had outside connections, to 198.41.192.47:7844 and 104.16.230.132:443, both in Cloudflare's published ranges.
  - Uninstall keeping data: no service and no program folder; the file in use waited in `SoireeHost.removed-*` and was gone after a restart; the data folder stayed, and a reinstall brought the site back.
  - Uninstall with "Also remove settings": the data folder went too, and the `.removed-` folder was gone after a restart.
- Found by the VM check: after a successful install the setup window stayed on "Opening it now", because the installed control panel starts only once that window closes. The window now closes itself (`SetupWindow.svelte`, tested in `SetupWindow.test.ts`, pull request 25).
- S-64's update by clicking needs a previous signed release, so it is on `docs/RELEASE_CHECKLIST.md` for Phase 7.
- Phase 6 is done.
- Left for the owner before Phase 7's first release: the signing key and the `release` environment.

## Roadmap after 1.0 (17 Nov 2026)

- Owner decisions of 17 Nov 2026, recorded in `docs/PLAN.md` sections 6 and 9:
  - six features come after 1.0, in this order: Doctor, a permanent free address through Tailscale Funnel, Windows notifications, password-protected sites, scheduled backups, an app runner;
  - each gets its own decision record and the owner's decisions before any code;
  - no AI assistant; Doctor uses fixed checks;
  - game server hosting set aside: the free relay was too slow for players in the same town, and port forwarding conflicts with S-02 and S-03.
- Owner decision of 21 Nov 2026: an MCP server for the user's own AI app becomes the second item, right after Doctor. Design proposed in ADR-0011: stdio only, its own pipe with an allow-list the supervisor enforces, off by default, and an AI that can only ask for exposing or weakening changes, which the user approves in the control panel. Security requirements S-37 to S-39 proposed.
- 28 Nov 2026: design for Doctor, the first item after 1.0, proposed in ADR-0012: fixed checks run by the supervisor through one read-only method, `doctor.run`, plus a check in the control panel for when the supervisor is down. Fixes are existing control calls or Repair, each confirmed as usual (S-32) and audited; no weakening fix, no "fix all", no new elevated surface or outbound connection. Security requirements S-76 to S-78 proposed. Seven owner decisions listed in the ADR; built only after 1.0.0.
- 28 Nov 2026: the owner accepted all seven Doctor recommendations ("Accept all (Recommended)"): on demand only; fix buttons only for changes that lower exposure or restore a protection; never a weakening fix; nothing in the tray yet; its own Doctor screen between Security and Backups; no shareable report in the first version; S-76 to S-78 added to plan section 5.4 and to `docs/SECURITY_CHECKLIST.md` as planned. ADR-0012 is Accepted; Doctor is built after 1.0.0.
- 28 Nov 2026: Doctor built ahead of 1.0.0 at the owner's request, as draft pull request 56 on the branch of pull request 45, with no auto-merge; it merges after 45 and after v1.0.0 is released. `doctor.run` (a read in the policy table) and the checks in the supervisor; `svc.supervisor` and `svc.identity` in the control panel (`internal/svccheck`), because only interactive users may read the worker services' configuration; `fw.block_rules` from the firewall's registry rule store, with no process and no dependency; the Doctor screen between Security and Backups. S-76 to S-78 have their tests. Thresholds and the build-time choices are in ADR-0012, "Build-time notes". Left: the owner's approval of the static and wired screen, the installed-system tests, and `code-review` and `security-review` before merging.
- 29 Nov 2026: `code-review` (high) and `security-review` on pull request 56. The four code-review findings were fixed with tests (ad4e85a), and the security review found nothing at Medium or above; CI green. The owner approved the static Doctor screen ("Approve the screen", 29 Nov 2026), from screenshots of the fake-mode screen in light and dark. Doctor is ready to merge after 45 and after v1.0.0; the installed-system tests run on CI.
- 28 Nov 2026: MCP server accepted; build after Doctor, after 1.0.0. The owner accepted the split between what the AI may do, what needs approval and what is never offered ("Accept the split"); chose summaries only, with no recent raw requests, because of the prompt-injection risk ("Summaries only"; they could be reconsidered later with a new decision); chose the official Go SDK unless its dependency tree proves not worth it at build time ("Official SDK if lean"); and accepted S-37 to S-39 ("Accept"), now in plan section 5.4 and in `docs/SECURITY_CHECKLIST.md` as planned. ADR-0011 is Accepted.
- 28 Nov 2026: design for the permanent free address through Tailscale Funnel, the third item after 1.0, proposed in ADR-0013. It adds a `funnel` role under its own service account, which runs `tsnet` v1.106.1 in-process (BSD-3-Clause, 34 modules with Tailscale's feature tags, `govulncheck` clean). Its listener is Funnel-only, there is no UDP and no port mapping, and outbound traffic is TCP 443 only. Bytes go to a dedicated loopback listener in the web worker with a PROXY v2 header, so the firewall, limits and logs still apply. The node state is encrypted with DPAPI, and the certificate files are protected by the folder ACL. The user signs in through a login link (or a one-off auth key), and turning Funnel on is a confirmed weakening. Funnel is free on the Personal plan (non-commercial, beta, unpublished bandwidth cap), and nothing costs money. Security requirements S-79 to S-83 proposed.
- 28 Nov 2026: Tailscale Funnel accepted; build after 1.0.0. The owner accepted all thirteen ADR-0013 recommendations ("Accept all (Recommended)"), including folder-ACL protection for `tsnet`'s plain certificate and ACME key files as a recorded exception, with an upstream request to Tailscale. S-79 to S-83 are now in plan section 5.1 and in `docs/SECURITY_CHECKLIST.md` as planned post-1.0, and S-42 lists Funnel as a third outbound connection. ADR-0013 is Accepted.
- 28 Nov 2026: design for scheduled backups proposed in ADR-0016: settings always, chosen static site folders read by a new locked-down backup role, authenticated archives, an encrypted second copy made by the signed-in user, and restore through the confirmed import. Security requirements S-99 to S-103 proposed. Ten owner decisions pending; built after 1.0.0.
- 28 Nov 2026: scheduled backups accepted; build after 1.0.0. The owner accepted all ten recommendations of ADR-0016 ("Accept all (Recommended)"), including that a lost passphrase cannot be recovered: chosen static site folders, a new locked-down backup service, an always-encrypted second copy made by the tray, secret-looking files left out, daily with 7 kept, a 2 GB local limit, `age` if it passes its audit, a "backup failed" notification, and S-99 to S-103, now in plan section 5.5 and in `docs/SECURITY_CHECKLIST.md` as planned. ADR-0016 is Accepted.
- 28 Nov 2026: design for password-protected sites (roadmap item 5) proposed in ADR-0015: a SoiréeHost login page with a signed `__Host-` session cookie, chosen over Caddy's Basic auth (no real guessing limit, no sign-out) and Cloudflare Access (free, but needs a domain). Passwords hashed by the supervisor with argon2id and kept as a DPAPI secret, handed to the web worker in memory only; per-address and per-site guessing limits; the handler runs after the guard and before the firewall; fails closed. Security requirements S-84 to S-88 proposed; ten owner decisions pending; built after 1.0.0.
- 28 Nov 2026: the owner accepted all ten ADR-0015 recommendations ("Accept all (Recommended)"): shared password and named accounts (up to 10); argon2id at 64 MiB, 3 passes, 1 lane; 12 to 128 characters with common passwords refused and a Generate button; 7-day sessions (1 to 30) without sliding renewal; 5 failures per address in 15 minutes, then 15 minutes of 429, and a site-wide slow-down above 50 an hour, never a permanent lock; no per-path exceptions, expiring links or identity header in the first version; the weakening list of section 7; S-84 to S-88 added to plan section 5.2 and to `docs/SECURITY_CHECKLIST.md` as planned. ADR-0015 is Accepted; built after 1.0.0.
- 28 Nov 2026: design for the app runner, the last item after 1.0, proposed in ADR-0017: the program is chosen only in elevated setup (`setup app-add`, which shows its own confirmation), its code is copied into `Program Files` and pinned by a hash manifest, its runtime by publisher or hash; each app runs as its own service under a write-restricted virtual account in a job with memory, CPU and process limits; inbound blocked by a firewall rule and the supervisor's listener and port-owner checks, outbound blocked by default; the panel can only start, stop and restart by id, MCP stop directly and start or restart only as approval requests. Security requirements S-89 to S-93 proposed. Thirteen owner decisions listed in the ADR; built after 1.0.0.
- 28 Nov 2026: the owner accepted all thirteen app runner recommendations ("Accept all (Recommended)"): the panel's form passes a description to `setup app-add`, which shows its own confirmation; code copied and pinned, changes through Update code; per-user runtimes refused; every file hashed at each start if under 5 s; internet access blocked by default; child processes allowed inside the job (16 at most); secret names in setup, values write-only from the panel; MCP may stop directly, start and restart only as approval requests; 1 GB, 50% CPU, 16 processes, 4 apps; 5 exits in 10 minutes stops restarts; app data, logs and secrets removed only with `--purge`; starting an app is not a weakening action; S-89 to S-93 added to plan section 5.4 and to `docs/SECURITY_CHECKLIST.md` as planned. ADR-0017 is Accepted; the app runner is built last, after 1.0.0.
- 28 Nov 2026: design for tray notifications proposed in ADR-0014: the supervisor keeps closed-set notices, the tray reads them with one read-only method, `notice.list`, when a counter in `status.get` changes, and shows Windows toasts with no names by default; a click only opens the panel. Optional once-a-day Doctor runs. Security requirements S-94 to S-98 proposed. Nine owner decisions listed in the ADR are pending; built only after 1.0.0.
- 28 Nov 2026: tray notifications accepted; build after 1.0.0; the toast spike comes first. The owner accepted all nine recommendations ("Accept all (Recommended)"): all categories on by default except attack bursts; no site names unless switched on; no quiet hours of our own; a once-a-day Doctor run offered, off by default; an ended problem replaces its notification silently; on after install; our own toast code with the tray balloon as fallback; nothing after quitting the panel; S-94 to S-98 added to plan section 5.4 and to `docs/SECURITY_CHECKLIST.md` as planned. ADR-0014 is Accepted.
- 29 Nov 2026: the ADR-0014 toast spike ran on the owner's PC (pull request 62): own code works with no new dependency, but clicks need a Start menu shortcut and a COM activator served by the running panel. The owner accepted that amendment to section 6 the same day ("Yes, accept").

## Before Phase 7 (21 Nov 2026)

- The update-signing key: the owner generated it on their PC (`updatekey gen`, id `229bc25eefe83c4a`), checked the pair, set it as the `release` environment's secret `UPDATE_SIGNING_KEY` straight from the file, and made two offline backups. Its public half is in `internal/update/keys.json` (pull request 27); the working copy on the PC is deleted after the merge.
- The `release` environment was created through the API: the owner as required reviewer, only `v*` tags.
- The three Dependabot alerts for `go-jose/v3` (GHSA-mgcc-cww5-fp2q, GHSA-4w3g-jfj2-cw2q, GHSA-vvm8-gf78-28g4) were dismissed as "vulnerable code not used", pointing to the acceptance in `docs/DEPENDENCIES.md`; `govulncheck` on `main` found nothing reachable. No Dependabot, code-scanning or secret-scanning alert is open.
- Every item in `docs/RELEASE_CHECKLIST.md` under "Once, before the first release" is done.

## Phase 7: hardening and release candidate (21 Nov to 5 Dec 2026)

- Started on the owner's word, 21 Nov 2026.
- Readiness: Go 1.27.4 is the newest stable release; every direct Go module is at its newest version (`go list -m -u`); cloudflared 2026.11.1 and the Core Rule Set 4.30.0 are current (upstream watcher); `npm audit` finds nothing; Svelte, typescript-eslint and Vitest have minor updates, and TypeScript 7 is out but stays at 6 for 1.0 (a major change to the compiler, too late to take on before the release).
- Owner decisions of 21 Nov 2026 (recorded in `docs/PLAN.md`, Phase 7):
  - the 72-hour soak runs in the owner's VirtualBox VM (Windows 11 evaluation, restored to its "clean" snapshot), not on the owner's Windows and not in CI, whose jobs stop after 6 hours;
  - the 8 hours of fuzzing per target (22 targets) run in GitHub CI, one job per target in two 4-hour halves with the corpus carried between them;
  - `SECURITY.md` points to GitHub's private vulnerability reporting (already on), not an email address;
  - the first public release is `1.0.0-rc.1`, published as a GitHub pre-release; `1.0.0` follows once the candidate has run without problems;
  - no paid audit: the releases say plainly that no independent review has happened yet and invite private reports, and a volunteer review is sought in parallel;
  - S-17 (private sites through Cloudflare Access) is out of scope for 1.0: it needs a domain the owner does not have, and the app offers no Access option, so nothing relies on it;
  - the user guide is `docs/USER_GUIDE.md` in the repository, linked from the README and the release notes.
- Plan for the phase:
  - **build:** the long-fuzz workflow, the soak harness for the VM, `SECURITY.md`, `docs/USER_GUIDE.md`, the README, pre-releases for candidate tags in the release workflow, the dependency updates;
  - **security pass** with the skills in plan section 8: spec-to-code compliance against every S-requirement, insecure defaults, sharp edges, variant analysis, the security review, code review, the accessibility review, and a full supply-chain audit; findings checked with fp-check and fixed with tests;
  - **long runs:** 8 hours of fuzzing per target in CI, then the 72-hour soak in the VM on the candidate build;
  - **release candidate:** `v1.0.0-rc.1` through `docs/RELEASE_CHECKLIST.md`, then the owner's sign-off.
- Stage 2 (build), in pull request 28 with the readiness records:
  - `.github/workflows/fuzz-long.yml`: every fuzz target (23) in two halves of up to 5 hours, the corpus carried from the first half to the second with `gh run download`, since `download-artifact` is not on the Actions allow list; run by hand from `main` before a release;
  - `e2e` `TestSoak`: the 72-hour soak for the VM, sharing one site through quick share, probing it over the internet every 30 seconds, sampling each process's private memory and handles every 5 minutes, dropping the tunnel every 4 hours and restarting the supervisor every 24; it fails on downtime outside a 10-minute recovery window or on growth within one process's life, and writes CSV files; a run shorter than a day injects both faults earlier, for a trial;
  - found while preparing the candidate: a `-rc.N` build never checked for updates, because only versions without a pre-release part counted as releases. Candidates now check (`version.Updatable`, `TestUpdatable`, `TestUpdateFromReleaseCandidate`); development and dry-run builds still never contact GitHub (ADR-0004 note);
  - the release workflow publishes a `-rc` tag as a pre-release, and its notes say that no independent review has been done;
  - `SECURITY.md`, `docs/USER_GUIDE.md`, the README for the candidate;
  - Svelte 5.59.1, `typescript-eslint` 8.73.0, Vitest 5.1.1; TypeScript stays at 6 because `svelte-check` 4.7.8 and `typescript-eslint` 8.73.0 accept only up to 6.0.

- Stage 3 (security pass), branch `phase7-security`, pull request 32:
  - Spec-to-code compliance in nine groups (G1 to G9, one `spec-compliance-checker` agent each; the Workflow tool was not available). Gaps fixed with tests: S-12 (the static file system checks the real name of every path segment and refuses hard links), S-15 (one rate limiter per site, shared by the tunnel and quick share routes and kept across reloads), S-22 (program folder checked at start), S-32 (rollback runs the exposure check; a weakening whose audit entry cannot be written is undone), S-33 (drop lock), S-34 (more ESLint sinks), S-51 (temporary label), S-63 (a stale kept copy stops an update before its journal; rollback restores only the copy whose hash the journal holds). Insecure defaults: clean. Accessibility: two minor fixes. Supply chain (G9, S-65, S-70 to S-75): no blocker; S-73 provenance still runs only on a tag.
  - Owner's decisions of 27 Nov 2026 on the four questions the pass raised, all as recommended: S-65 Caddy and Coraza skip Dependabot's cooldown; S-41 saved settings the web worker hangs on, or dies on at two connects in a row, are replaced by the last good revision, and the tunnel launcher's missing last-good revision stays a written limit (ADR-0006); S-63 an update journal left in the program folder for 10 minutes shows as an interrupted update with a Repair button; S-32 a rollback that restarts a stopped quick share needs confirmation (and, by the same reasoning, one that turns the offline switch off, sharp-edges finding SE7-1).
  - Sharp edges and the S-12 variant analysis (code since Phase 2): 2 Medium, fixed (SE7-1 rollback and automatic restore putting the tunnel back online; SE7-2 never-served names using up the exposure report, and an incomplete check now needs confirmation); 12 Low, listed below.
  - Every open item of the 12 Nov 2026 skills review checked against the code; outcome table in `docs/reviews/2026-11-12-skills-review.md`. Fixed: SE-01, SE-22, SE-23 (relative root), SE-34, GO-3, GO-4, GO-8, GO-13, GO-14, GOE-2, GOE-7.
  - Test gaps closed: S-15 read and idle timeouts, S-21 job limits read back. Not closed: S-24's planted-DLL test proves little outside the CI isolation job, S-20's supervisor rights on the worker services are checked only by `TestServiceConfiguration` there.
  - Security review (a security-focused agent, read-only): SR-1 Medium (an automatic restore could put back a site or setting the owner had since turned off: it now never exposes more, and keeps the saved settings and reports instead), SR-2 to SR-4 Low (tunnel plan after an undone rollback and after a restore at reconnect; the undo of an unaudited weakening is audited); all fixed. Code review at high: CR-1 (a refused change that went offline was restored online) fixed, CR-2, CR-3, CR-8, CR-9, CR-10 fixed.
  - For the owner (not blocking the merge; fix before 1.0.0 or accept for 1.0): the open High and Medium items of the 12 Nov review (SE-03 High: `SetFolderSDDL` exported though only tests use it; SE-02, SE-04, SE-06, SE-08, SE-09, SE-13, SE-15, GOE-1, GOE-5, GOE-13, GOE-17, GOE-20); the Low sharp-edges findings SE7-3 to SE7-9 and S12V-1 to S12V-5 (none with an attacker path beyond a compromised worker or a local user who can write a site folder's parent); code review CR-4 (rollback exposure sentences do not name the site), CR-5 (a confirmation can keep failing when a time-limited scan is cut off at different points), CR-6 (never-served names past the cap are not counted in the warning), CR-7 (when setup's rollback refuses a kept copy it still removes the journal, so Repair has nothing to retry).
  - Local checks before the pull request: go vet (default, `e2e`, `production`), `go test ./...`, golangci-lint (with `e2e`), staticcheck, gosec, govulncheck, `check-crs.ps1`, frontend check, lint, tests and build, gitleaks: all pass.
- SE-03 fixed (27 Nov 2026), the only open High finding: `SetFolderSDDL` moved from `internal/winsec` to the test-only package `internal/winsec/winsectest`, and `TestImportedOnlyFromTests` fails the build if a file that is not a test imports it. The other items in the list for the owner are unchanged.
- Owner's decision of 28 Nov 2026 ("tests now, code later"): the five test and CI findings of the 12 Nov review are closed now, without changing the binary the soak is running; the seven code findings SE-02, SE-04, SE-06, SE-08, SE-09, SE-13 and SE-15 stay open for rc.1, are listed as known issues in its release notes, and are fixed before 1.0.0.
- GOE-1, GOE-5, GOE-13, GOE-17 and GOE-20 fixed (28 Nov 2026), in tests and CI only:
  - GOE-1: CI also vets, runs golangci-lint and runs staticcheck with `e2e`, vets and runs staticcheck, gosec and govulncheck with `production`, each list with `no_fs_access`;
  - GOE-5: the race run writes a coverage profile and `build/check-coverage.ps1` checks the six packages of `docs/TEST_PLAN.md` against 85% (`ipc` held at 80 and `secrets` at 83, the gaps recorded in `docs/HANDOFF.md`);
  - GOE-13: `FuzzReadFrame` and `FuzzDecodeResponse`; `build/fuzz.ps1` and the long-fuzz workflow find targets by themselves;
  - GOE-17: `internal/setup/setup_windows_test.go` (`checkDataRoot`, `makeFolders`, `copyBinary`, `takeBack`, with junction and pre-created-root cases); `admin_windows_test.go` (tag `e2e`) runs the administrator paths in the CI isolation job;
  - GOE-20: `testutil.CheckGoroutines` at the end of the shutdown tests of the supervisor, ipc, worker and svcrun, with a new `TestServeStopsOnControl`.
- Owner's decision of 28 Nov 2026 ("Tag main's tip"): `v1.0.0-rc.1` is tagged on the tip of `main` at tag time, not on the soaked `03f57bb`, so it ships with SE-03 fixed. Condition: the only program change since `03f57bb` is the removal of the uncalled `SetFolderSDDL`; the check and the files it may show are in `docs/HANDOFF.md`. The post-tag drafts (39, 40, 41, 44, and their integration in 45) are not merged before the tag.
- Stage 4 (long runs), from 27 Nov 2026:
  - Fuzzing in CI: run 46010926821 of `fuzz-long.yml` on `main` `03f57bb` (after Stage 3) gave every target (23) two 4-hour halves; all 47 jobs passed, no crash (finished 28 Nov 2026, 06:05 UTC). The earlier run 44891777368, on `a6ea514` before Stage 3, had also passed.
  - Soak candidate: Release dry run 46011058681 on `03f57bb` (`0.0.0-dryrun.24`, built twice from separate clones with matching hashes, provenance and dry-run manifest jobs green); the soak test `e2e.test.exe` compiled from the same commit with the `e2e` and `no_fs_access` tags. The kit and the owner's steps stay on the owner's PC, outside the repository.
  - Soak trial 1 (27 Nov 2026): failed at 98.65% availability, below the 99% bar. The VM stalled while VirtualBox ran on top of Hyper-V. For the soak the owner turned the host's hypervisor features off (memory integrity, virtualization-based security), to be turned back on afterwards.
  - Soak trial 2 (28 Nov 2026, 2 hours): passed, 99.574% of 235 probes outside the recovery windows; the tunnel drop and the supervisor restart both recovered.
  - The 72-hour soak started 28 Nov 2026 at 00:29:44 UTC in the VM and is due to end about 1 Dec 2026 at 00:30 UTC. Its result is recorded here when the owner sends it back.
  - Possible harness follow-up: the soak counts the first probe, made before quick share has a link, against the 99%.
  - **The 72-hour soak passed** (recorded 1 Dec 2026): `--- PASS: TestSoak (259224.93s)` on the candidate `03f57bb`, first probe 28 Nov 2026 00:29:44 UTC, last 1 Dec 00:28:36 UTC.
    - Candidate (both hashes matched in the VM): `soireehost.exe` SHA-256 `aeb0f84c2c2e16a7066585613190fb68ae8dc6fdadd7fe16e6a3d48d212dea91`, `e2e.test.exe` SHA-256 `c29c2868ecf1430a762ffc1a61fc44992dcb4714f551d1a7a7deed0c0f1b9bfd`.
    - Availability: 99.883% of 8538 probes outside the recovery windows (99% needed). All probes: 8556, of which 8528 returned 200, 16 returned 530, 3 returned 502 and 9 got no status.
    - Faults: 15 tunnel drops and 2 supervisor restarts, all recovered; none was logged with an error. The services' event log shows only "setup install finished".
    - Peak private memory and handles in one process: supervisor 112.0 MiB and 250, web worker 139.9 MiB and 257, tunnel launcher 111.5 MiB and 256, cloudflared 62.7 MiB and 353. No growth the test fails on.
    - Observed: one VM stall of 22 s at about 17:05 on 28 Nov, after which the VM clock fell behind repeatedly (cause not found). Probes, due every 30 s, were up to 78 s apart at times. The failed probes outside the recovery windows were not planned and are not explained.
    - The results (`output.txt`, `probes.csv`, `samples.csv`, `faults.csv`, `events.txt`, their `SHA256SUMS.txt`, which matched) stay on the owner's PC, outside the repository.
- Pre-tag check on `main` `eb1a993` (1 Dec 2026): the list of files changed since `03f57bb` holds six that `docs/HANDOFF.md` does not expect, `README.md` (pull request 64) and five files in `build/spikes/toast/` (the toast spike, a separate `main` package that no program or build script imports). The rule is to stop and ask the owner, so nothing was tagged at that point. The owner then accepted the six files ("Yes, tag it", 1 Dec 2026): neither changes the released binary.
- GHSA-ghv9-86vm-4v8m (critical, published 1 Dec 2026): command injection on Windows in `cross-spawn` 7.0.6, a development-only dependency of `eslint`, failed CI's `npm audit`. The owner decided to fix it before the tag ("Fix first"). `package-lock.json` alone moves it to 7.1.2, which also covers GHSA-w3gc-668g-rf8f (fixed in 7.1.1) and the 7.1.2 regression fix; 8.x is outside `eslint`'s range. The built frontend (`dist/`, five files) is byte-identical before and after; `npm audit` finds nothing, and the frontend check, lint and 140 tests pass.
- **`v1.0.0-rc.1` tagged** (1 Dec 2026) on `main` `976d470` (pull request 65), after the pre-tag check showed only the accepted files. Release run 46600542295: two matching builds, SBOMs, provenance, the manifest signed with key `229bc25eefe83c4a` after the owner's approval of the `release` environment, and a draft pre-release with the release notes file. `soireehost.exe`: 120107008 bytes, SHA-256 `1f86735d8415f39a607c73c073244f83b3708cf365ac2b8e4edb75961f95b7de`. The draft is not published: the VM install and uninstall checks come first.
- SE-02, SE-04, SE-06, SE-08 and SE-09 fixed (28 Nov 2026), pull request 40, branch `claude/winsec-medium-fixes-323c28`. The owner decided on 28 Nov 2026 to fix the seven code findings before 1.0.0 but after rc.1, so rc.1 stays the build in the soak (main 03f57bb); the pull request is a draft, without auto-merge, to be merged once `v1.0.0-rc.1` is tagged.
  - SE-02: `DropPrivileges` is now the unexported `keepOnlyPrivileges`, which says what it does; `Confine` is its only caller.
  - SE-04: one parser, `internal/winsec/sdparse`, for `CreateFolderSDDL`, `ForceSDDL`, `ForceSDDLUnlessLinked` and `winsectest.SetFolderSDDL`: a present, non-NULL, protected DACL is required; a group or SACL is refused.
  - SE-06: the SIDs of the three services have their own types (`winsec.SupervisorSID`, `WebSID`, `TunnelSID`), taken by the SDDL builders, `GrantSiteAccess` and `supervisor.Identity`, so a swapped role does not compile.
  - SE-08: `ForceSDDLUnlessLinked` returns `winsec.ErrHardLinked` for a file it leaves alone, and reads the link count and writes the descriptor through one handle.
  - SE-09: `CheckWriters` and `CheckOwnerAndWriters` read the descriptor without following a reparse point, refuse links, junctions and mount points, and check every folder above for anyone who could delete, rename or re-permission it.
  - Tests for each, with the negative cases (NULL DACL, missing P, a group, a junction as the object and above it, a hard link, distinct role types). Differential review (one agent; no High or Medium findings, six Low, all acted on): a volume root may grant plain delete (it cannot be renamed); setup names a link or junction in its refusal instead of advising Downloads; `WriteFileSDDL` and the uninstall take-back also read their SDDL through `sdparse`; `writeControlUsers` uses `SupervisorAccount`; more negative tests (`TestCheckParent`, write-owner and generic-all parents, a file symbolic link). Left as they are: `GrantSiteAccess` extends the existing descriptor of a site folder, which is not protected, so it does not use `sdparse`; an untyped string constant still converts to a role type (only variables of another role are refused); the second link count in `ForceSDDLUnlessLinked` can only report a link added while the descriptor was written.
- SE-13 and SE-15 fixed (28 Nov 2026), held until after rc.1 (owner's decision of 28 Nov 2026: fix the seven code findings before 1.0.0, after the soaked rc.1), branch `claude/audit-medium-fixes-e66f53`, draft pull request titled "[after rc.1]":
  - SE-13: the audit log saves an anchor (the sequence number and hash of the entry about to be written) in the DPAPI secrets store before every append and checks the file against it, so a cut, a deleted file, a full rehash or entries added by someone else are reported; a log that disagrees with its anchor chains on from the anchor, so the break stays in the file; `audit.Open` returns `audit.ErrBroken` with a usable log, and the supervisor reports it through `audit_ok` and keeps running. ADR-0006 now says exactly what is and is not detected; the anchor section is Proposed, with two alternatives for the owner (also writing the anchor to the Windows event log; an HMAC-keyed chain). Older logs open cleanly and get an `audit.anchored` entry at the first start.
  - SE-15: `audit.Actor` (a SID, from `audit.SID` or `audit.System`) and `audit.Action` (a closed set) replace the two strings; detail keys that name a secret, or are not plain names, are refused.
  - Tests: `internal/audit` `TestTruncationDetected`, `TestDeletionDetected`, `TestRehashDetected`, `TestOpenReportsBrokenChain`, `TestMissingAnchorMigrates`, `TestUnreadableAnchor`, `TestAnchorSaveFailureReported`, `TestEntryLostAfterAnchorSaved`, `TestEntriesAddedAfterAnchor`, `TestOpenWithoutSavableAnchor`, `TestSecretLikeKeysRefused`, `TestTypedAPI`; `internal/supervisor` `TestAuditAnchorInSecretsStore`, `TestActorOf`.
- Low findings and review leftovers (28 Nov 2026), draft pull request 44, to be merged after the `v1.0.0-rc.1` tag:
  - Fixed: SE7-3 (the check before a site is switched on compares the whole scan request), SE7-6 (update check times below zero become the defaults), SE7-7 (`StartConfined` needs an absolute path), SE7-8 (`ForceSDDL` refuses a link; install and repair stop if a service does not stop), S12V-2 (log files are opened only as plain files with one name), S12V-3 (the publisher is read from the file the handle holds), CR-4 (a rollback names each site), CR-5 (a confirmation for an incomplete scan does not depend on which files it reached), CR-6 ("at least 100" never-served names), CR-7 (a restore that may succeed later keeps the journal and the settings snapshot; a kept copy of the wrong version behaves as before, so it cannot block install and repair for good).
  - Documented: SE7-9 (secrets in a path stay in the logs; user guide), S12V-5 (the launcher's folder precondition; code comment).
  - Accepted: SE7-4 (one caller with a table test; `plan.go` is in draft 41), SE7-5 (documented results, every caller correct), S12V-1 (a file identity needs a settings schema change; it takes write access to the folder's parent, and S-11 still applies), S12V-4 (no simple file identity of the running image; someone who controls an ancestor junction can swap the program before it starts).
  - Not covered by a unit test, because they need installed services: the stop check of install and repair, and the whole setup rollback (its decision is tested by `TestRetryRestore`).
- Integration of pull requests 40, 39, 41 and 44 (28 Nov 2026), branch `after-rc1-integration`, to be merged after the `v1.0.0-rc.1` tag. Two places needed more than keeping both sides:
  - `winsec`: the link refusal of pull request 44 (SE7-8) moved into `applyDescriptor`, the writer that pull request 40 made `ForceSDDL` and `ForceSDDLUnlessLinked` share;
  - `setup` `rollback`: the stopped-services check of pull request 41 (UPD-1) now also runs before the early return of pull request 44 (CR-7), so a supervisor the service manager started meanwhile does not keep running the version being undone.
  - One test race showed in CI run 46159799035: `waitRestored` looked for the `config.restored` entry as soon as the restored revision was saved, before the entry is written (the audit anchor of SE-13 makes that write slower). The helper now waits for the entry; the program is unchanged.
- **`v1.0.0-rc.1` published** (1 Dec 2026, 08:37:08 UTC) as a pre-release: https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.0-rc.1. Assets: `soireehost.exe`, `SHA256SUMS`, `manifest.json`, `soireehost.cdx.json`, `frontend.cdx.json`; provenance attested.
  - Before publishing: every listed hash matched, the signed manifest's size and hash matched the program, and `gh attestation verify` passed for the tag.
  - VM check (a session the owner chose ran it, in the VM restored to "clean"): passed. A quick share link answered 200 4 min 19 s after opening the installer (limit 5 min); Apps listed 1.0.0-rc.1; uninstall left no service, firewall rule, Apps entry or program file after a restart, and kept the settings. Observed: no icon on the Apps entry, "Unknown publisher" at the prompt, SmartScreen not exercised.
  - `releases/latest/download/manifest.json` answers 404, as expected while only a candidate exists.
- Pull request 45 (the fixes of 40, 39, 41 and 44) merged into `main` as `6cb260c` after the tag.
- Owner's decisions of 3 Dec 2026 (the two questions of `docs/HANDOFF.md` section 4, step 3):
  - ADR-0006, *Audit anchor*: accepted with option 1, the anchor in the DPAPI secrets store as implemented, for 1.0.0. Options 2 (also write the anchor to the Windows event log) and 3 (an HMAC-keyed chain) are not chosen and stay listed in the ADR.
  - The Low findings SE7-4, SE7-5, S12V-1 and S12V-4 are accepted for 1.0 without a fix, for the reasons recorded above (pull request 44).
- Long fuzz run: `fuzz-long.yml`, run 47056179019, started 3 Dec 2026 07:13 UTC from `main` `14ae501`, was cancelled the same day because it held all 20 of the free plan's job slots and left pull request CI queued. Pull request 72 caps the run at 13 parallel jobs, so 7 slots stay free for pull request CI at no cost in time (the 26 targets run in two waves at 20 or at 13).
  - Replacement: run 47126362606 on `main` `d21d8f7` (after all the fixes below) passed: 26 targets × 8 hours, 53 jobs green, no crasher; finished 4 Dec 2026, 06:42 UTC.
- 3 Dec 2026, EN-4 (pull request 70): the owner approved the changed first-run screen, in a comment on the pull request, from its screenshots. EN-1 and EN-4 are done.
- Installed-system tests and findings SF-1 to SF-3 (pull requests 71 and 73, 3 Dec 2026):
  - New tests: `TestSetupStopCheck` (install and repair stop the services before replacing the program; with a supervisor setup may not stop they exit with code 1, change no program file and log "did not stop"), `TestSetupFailurePartway` (a file planted in the data root, DR-8, makes install and repair fail partway; the event log names the file, nothing past the failing step changes, the services run again, and a repair afterwards restores the earlier state exactly) and `TestUpdateRollbackRestoresSystem` (an update killed before the swap then repaired; a new version that fails after its own setup ran, code 22; a rollback blocked by a held file, code 1 with the journal kept, CR-7, finished by the next repair), each compared with a snapshot of the system. This closes the gap noted for the stop check and the setup rollback. CI: a new isolation-job step, and the update step's timeout goes from 30 to 45 minutes.
  - SF-1 (pull request 71): a failed install or repair left SoiréeHost stopped, because they stop all three services and returned on a later error without starting anything; the supervisor's recovery actions cover crashes only, so sites and tunnel stayed offline until a repair succeeded or the PC restarted. Fixed: `requireStopped` returns a `restore` function used by both the failed-stop and the failed-step path; it starts the supervisor again only if a service was running before. One state stays stopped on purpose: an upgrade that fails after the new program was copied (the error says so and to run setup again). ADR-0010 has a note.
  - SF-2 (pull request 71): `stopServices` skipped every service it could not open, so a service that exists but refused full access counted as stopped, and install, repair or apply-update went on to replace files it might still run from (uninstall could purge the data folder under it). Fixed: only a service that is not installed (`ERROR_SERVICE_DOES_NOT_EXIST`) is skipped; any other error fails the stop check, and uninstall keeps the data folder. ADR-0010 has a note.
  - SF-3 (pull request 73): in run 47066271974, `TestApplyUpdate` killed an update after the swap and the following `setup repair` failed with code 1 because another program held a program file open for a moment (most likely an antivirus scan), as `swapIn` and `restoreFiles` renamed each file once. Fixed: `moveProgramFile` retries a rename that fails with a sharing violation or access denied for up to 20 seconds; a file held for good still fails after the wait, with the journal kept for Repair (CR-7). `TestRestoreFilesWaitsForHeldFile` covers both cases.
- CI outage, 3 Dec 2026, about 10:30 to 13:30 UTC: Cloudflare's quick-tunnel service (trycloudflare) answered with timeouts, 429 and 503, and the quick-share tests failed everywhere, `main` included. Our code was not the cause: cloudflared's log showed the requests reaching Cloudflare, and the same code had passed earlier. No test was weakened. See EN-26 in `docs/BACKLOG.md`.
- CI again, 4 Dec 2026: `main`'s CI failed again from 04:15 UTC (runs 47265184557, 47290082330 and 47292211748), always in the quick-share steps. cloudflared's log in each shows the refusals: `quick tunnel provisioning failed with status 429`, often followed by `[10000] Tunnelstore request failed`. Our code was not the cause. Owner's decision of 4 Dec 2026:
  - Fewer links per run. The isolation job used to ask Cloudflare for 5 quick tunnels: the timed first-site step, `TestOutboundTraffic`, `TestQuickShareOverInternet` and `TestTamperedCloudflaredRefused`, each with its own, and the one cloudflared asked for when the last of them put the file back. Now it asks for 3: the first-site step (its own process, measured from a clean install), one shared link (made by `TestOutboundTraffic` while its network trace runs, reused by `TestQuickShareOverInternet`), and the one cloudflared asks for when `TestTamperedCloudflaredRefused` puts the file back. `internal/e2e/quickshare_test.go` has the helpers.
  - An honest skip when Cloudflare refuses. If a test times out waiting for a link and cloudflared's log, written during that wait, holds Cloudflare's refusal for that share (`testutil.QuickTunnelRefusal`: `quick tunnel provisioning failed with status 429` or `503`, with or without Cloudflare's `Tunnelstore request failed` after it, or any `status 429` or `503` line naming Tunnelstore), the test skips with the line quoted and a GitHub `::warning` on the run's summary. The tests after it skip at once. Anything else, such as a timeout with no refusal, a crash or no cloudflared, still fails. The first-site step reports a skip as "First live site NOT MEASURED", never as a pass of the 5-minute check.
  - Lasting fix: tunnel through a named tunnel on the owner's domain, EN-26 in `docs/BACKLOG.md`.
- A domain: the owner has registered one and put it on Cloudflare (reported 4 Dec 2026), so the tunnel-token check with a real hostname can now be done (`docs/HANDOFF.md` section 4).
- `docs/SECURITY_CHECKLIST.md`, rows left Partial settled (3 Dec 2026; CI evidence: `main` `14ae501`, push run 46616256209 of 1 Dec 2026 and scheduled run 47018000646 of 3 Dec 2026, every job green; run 46616256209's Isolation log shows `TestQuickShareOverInternet`, `TestWorkersAreConfined` and `TestFirewallOnInstalledSystem` passing):
  - S-04, S-21: now Pass, every part had evidence.
  - S-03, S-06: now Pass. For the owner to accept: tunnel-token mode with a real hostname is not verified (no domain, decision of 14 Nov 2026; tested against a stand-in for cloudflared; the release notes say so). Neither row's listed tests need a hostname. Settled on 5 Dec 2026: the owner ran the check (see below) and the note is gone.
  - S-73: now Pass. The rc.1 tag run 46600542295 wrote the SBOMs and `SHA256SUMS` (all in the published pre-release) and attested `soireehost.exe` (SHA-256 `1f86735d8415f39a607c73c073244f83b3708cf365ac2b8e4edb75961f95b7de`): GitHub's attestations API returns a SLSA provenance v1 statement built by `release.yml@refs/tags/v1.0.0-rc.1` in that run, and `gh attestation verify` passed on 1 Dec 2026.
  - S-64: stays Partial until the update from rc.1 to 1.0.0 is checked in the VM (`docs/RELEASE_CHECKLIST.md`).
  - The Phase 7 checkbox "Every S-requirement links to a passing test or a recorded manual check" stays open for S-64 alone; the owner's sign-off is also still open, so no `docs/PLAN.md` box changed.
- 5 Dec 2026: the tunnel-token check with a real hostname passed. The owner ran it on a device with `v1.0.0-rc.1` installed, with a hostname on a domain the owner registered (the name is not written in the repository), and reported all five checks passed:
  - A: the site's hostname loaded over HTTPS from a phone on mobile data;
  - B: a second hostname, routed to the same tunnel service but not listed on any site, got SoiréeHost's 404;
  - C: the site showed as online with its permanent address;
  - D: after **Stop serving**, the address stopped serving the site;
  - E: `Get-NetTCPConnection -State Listen`, filtered to the soireehost and cloudflared processes, listed only `127.0.0.1` addresses.
  - `docs/SECURITY_CHECKLIST.md`: S-03 and S-06 record it as a manual check and lose their owner-accept notes. The README, user guide, test plan, plan checkbox, release checklist and hand-over no longer call the mode unverified; the rc.1 release notes stay as they were. Remaining for Phase 7: the owner's sign-off, then `v1.0.0` with the S-64 VM check.
- **Phase 7 complete: the owner signed off on 5 Dec 2026**, on condition that S-64 (one-click update from the previous signed release) passes in the `v1.0.0` VM check: rc.1 installed, the update to 1.0.0 found, installed with one prompt, settings kept. If it fails, 1.0.0 is not published (`docs/RELEASE_CHECKLIST.md`, rollback triggers). The evidence:
  - the 72-hour soak on `03f57bb` passed (99.883% availability outside the recovery windows, no memory or handle growth; 1 Dec 2026, above);
  - the long fuzz run on the final code passed (run 47126362606 on `main` `d21d8f7`, 26 targets × 8 hours, no crasher; 4 Dec 2026);
  - `docs/SECURITY_CHECKLIST.md`: every requirement in scope for 1.0 is Pass or a recorded manual check, except S-64 (Partial until the VM check above); S-17 is out of scope for 1.0, and the rows marked "Planned, post-1.0" belong to the features after 1.0;
  - no high-severity finding open: no Fail row, and the Dependabot, code-scanning and secret-scanning alert lists empty on 5 Dec 2026; the seven Medium findings of the 12 Nov review and UPD-1 fixed (pull request 45), the Low findings fixed or accepted (3 Dec 2026);
  - the owner's checks: the rc.1 VM install and uninstall (1 Dec 2026), the EN-4 first-run screen (3 Dec 2026), and the tunnel-token check with a real hostname (5 Dec 2026).
  - The three Phase 7 boxes in `docs/PLAN.md` are ticked with this condition.

## v1.0.0 (from 5 Dec 2026)

- Preparation (5 Dec 2026): `docs/RELEASE_CHECKLIST.md` cleared of rc.1's ticks and checked again; release notes `docs/release-notes/v1.0.0.md`. Since the S-64 update check needs the release at `releases/latest` (`update.ManifestURL`), which ignores drafts, the checklist now runs it at once after publishing, with marking the release as a pre-release as the rollback.
- Pre-tag checks on the code of `main` `f71febd` (the pull request adding the notes changes only documents), on the owner's PC without administrator rights:
  - `build/build.ps1 -Version 1.0.0`: frontend check (0 errors, 0 warnings), lint, 144 frontend tests, frontend build and bundle check, `soireehost.exe` built; `pecheck`: ASLR, high-entropy ASLR and DEP on;
  - `go vet`, `golangci-lint` (also with `e2e`), `staticcheck`, `gosec`: clean; `govulncheck`: no vulnerabilities; `gitleaks dir`: no leaks; `check-crs.ps1`: CRS 4.31.0 archive and the 28 vendored files match;
  - `go test ./...`: passed, apart from two failures caused by the PC, not the code: `TestImportedOnlyFromTests` once (it walked the repository while another package's `testutil.SiteDir` folder was being removed) and `TestConfigImport` (127.0.0.1:8787 was held by a running `soireehost.exe` outside the test). Both pass on their own or with the port free, and CI on `f71febd` (run 47310343721) is green;
  - Release dry run 47517263843 on `f71febd`: two builds from separate clones matched (S-74), SBOMs, build provenance and the dry-run signed manifest, all green;
  - up to date: Go 1.27.4 (current stable), every direct Go module at its newest version, cloudflared 2026.12.0 and CRS 4.31.0 (both the newest releases); the Dependabot, code-scanning and secret-scanning alert lists empty. `npm audit` lists 9 Low entries for one advisory, GHSA-3924-r96c-gp9w (`minimatch` inside `eslint` and `typescript-eslint`, development only, not in the built frontend), below CI's Moderate bar; `npm outdated` shows minor updates only (TypeScript 7 stays out, as decided in Phase 7).
- **`v1.0.0` released** (5 Dec 2026, 18:03:54 UTC) as the latest full release: https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.0. Tag on `ed3c5c4`; CI run 47520642326 and CodeQL run 47520641888 green on that commit; release run 47524432375 green, the `release` environment approved by the owner. `releases/latest/download/manifest.json` names 1.0.0, channel stable.
  - Draft checks: `SHA256SUMS` matched and `gh attestation verify` passed (the owner's session); in the clean VM the draft installed, showed 1.0.0 in Apps and uninstalled cleanly (no service, firewall rule, Apps entry or program folder after a restart). **One miss:** a quick share site went live 7m22s after Install, against the 5-minute limit. The PC was on battery (40% down to 21%) and the guest in Energy saver; the installer window took about a minute to appear. CI measured 38 s on the same code (run 47520642326). The rerun was not possible: with Memory integrity back on, the VM stalls (its clock lost a minute every 80 s). The owner decided on 5 Dec 2026 not to change the hypervisor and to publish on that basis. Evidence on the owner's PC: `C:\Users\moham\SoireeHost-review-artifacts\v1-vm`.
  - **Upgrade from rc.1 on the owner's PC** (5 Dec 2026, the device used for the tunnel-token check, with a site and the token set): the published `soireehost.exe` offered "Upgrade to 1.0.0" in its window and ran it (event log: "setup install finished; SoiréeHost 1.0.0", 18:06 UTC). `C:\Program Files\SoireeHost` then held the 1.0.0 program and cloudflared plus `soireehost.exe.old-…`; the services restarted on 1.0.0; the owner confirmed the site and the token were kept. This is the installer's upgrade path, not the in-app update.
  - **Owner's decision, 5 Dec 2026:** S-64's in-app path (Check now, then Install update with one prompt) is checked with the update from 1.0.0 to 1.0.1, not from rc.1. S-64 is recorded as Partial until then. The owner's condition for the Phase 7 sign-off is met by this decision, and Phase 7 stands as signed off.
  - Seen, not failures: after an upgrade through the installer window the running tray panel stays on the old version until it is quit and reopened (EN-34); the setup window's heading "SoiréeHost is already installed" shows a focus ring (EN-35).

## 1.0.1 (from 5 Dec 2026)

- Post-Stage 3 review (pull request 79, 5 Dec 2026, `docs/reviews/2026-12-05-post-stage3-review.md`): nothing High or Medium; five Low findings, PR3-1 to PR3-5, and four Info. The owner decided to fix all five Low findings for 1.0.1.
- Pull request 81 fixes them, one commit each, each with a test that fails before its fix:
  - PR3-1: a restore that fails halfway puts back the program it moved aside (`TestRestoreFilesKeepsProgramWhenKeptCopyHeld`);
  - PR3-2: a rollback finished by another version runs the restored version's own `setup repair`, or exits with code 1 asking for Repair (`TestFinishRestoredReportsPendingSteps`, a new isolation subtest); ADR-0010 amended;
  - PR3-3: entries a pre-anchor version (rc.1) appended during an update from it are accepted once and re-anchored (`audit.anchored`, reason `older_version`), with every SE-13 detection kept (`TestAuditAfterRollbackToOlderVersion`, `TestOlderVersionAppendsAccepted`, `TestOlderVersionKeepsDetection`); ADR-0006's *Audit anchor* amended (accepted by the owner on 5 Dec 2026);
  - PR3-4: the supervisor is disabled while an update or rollback changes its files or settings, so a queued recovery restart is refused (a new isolation subtest); what remains is a power cut while it is held, healed by the next setup run;
  - PR3-5: the release tag gate refuses a commit whose every successful CI run skipped the quick-share, S-42 tunnel or first-site check (`build/releasegate`).
- New logo, approved by the owner on 5 Dec 2026 (pull request 80): plum colours, the "SoiréeHost" wordmark and the tagline "Local Hosting Control Center".
- Release preparation (5 Dec 2026, pull request 81, after `v1.0.0` was published and pull request 82 merged): `docs/release-notes/v1.0.1.md` finalised; `docs/RELEASE_CHECKLIST.md` cleared of 1.0.0's ticks and checked again for 1.0.1, with S-64's in-app check (Check now, Install update, one prompt, settings kept) on the owner's 1.0.0 PC at once after publishing.
- Pre-tag checks on the branch of pull request 81 after the merge of `main` (5 Dec 2026, on the owner's PC without administrator rights):
  - `build/build.ps1 -Version 1.0.1`: frontend check, lint, 148 frontend tests, frontend build and bundle check, `soireehost.exe` built; `pecheck`: ASLR, high-entropy ASLR and DEP on;
  - `go vet`, `golangci-lint` (also with `e2e`), `staticcheck`, `gosec`: clean; `govulncheck`: no vulnerabilities; `gitleaks dir`: no leaks; `check-crs.ps1`: CRS 4.31.0 archive and the 28 vendored files match;
  - `go test ./...`: passed, apart from two failures caused by the PC, not the code: `TestConfigImport` (the known local port clash, as for 1.0.0) and `TestBodyLimit` once (the 413 response was cut by a connection reset while the whole suite ran; `internal/worker` is unchanged since `v1.0.0`, and the test passed three times out of three on its own). CI decides;
  - up to date: Go 1.27.4, every direct Go module at its newest version, cloudflared 2026.12.0 and CRS 4.31.0; the Dependabot, code-scanning and secret-scanning alert lists empty.
- After pull request 81 merged (`0833f60`), Isolation on `main` failed twice in three runs (47564744060, 47567883944) in `TestUpdateRollbackRestoresSystem/rollback_retried_after_a_held_file`: the rollback finished by another version (PR3-2) started the restored supervisor, and the restored program's repair then had to stop it while it was still starting, which outlasted its 20-second stop deadline (the failing runs took 30 s longer: the deadline plus the process wait), so it exited 1. The fix leaves the services stopped for that repair, which starts them; a new test hook checks at the handover that they are stopped. A failed child setup's error now carries its last line of output.
- Pull requests merged after `v1.0.0` and before the tag:
  - 80: the new logo (see above);
  - 81: the PR3-1 to PR3-5 fixes and the 1.0.1 preparation (see above);
  - 83: ADR-0006's downgrade amendment accepted by the owner, and the CLAUDE.md status;
  - 84: `minimatch` 11.0.10, which fixes Dependabot alert 5;
  - 85: the rollback regression from PR3-2. After a rollback finished by another version, the services stay stopped until the restored program's repair starts them. CI now builds the test's 1.2.0 with `setuptesthooks`. A run before the fix failed; three runs with the fix passed;
  - 86: the CI build and Isolation jobs start at once, instead of after the Go checks. A run takes about 16 to 17 minutes, against about 28 before.
- **`v1.0.1` released** (published 6 Dec 2026, 2026-12-05T23:46:02Z): https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.1. Annotated tag `v1.0.1` on `f9c3fda` (the merge of pull request 86). Release run 47582233368: every job passed, and the owner approved the `release` environment. `releases/latest/download/manifest.json` names 1.0.1.
  - Draft checks before publishing: `SHA256SUMS` matched for all four files; `gh attestation verify` passed (built by `release.yml` from `refs/tags/v1.0.1`); `manifest.json`, signed with key `229bc25eefe83c4a`, names 1.0.1 and matches the exe's size (120305664 bytes) and SHA-256.
- **S-64 Pass** (6 Dec 2026). The owner ran the in-app update on the PC that runs 1.0.0: Settings, Updates, Check now, then Install update. It installed 1.0.1 with one Windows prompt, and the site, token and settings were kept. The installer upgrade from rc.1 to 1.0.0 (5 Dec 2026) had already kept the site and token. `docs/SECURITY_CHECKLIST.md` records this.
- Open after 1.0.1, seen by the owner on 6 Dec 2026: the title bar and the in-app header show the small-size logo, which looks blocky, while the taskbar shows the full logo. A separate session is fixing this for 1.0.2, in progress.

## 1.0.2 (from 6 Dec 2026)

- Icon matches the full logo at every size (6 Dec 2026): after updating to 1.0.1 the owner saw the blocky pixel-grid mark in the title bar and the control panel's header, and the full drawing in the taskbar, and asked for the taskbar's everywhere. The control panel now bundles `mark.svg`; the program icon's 16, 20, 24 and 32 px images are drawn from the full mark's geometry with the smallest details left out (`mark-tiny`, `mark-small`, `mark-medium`). The tray icons are unchanged. ADR-0018 amended; `docs/design/new-logo/icons-*.png` redrawn. The owner approved the icon sheets (dark and light) and the control panel header (6 Dec 2026, "Approve"); pull request 88.
- EN-34 and EN-35 (6 Dec 2026):
  - EN-34: after an upgrade through the installer window, the open tray panel stayed on the old version (owner's PC, 5 Dec 2026). The installer window and the installed panel use different single-instance locks, so the new panel handed over to the old one and quit. The installer window now ends the user's open panel, unelevated, before it starts the installed one. ADR-0010 amended; tests in `internal/gui/panelstop_test.go`; the check with a real panel is manual.
  - EN-35: the setup window's heading no longer shows a focus ring when the window opens (`h1` and `h2` with `tabindex="-1"` draw none; focus still moves to them). Screenshots in `docs/design/en-34-35/`.
- EN-28, remove a saved tunnel token (6 Dec 2026): found in the owner's tunnel-token check of 5 Dec 2026, when the only way to remove a token was to uninstall with "Also remove settings, the tunnel token and logs". A new control method, `secret.remove`, deletes the token (only `tunnel_token`; the audit anchor and other names are refused), records `secret.remove` with the caller's SID before the delete and refuses the call if that entry cannot be written, then pushes a tunnel plan without a token: the token tunnel stops and sites on the permanent address show as not online, exactly as when no token was ever set; quick shares keep running. It is not a weakening change, so the control panel asks first with its own dialog instead of a server-issued confirmation. Settings shows **Remove token** beside **Replace token** only while a token is saved. ADR-0006 and ADR-0007 amended (proposed). Screenshots in `docs/design/en-28-remove-token/` (dark and light: a token saved, the confirmation, "Token removed.", no token); the owner approved them on 6 Dec 2026 ("Approve both"). Pull request 90; a differential security review of the diff found no high or medium issues and led to two small fixes in the same pull request.
- Release preparation (6 Dec 2026, after pull requests 88, 89 and 90 merged; `main` at `c70901d`, CI and CodeQL green): `docs/release-notes/v1.0.2.md` finalised; `docs/RELEASE_CHECKLIST.md` cleared of 1.0.1's ticks and checked again for 1.0.2, with the owner's in-app update from 1.0.1 (Remove token visible only with a token saved; the panel reopens on 1.0.2) and the EN-34 manual check after publishing. EN-32 moved to the Doctor release, because it is a Doctor check.
- Pre-tag checks (6 Dec 2026, from a `.claude/worktrees` checkout on the owner's PC, without administrator rights):
  - `build/build.ps1 -Version 1.0.2`: frontend check (0 errors, 0 warnings), lint, 153 frontend tests, frontend build and bundle check, program icon, `soireehost.exe` built (sha256 `707866048adec3e54cfcd94aa52f699d64a5b5377b6855a01b07b459e1cc17da`; a local build, not the release build); `pecheck`: ASLR, high-entropy ASLR and DEP on;
  - `go vet`, `golangci-lint` (also with `e2e`), `staticcheck`, `gosec`: clean; `govulncheck`: no vulnerabilities; `gitleaks dir --redact .`: no leaks; `check-crs.ps1`: CRS 4.31.0 archive and the 28 vendored files match;
  - frontend `npm audit`: 0 vulnerabilities;
  - `go test ./...` (run twice): 31 packages passed; the only failure both times was `TestConfigImport` in `internal/supervisor` (the known local port clash in `.claude/worktrees` checkouts, as for 1.0.0 and 1.0.1). CI decides;
  - up to date: Go 1.27.4 (current stable; `go.mod` has no `replace`, `toolchain` or `godebug` line and is unchanged since `v1.0.1`), cloudflared 2026.12.0 and CRS 4.31.0 are the newest releases; the Dependabot, code-scanning and secret-scanning alert lists are empty (GitHub API); `internal/config`, `keys.json` and `MIN_FROM` (`0.1.0`) are unchanged since `v1.0.1`.

- **`v1.0.2` released** (published 6 Dec 2026, 2026-12-06T12:36:00Z): https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.2. Annotated tag `v1.0.2` on `78691a3` (the merge of pull request 91); CI run 47646305073 on that commit passed with no skipped release test. Release run 47647999462: every job passed (Authenticode signing and the dry-run manifest skipped, as designed), and the owner approved the `release` environment. `releases/latest/download/manifest.json` names 1.0.2. No result of the owner's in-app update from 1.0.1 or of the EN-34 check is recorded here (noted 7 Dec 2026, when 1.1.0 was prepared).
## 1.1 (from 6 Dec 2026)

- **Plan (owner, 6 Dec 2026):** the features after 1.0 ship as four smaller releases:
  - 1.1: Doctor (ADR-0012), the MCP server (ADR-0011) and EN-32;
  - 1.2: Tailscale Funnel;
  - 1.3: notifications and password-protected sites;
  - 1.4: backups and the app runner.
- **Doctor made ready for 1.1** (6 Dec 2026, pull request 56):
  - `origin/main` merged into `claude/doctor-build`, by merge rather than rebase because pull request 58 is stacked on it. Only documents conflicted, and the Wails bindings were generated again.
  - **EN-32:** a new panel-side check, `upd.unfinished`. It uses setup's own names, now exported from `internal/setup`, and reports:
    - a stopped update;
    - `.new` or `.failed` program files;
    - a missing Settings > Apps entry;
    - an Apps entry naming another version than the running one.

    Each has Repair as its fix. Repair now removes those leftover files. `.previous` files are not reported, because setup keeps them after every update (S-63).
  - **Installed-system tests** (`internal/e2e/doctor_test.go`, isolation job):
    - a clean install;
    - drift found and fixed by `setup repair`;
    - a stopped supervisor;
    - a network trace showing a Doctor run opens no connection outside loopback.
  - **`code-review` (high):** three findings, fixed.
  - **`differential-review`:** nothing at Medium or above, and one Low hardening.
  - **First Isolation run** (47652905331): every check was OK on the real install except `svc.identity`. Setup applies the worker services' access list without the protected flag, and the comparison expected it. The flag means nothing on a service, so the comparison now ignores the list's inheritance flags.
  - **CI green on `9d59f46`** (run 47669378531): the isolation job passes all four Doctor installed-system tests, and every other job passes. S-76 to S-78 in `docs/SECURITY_CHECKLIST.md` name the run.
  - **Screen:** the owner approved the Doctor screen after the merge, with the new logo in the rail and the EN-32 row ("Approve", 6 Dec 2026; screenshots in `docs/design/doctor-1-1/`). The owner's VM check comes before the 1.1 tag, not before this merge.
  - Details are in ADR-0012, "For release 1.1". Release notes start in `docs/release-notes/v1.1.0.md` (Unreleased).
- **MCP server made ready for 1.1** (6 Dec 2026, pull request 58; based on Doctor's branch until pull request 56 merged, then on `main`):
  - Doctor's branch, which now holds `main` up to 1.0.2, merged into `claude/mcp-server`. Merged, not rebased. Conflicts were in the policy table, the audit actions, Settings and documents only. The MCP audit actions follow main's EN-28 actions, and the Wails bindings were generated again.
  - **Every IPC method classified:** `TestEveryIPCMethodClassified` gives each method on either pipe a class: read, reduce, approvable, panel-only or never. It fails when a method has no class, or when the MCP allow-list or `ApprovableMethods` disagree with the classes. EN-28's `secret.remove` is "never": it is refused on the MCP pipe and as an approval request (`TestMCPRefusesEveryUnapprovableMethod`).
  - **Setup:** uninstall now removes `config\mcp.json` too, so a kept data folder never brings MCP back on. Install and repair already did.
  - **Installed-system tests** (Isolation job): `TestMCPPipeOnInstalledSystem` covers:
    - MCP off after install;
    - the confirmation needed to turn it on;
    - the pipe and its name file refused to a second user;
    - refused calls audited;
    - the role refusing to run elevated;
    - the pipe closed once MCP is off.

    `TestMCPSetupTurnsMCPOff` checks that install, repair and uninstall each turn MCP off.
  - **`code-review` (high):** four findings, all fixed. The serious one: if the "off" setting could not be saved, MCP came back on at the next start. Now the state file is removed instead (`TestMCPOffWhenStateCannotBeWritten`).
  - **`differential-review`:** nothing at Medium or above; two Low notes accepted.
  - **CI:** run 47672216442 green on `2f6aa93`, including the Isolation job with `TestMCPPipeOnInstalledSystem` and `TestMCPSetupTurnsMCPOff`. The first run (47670868402) failed: the setup test held service handles, which kept uninstall from finishing before the reinstall, so the test now holds none and runs after the other setup tests.
  - **Protocol revision:** the 2026-07-28 MCP revision has no `initialize`, so the role now offers only 2025-03-26 to 2025-11-25. A client that speaks both revisions falls back to `initialize`. Support for 2026-07-28 itself is left for later (ADR-0011, build record).
  - **Screen:** the owner approved Settings > Connect an AI app as it is ("Approve as is", 6 Dec 2026; screenshots in `docs/design/mcp-1-1/`). The approval requests show changed settings as raw values. Plain words were offered and kept for later as EN-36 (proposed).
  - **Left before the 1.1 tag:** the owner's VM check and real AI app test (steps in pull request 58).
- **Manual checks before the 1.1 tag** (7 Dec 2026), in the VM "SoireeHost-check" restored to "clean", with build `1.1.0-check`, a local unsigned build of `main` `5fee010` (cloudflared 2026.12.0) rather than a Release dry run build. The owner clicked the panel buttons and the Windows prompts.
  - **Doctor: Pass.** Clean install with one static site and a quick share: 0 problems, 0 notes. The removed firewall rule and the `soireehost.exe.new` file were set up together, shown as two problems and fixed by one Repair; the file was gone and both block rules were back. The stopped service was reported with Repair and the line that it did not answer; Repair brought back 0 problems.
  - **MCP turned off by setup: Pass.** Repair, `setup uninstall` (run from an admin terminal, not Settings > Apps, data kept) and a new install each left `config\mcp.json` absent.
  - **Real AI app (Claude Desktop): not run.** The owner chose to run it later, after the in-app update to 1.1 (steps in pull request 58). Nothing was installed on the PC and no Claude Desktop setting was changed.
  - **Follow-up (wording only):** with the service stopped, Updates shows "Could not check: The web server is not running", although the problem is the SoiréeHost service. The state is as designed; the shared text is misleading there. Fixed the same day, before the 1.1 tag: `upd.unfinished` now gives `no_answer` ("SoiréeHost's service did not answer"), and its Details say the control panel ran it.
- Release preparation (7 Dec 2026, after pull requests 56, 58, 92 and 93 merged; `main` at `a703023`, CI run 47774765418 and CodeQL green): `docs/release-notes/v1.1.0.md` finished (Doctor, EN-32, how to turn MCP on and what it can and cannot do, the known limits: raw values in approval requests until EN-36, MCP revisions 2025-03-26 to 2025-11-25, no real AI app check yet); `docs/RELEASE_CHECKLIST.md` cleared of 1.0.2's notes and checked again for 1.1.0. After publishing: the owner's in-app update from 1.0.2 to 1.1.0 on their PC (Doctor, and the MCP switch Off), then the real AI app check with Claude Desktop on the same PC, which closes S-38 (the owner's choice of 7 Dec 2026; steps in pull request 58).
- Pre-tag checks (7 Dec 2026, from a `.claude/worktrees` checkout on the owner's PC, without administrator rights):
  - release gate (`build/releasegate`, run as `release.yml` runs it) on `main` `a703023`: on `main`, and CI run 47774765418 passed with no skipped release test. The commit to tag is the merge of the preparation pull request, which changes only documents; the tag run checks it again;
  - `build/build.ps1 -Version 1.1.0`: frontend check (0 errors, 0 warnings), lint, 168 frontend tests, frontend build and bundle check, program icon, `soireehost.exe` built (sha256 `5e5c310076b0d05b07ffecba6e6ae0353f2ff0d86975557851af41ac6a880fe3`; a local build, not the release build); `pecheck`: ASLR, high-entropy ASLR and DEP on;
  - `go vet`, `golangci-lint` (also with `e2e`), `staticcheck`, `gosec`: clean; `govulncheck`: no vulnerabilities; `gitleaks dir --redact .`: no leaks; `build/docscheck`: passed; `check-crs.ps1`: CRS 4.31.0 archive and the 28 vendored files match;
  - frontend `npm audit`: 0 vulnerabilities;
  - `go test ./...`: 33 packages passed; the only failure was `TestConfigImport` in `internal/supervisor` (the known local port clash in `.claude/worktrees` checkouts, as for 1.0.0 to 1.0.2). CI decides;
  - up to date: Go 1.27.4 (current stable; `go.mod` has no `replace`, `toolchain` or `godebug` line and is unchanged since `v1.0.2`), cloudflared 2026.12.0 and CRS 4.31.0 are the newest releases; the Dependabot, code-scanning and secret-scanning alert lists are empty (GitHub API); `internal/config`, `keys.json` and `MIN_FROM` (`0.1.0`) are unchanged since `v1.0.2`.
- **`v1.1.0` released** (published 7 Dec 2026, 2026-12-07T08:53:39Z): https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.1.0. Annotated tag `v1.1.0` on `9d3508b` (the merge of pull request 96); CI run 47779834198 on that commit passed. Release run 47782595842: every job passed (Authenticode signing and the dry-run manifest skipped, as designed), and the owner approved the `release` environment. `releases/latest/download/manifest.json`, signed with key `229bc25eefe83c4a`, names 1.1.0; the exe is 120793088 bytes, SHA-256 `d7737215…`. No result of the draft's file, attestation or VM checks is recorded.
- **In-app updates** (7 Dec 2026, the owner's PC; times in UTC from SoiréeHost's audit log). S-64 held across both:
  - 1.0.1 to 1.0.2: `supervisor.start` with version 1.0.2 at 09:01:56;
  - 1.0.2 to 1.1.0: `update.ready` 1.1.0 at 09:05, `supervisor.stop` at 09:06:53 and `supervisor.start` with version 1.1.0 at 09:06:55, audit chain OK. The site `test-site` and the token were kept;
  - MCP was off after the update, as designed. The owner turned it on at 09:09 (`mcp.set`, `weakening: mcp_on`).
- **Real AI app check with Claude Desktop (S-38): Pass** (7 Dec 2026, the same PC; steps in pull request 58). SoiréeHost was added to Claude Desktop's MCP settings.
  - **Status:** Claude read the version (1.1.0), the workers, the tunnel and the site correctly.
  - **Quick share:** Claude's request (`approval.request` for `quickshare.start`, origin `mcp`, 09:17:32) waited under "Waiting for your approval" until the owner clicked Approve. The approved call then failed with outcome `invalid` (`approval.decide`, 09:17:55): `test-site` is turned off, and `quickShareStart` refuses with "Turn the site on before sharing it." That rule is intended. What the check is for held: nothing that exposes more happened without the owner's approval.
  - **Token:** Claude asked for the tunnel token, and SoiréeHost refused.
  - The other asks in pull request 58's table (Doctor, Decline, stopping a share, a firewall change, the switch off) have no recorded result from this run.
  - Two weaknesses seen here are EN-37 (`docs/BACKLOG.md`), proposed for 1.2.
