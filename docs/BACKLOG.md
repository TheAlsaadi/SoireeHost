# Enhancement backlog

General improvements outside the post-1.0 roadmap (ADR-0011 to ADR-0017), which is not repeated here. Nothing on this list is decided or scheduled. All of it waits until after 1.0.0.

Found on 29 Nov 2026 by a read-only pass (search and skimming, nothing run) over `main`. The held pull requests (45, 56 and 58) were not read, so check an item still applies after they merge. Security requirements win over any suggestion here, and screen changes need the owner's approval.

Items are ranked by value over effort. Value: High, Med or Low. Effort: S (a few hours), M (a few days), L (more).

| ID | Problem | Value | Effort |
| --- | --- | --- | --- |
| EN-1 | The Security page says the change history "cannot be rewritten" (done 3 Dec 2026) | High | S |
| EN-2 | Setup adds no Start menu entry | High | S |
| EN-3 | "View history" does not show the change history | High | M |
| EN-4 | First run offers "My own domain" without a way to finish it (done 3 Dec 2026, screen approved by the owner) | High | M |
| EN-5 | Most screens have no component tests | High | M |
| EN-6 | A candidate with no full release reports "Could not reach GitHub" | Med | S |
| EN-7 | Setup failure text sends users to an administrator prompt | Med | S |
| EN-8 | The app does not link to the user guide | Med | S |
| EN-9 | Form errors are not tied to their fields | Med | S |
| EN-10 | The user guide does not say how to collect information for a report | Med | S |
| EN-11 | The generic error says nothing useful | Med | M |
| EN-12 | Activity search covers only the rows already loaded | Med | M |
| EN-13 | Rate and upload limits cannot be changed in the app | Med | M |
| EN-14 | The control panel keeps no log | Med | M |
| EN-15 | Two security packages are below the coverage target | Med | M |
| EN-16 | Start-up times are not recorded | Med | M |
| EN-17 | First run cannot type a port | Low | S |
| EN-18 | Success messages vanish after four seconds | Low | S |
| EN-19 | The chosen folder has no usable accessible name | Low | S |
| EN-20 | Activity does not say when its live updates fail | Low | S |
| EN-21 | Dates and times ignore the Windows format settings | Low | S |
| EN-22 | The user guide has no pictures | Low | M |
| EN-23 | Setup rollback and the stop check have no unit tests | Med | L |
| EN-24 | First run and the site form repeat the same logic | Low | M |
| EN-25 | A few very long files and functions | Low | M |
| EN-26 | CI tests depend on the trycloudflare quick-tunnel service (proposed) | Med | M |
| EN-27 | CI runs the slowest installed tests every time (proposed) | Low | S |
| EN-28 | A saved tunnel token cannot be removed from the app (done 6 Dec 2026, release 1.0.2, screen approved by the owner) | Med | S |
| EN-29 | An audit break cannot be explained or acknowledged (proposed) | Med | M |
| EN-30 | Each audit page re-verifies the whole log under the change lock (proposed) | Low | S |
| EN-31 | The audit log is never archived (proposed) | Low | M |
| EN-32 | Nothing reminds the user of an unfinished update (done 6 Dec 2026, for 1.1) | Med | S |
| EN-33 | CI repeats its test-step PowerShell in nine places (proposed) | Low | S |
| EN-34 | After an upgrade through the installer window, the running panel stays on the old version (done 6 Dec 2026) | Med | S |
| EN-35 | The setup window's heading "already installed" shows a focus ring (done 6 Dec 2026) | Low | S |
| EN-36 | MCP approval requests show changed settings as raw JSON (proposed) | Med | M |
| EN-37 | An AI app's quick share request for a site that is off can only fail, and the app is not told why (proposed for 1.2) | Med | S |

No `TODO`, `FIXME`, `XXX` or `HACK` comments were found in the Go, TypeScript, Svelte or PowerShell sources.

## Items

### EN-1: "cannot be rewritten" is too strong

- **Problem:** `security.audit.what` says the log cannot be rewritten. SE-13 shows that someone who can write the file can rewrite it.
- **Change:** after the SE-13 fix (pull request 45), word the sentence to match what the check really proves. Update the user guide with it.
- **Files:** `frontend/src/lib/i18n/en.ts`, `docs/USER_GUIDE.md`
- **Value / effort:** High / S. **Earliest:** after 1.0.0 (sooner if the owner counts it as part of SE-13).
- **Status:** done on 3 Dec 2026, after pull request 45. `security.audit.what` now says that a changed, removed or cut-off entry is detected and reported and that someone with full control of the PC can still hide changes. The user guide's change-history text and known-issues section, and the static design page, say the same.

### EN-2: No Start menu entry

- **Problem:** after install, the app opens only from the notification area icon, or from a downloaded copy. Users who quit the icon or turn off "Start at sign-in" have no obvious way back.
- **Change:** setup adds an all-users Start menu shortcut and uninstall removes it. Amend ADR-0010 and the install window's list of changes.
- **Files:** `internal/setup/`, `docs/adr/0010-setup-role.md`, `frontend/src/lib/i18n/en.ts`
- **Value / effort:** High / S. **Earliest:** after 1.0.0. The notification work (ADR-0014) also adds a shortcut; do both together.

### EN-3: "View history" does not show the history

- **Problem:** the button on the Security page opens Backups, which lists settings versions. The change history entries are shown nowhere, although `audit.list` returns the chain report.
- **Change:** a read-only, paged list of entries, shown as text through `VisibleText`. Until then, rename the button.
- **Files:** `frontend/src/screens/Security.svelte`, `frontend/src/lib/api.ts`, `internal/supervisor/control.go`
- **Value / effort:** High / M. **Earliest:** after 1.0.0.

### EN-4: First run and "My own domain"

- **Problem:** the choice is disabled until a token is set, and the screen has no way to set one. With a token, the site is saved with no hostname, so it is not online.
- **Change:** link to the token settings from step 2, and ask for the hostname before "Go live".
- **Files:** `frontend/src/screens/FirstRun.svelte`, `frontend/src/lib/i18n/en.ts`
- **Value / effort:** High / M. **Earliest:** after 1.0.0.
- **Status:** done on 3 Dec 2026, before the owner's approval of the changed screen (before and after screenshots in `docs/design/en-4-first-run/`). Step 2 explains the locked choice and links to Settings, with a way back to the same step; a hostname is asked for before "Go live" and saved with the site. Component tests: `frontend/src/screens/FirstRun.test.ts`.

### EN-5: Screens without tests

- **Problem:** only Activity and the setup window have component tests. Sites, site detail, site form, first run, Settings, Security and Backups have none.
- **Change:** tests with the existing fake API, starting with the confirmation flow, form validation and the token field being cleared.
- **Files:** `frontend/src/screens/`, `frontend/src/lib/fake.ts`
- **Value / effort:** High / M. **Earliest:** after 1.0.0.

### EN-6: Misleading update message on a candidate

- **Problem:** with no full release published, the check reports a network problem (a known behaviour in the rc.1 notes).
- **Change:** give "no release found" its own problem code and sentence.
- **Files:** `internal/update/`, `internal/supervisor/update.go`, `frontend/src/lib/setup.ts`, `en.ts`
- **Value / effort:** Med / S. **Earliest:** after 1.0.0.

### EN-7: Unhelpful setup failure text

- **Problem:** `setup.code.1` says to run setup from an administrator prompt to see why.
- **Change:** point to Event Viewer and the `SoireeHost Setup` source.
- **Files:** `frontend/src/lib/i18n/en.ts`
- **Value / effort:** Med / S. **Earliest:** after 1.0.0.

### EN-8: No help link

- **Problem:** the known links are the project page, the security policy and two Cloudflare pages. None opens the user guide or its troubleshooting section.
- **Change:** add a fixed "user guide" link, ideally for the installed version's tag, in Settings and next to problem states.
- **Files:** `internal/gui/local.go`, `frontend/src/screens/Settings.svelte`, `en.ts`
- **Value / effort:** Med / S. **Earliest:** after 1.0.0.

### EN-9: Form errors and assistive technology

- **Problem:** the site form shows one message at the bottom. The field is not marked invalid or focused.
- **Change:** set `aria-invalid` and `aria-describedby` on the field and move focus to it.
- **Files:** `frontend/src/screens/SiteForm.svelte`
- **Value / effort:** Med / S. **Earliest:** after 1.0.0.

### EN-10: Reporting a problem

- **Problem:** the guide asks for versions and steps but does not say where the logs are, who can read them, or what to remove before sharing (paths, hostnames, visitor addresses).
- **Change:** a short section in the guide.
- **Files:** `docs/USER_GUIDE.md`, `SECURITY.md`
- **Value / effort:** Med / S. **Earliest:** after 1.0.0.

### EN-11: Generic errors

- **Problem:** many actions fall back to "Something went wrong. Try again." when the error carries no message.
- **Change:** a fallback per action that says what did not happen and where to look.
- **Files:** `frontend/src/screens/*.svelte`, `frontend/src/lib/errors.ts`, `en.ts`
- **Value / effort:** Med / M. **Earliest:** after 1.0.0.

### EN-12: Activity search

- **Problem:** the text filter runs over loaded rows only, so an older match looks like "no requests". The typed text is lower-cased, but the host is compared as logged.
- **Change:** send the search to the supervisor with a length limit, or say that only loaded rows are searched. Compare the host without regard to case.
- **Files:** `frontend/src/screens/Activity.svelte`, `internal/ipc/control.go`, `internal/logread/`
- **Value / effort:** Med / M. **Earliest:** after 1.0.0.

### EN-13: Limits have no controls

- **Problem:** the Security page says 300 requests a minute "unless you change it for a site", but the site form has no rate or upload field.
- **Change:** add the fields, with the existing confirmation for weaker values, or change the sentence.
- **Files:** `frontend/src/screens/SiteForm.svelte`, `en.ts`
- **Value / effort:** Med / M. **Earliest:** after 1.0.0.

### EN-14: No control panel log

- **Problem:** the panel writes no log, so a failed window, tray or binding call leaves nothing to look at.
- **Change:** a small, size-capped per-user log with fixed fields and no secrets or visitor data (S-18, S-40).
- **Files:** `internal/gui/`, `internal/redact/`
- **Value / effort:** Med / M. **Earliest:** after 1.0.0.

### EN-15: Coverage floors

- **Problem:** `internal/ipc` (floor 80) and `internal/secrets` (floor 83) sit below the plan's 85% (GOE-5).
- **Change:** test the missing error paths and raise the floors.
- **Files:** `build/check-coverage.ps1`, the two packages
- **Value / effort:** Med / M. **Earliest:** after 1.0.0, if the Phase 7 sign-off leaves it open.

### EN-16: Start-up times

- **Problem:** nothing records how long the services take to be ready or the first window takes to show, so a slowdown (for example from loading the firewall rules) would go unnoticed.
- **Change:** log time-to-ready once per start and report it from the installed-system tests before tuning anything.
- **Files:** `internal/supervisor/`, `internal/worker/`, `internal/waf/`, `internal/e2e/`
- **Value / effort:** Med / M. **Earliest:** after 1.0.0.

### EN-17: First run port entry

- **Problem:** first run offers only the list of listening ports; "Add site" also accepts a typed port.
- **Change:** share the port field between the two.
- **Files:** `frontend/src/screens/FirstRun.svelte`, `SiteForm.svelte`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0.

### EN-18: Short-lived success messages

- **Problem:** success toasts close after 4 seconds, which can be too short for screen reader or magnifier users. Errors stay.
- **Change:** pause on hover and focus, or lengthen the time.
- **Files:** `frontend/src/lib/state.svelte.ts`, `frontend/src/components/Toasts.svelte`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0.

### EN-19: Folder path labelling

- **Problem:** the site form puts `aria-labelledby` on a plain `span`, which screen readers may ignore, and first run gives the path no label.
- **Change:** use a labelled read-only output tied to the "Choose folder" button.
- **Files:** `frontend/src/screens/SiteForm.svelte`, `FirstRun.svelte`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0.

### EN-20: Silent live updates

- **Problem:** a failed poll is ignored while the page still says "Updates every 2 seconds". The status line covers only a service that does not answer.
- **Change:** show that updates have stopped after a few failures.
- **Files:** `frontend/src/screens/Activity.svelte`, `en.ts`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0.

### EN-21: Date and time format

- **Problem:** times are always formatted as `en-GB`.
- **Change:** keep English words but follow the user's date order and clock, or record this as a decision.
- **Files:** `frontend/src/lib/status.ts`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0.

### EN-22: Pictures in the guide

- **Problem:** a first-time user cannot compare the guide with what is on screen.
- **Change:** a few screenshots with made-up data: the install window, first run, a site's details.
- **Files:** `docs/USER_GUIDE.md`, `docs/design/`
- **Value / effort:** Low / M. **Earliest:** after 1.0.0.

### EN-23: Setup rollback tests

- **Problem:** the whole setup rollback and the stop check of install and repair have no unit test (noted in the hand-over).
- **Change:** put the service and file operations behind a small interface and test failures at each step. System tests stay on CI or a virtual machine.
- **Files:** `internal/setup/setup_windows.go`, `update_windows.go`
- **Value / effort:** Med / L. **Earliest:** after 1.0.0.

### EN-24: Repeated panel logic

- **Problem:** first run and the site form each build a whole site object and handle errors their own way, and many screens repeat the same try, toast and busy pattern.
- **Change:** one function for a new site with defaults, and one helper for running an action.
- **Files:** `frontend/src/screens/`, `frontend/src/lib/`
- **Value / effort:** Low / M. **Earliest:** after 1.0.0.

### EN-25: Long files and functions

- **Problem:** `update_windows.go` and `setup_windows.go` are about 700 lines each and `supervisor/control.go` about 650. `gui.Run`, `winsec.StartConfined` and `ipc.RunAgent` exceed 100 lines.
- **Change:** split by task when next changing them, with tests first. No rewrite for its own sake.
- **Files:** those named above
- **Value / effort:** Low / M. **Earliest:** after 1.0.0.

### EN-26: CI tests through a real named tunnel (proposed)

- **Problem:** the quick-share tests need Cloudflare's free quick-tunnel service (trycloudflare). On 3 Dec 2026 it answered with timeouts, 429 and 503 for about three hours and those tests failed on every branch, `main` included, though the code was fine.
- **Change:** run those tests through a real named tunnel on a domain the owner registered, using a tunnel token kept as a GitHub secret, so CI does not depend on trycloudflare. Secret handling: the token never appears in logs (masked, never echoed, never passed on a command line that is logged) and is not available to fork pull requests (they run without it and skip those tests). It is a new CI secret and a standing tunnel, so it needs the owner's decision first.
- **Until then:** on 4 Dec 2026 the owner decided on fewer quick tunnels per CI run (5 down to 3) and an honest skip, with a GitHub warning, when Cloudflare answers 429 or 503 (`docs/HISTORY.md`, Phase 7). That keeps `main` green during an outage but proves nothing on the runs that skip; this item is the lasting fix, and the domain the owner put on Cloudflare (4 Dec 2026) makes it possible.
- **Files:** `.github/workflows/ci.yml`, `internal/e2e/`
- **Value / effort:** Med / M. **Earliest:** after 1.0.0. Proposed, not decided.

### EN-27: Slowest installed tests only where needed (proposed)

- **Problem:** the installed-system tests added on 3 Dec 2026 (the setup stop check, failure partway and update rollback) make the isolation job longer; the update step's timeout went from 30 to 45 minutes.
- **Change:** run the slowest of them only when setup, update or service code changed, and always on `main` and before a release, so pull request CI stays fast.
- **Files:** `.github/workflows/ci.yml`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0. Proposed, not decided.

### EN-28: Remove a saved tunnel token (done)

- **Problem:** the app can only replace a saved tunnel token. The only way to remove it is to uninstall with "Also remove settings, the tunnel token and logs". Found in the owner's tunnel-token check of 5 Dec 2026.
- **Change:** a **Remove token** button in Settings, with a confirmation, recorded in the change history. Screen change: needs the owner's approval.
- **Files:** `frontend/` (Settings), `internal/ipc`, `internal/supervisor`, `internal/secrets`
- **Value / effort:** Med / S. **Earliest:** after 1.0.0.
- **Status:** done on 6 Dec 2026 for release 1.0.2, pull request 90; the owner approved the screen on 6 Dec 2026 ("Approve both"; screenshots in `docs/design/en-28-remove-token/`). A new control method, `secret.remove`, deletes the token's `.bin` and `.json` pair, records `secret.remove` with the caller's SID before the delete (refused if it cannot be recorded), and pushes a tunnel plan without a token, so the token tunnel stops and sites on the permanent address show as not online, as if no token had been set; quick shares keep running. Settings shows **Remove token** beside **Replace token** only while a token is saved, and asks first in a dialog. ADR-0006 and ADR-0007 amended. Tests: `secrets` `TestRemoveDeletesThePair`, `supervisor` `TestSecretRemove*` and `TestConcurrentSecretRemoves`, `tunnel` `TestLauncherStopsTokenTunnelWhenTokenRemoved`, `frontend/src/screens/Settings.test.ts`.

### EN-29: Explain an audit break (proposed)

- **Problem:** once the change history reports a break, it reports it for good, and the Security page cannot say why. The anchor (SE-13) also reports a break after a crash or power loss in the middle of a write, and after a version that predates the anchor (`v1.0.0-rc.1`) has run on the same log (review finding PR3-3; from 1.0.1 only a hand downgrade to rc.1 still does this, pull request 81). The owner cannot tell those causes from tampering, so a lasting false alarm teaches them to ignore the real one.
- **Change:** show each break with its likely cause from the log itself: the last entry before the break, any `supervisor.start` entry with no `supervisor.stop` before it (a crash), and the version that wrote the entries after the anchor. Offer an "I have checked this" action that records an audited `audit.acknowledged` entry naming the break, without hiding it. Screen change: needs the owner's approval, and ADR-0006 needs a note.
- **Files:** `internal/audit`, `internal/supervisor`, `frontend/` (Security page)
- **Value / effort:** Med / M. **Earliest:** after 1.0.0. Proposed, not decided.

### EN-30: Verify the change history incrementally (proposed)

- **Problem:** every page of the change history re-reads and re-hashes the whole log while holding the lock that every change waits on (review finding PR3-6). The log is never rotated, so this slows down over the years.
- **Change:** keep the last verified offset, sequence and hash in memory and verify only what was added since; re-verify the whole file at start and on request.
- **Files:** `internal/audit`, `internal/supervisor/control.go`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0. Proposed, not decided.

### EN-31: Archive old change history (proposed)

- **Problem:** `logs\audit\audit.log` only grows. The anchor names its newest entry only, so a plain rotation would look like entries cut off the front.
- **Change:** archive the log in closed, chained segments (each new segment starts with an entry naming the previous segment's last sequence and hash), keep the segments read-only, and let the anchor stay on the open one. Needs an ADR-0006 amendment.
- **Files:** `internal/audit`, `docs/adr/0006-supervisor-ipc-and-stores.md`
- **Value / effort:** Low / M. **Earliest:** after 1.0.0. Proposed, not decided.

### EN-32: Doctor reports an unfinished update (done 6 Dec 2026, for 1.1)

- **Problem:** an update that could not finish its rollback leaves the journal at `rolling_back`, `.previous` or `.failed` files in the program folder, and a "run Repair" message the user may have closed (review findings PR3-1 and PR3-2). Nothing reminds them later.
- **Change:** a Doctor check (ADR-0012) for a journal, `.previous`, `.failed` or `.new` file in the program folder, and for an Apps entry version that differs from the running version, each with "Run Repair" as its fix.
- **Files:** the Doctor check list (pull request 56), `internal/setup` (shared names)
- **Value / effort:** Med / S. **Earliest:** with Doctor, after 1.0.0. Proposed, not decided.
- **Done (6 Dec 2026, pull request 56, for 1.1):**
  - Doctor's `upd.unfinished` check runs in the control panel, with setup's own names.
  - `.previous` files are left out: setup keeps them after every finished update (S-63).
  - Repair now removes `.new` and `.failed` leftovers, so its fix clears the finding.
  - See ADR-0012, "For release 1.1".

### EN-33: One script for the CI "did the test run" checks (proposed)

- **Problem:** nine steps in `.github/workflows/ci.yml` repeat the same PowerShell: run `go test -v`, turn the failing lines into an annotation, and, in three of them, fail if a named test did not print `--- PASS`. The other six have no such check, and a copy that drifts could let a test that never ran pass.
- **Change:** a `build/run-e2e.ps1 -Run <regexp> -Require <test names>` used by every such step, with a unit test for its matching.
- **Files:** `.github/workflows/ci.yml`, `build/`
- **Value / effort:** Low / S. **Earliest:** after 1.0.0. Proposed, not decided.

### EN-34: Upgrade through the installer window leaves the old panel running (done)

- **Problem:** found on the owner's PC, 5 Dec 2026: after "Upgrade to 1.0.0" from rc.1 the services ran 1.0.0, but the tray panel already open stayed on the old version until the owner quit it from the tray and reopened it.
- **Change:** setup closes or restarts a running panel after an upgrade, or tells the user to quit and reopen it.
- **Files:** `internal/setup`
- **Value / effort:** Med / S. **Earliest:** 1.0.1.
- **Status:** done on 6 Dec 2026 for 1.0.2. The installer window held a different single-instance lock from the installed panel's, so the new panel handed over to the old tray panel and quit; the in-app update never hit this because the panel that raised the prompt is the one that exits. After a successful install or upgrade the installer window now ends the user's open panel, unelevated and in the user's session, and then starts the installed one. No screen text changed. ADR-0010 amendment; tests in `internal/gui/panelstop_test.go`; the real-panel check is manual (`docs/RELEASE_CHECKLIST.md`).

### EN-35: A focus ring on the setup window's heading (done)

- **Problem:** the heading "SoiréeHost is already installed" shows a visible focus ring although it is not interactive.
- **Change:** do not give the heading focus, or give it no ring (check how focus is moved when the window opens).
- **Files:** the setup window in `frontend/src`
- **Value / effort:** Low / S. **Earliest:** 1.0.1.
- **Status:** done on 6 Dec 2026 for 1.0.2. Focus still moves to the heading when a screen opens, so a screen reader reads it, but `h1` and `h2` with `tabindex="-1"` no longer draw the ring (`styles/app.css`): Chromium matches `:focus-visible` for script focus on a page that opened before any click. Buttons and fields keep theirs. The first-run steps use the same headings. Component test in `SetupWindow.test.ts`; before and after screenshots, light and dark, in `docs/design/en-34-35/`.

### EN-36: MCP approval requests in plain words (proposed)

- **Problem:** an AI app's request to change a site shows the changed settings as raw JSON in Settings, for example `firewall = {"mode":"off","paranoia_level":1}`. The values are all there, as ADR-0011 section 5 asks, but a user who does not read JSON may not see that it turns the firewall off.
- **Change:** build the approval sentence from the panel's own words for each setting (for example "Firewall: off (was Block)", "Proxy target: 127.0.0.1:8080"), keep the values exact, and keep the whole call shown somewhere for those who want it. The supervisor's summary would then carry structured fields, not one sentence. Screen change: needs the owner's approval.
- **Files:** `internal/supervisor/approvals.go`, `internal/ipc/mcp.go`, `frontend/src/screens/Settings.svelte`, `frontend/src/lib/i18n/en.ts`
- **Value / effort:** Med / M. **Earliest:** after 1.1. Proposed, not decided. The owner approved the 1.1 screen with the raw form ("Approve as is", 6 Dec 2026).

### EN-37: A doomed MCP request is accepted, and its failure has no reason (proposed)

- **Problem:** seen in the check with Claude Desktop (7 Dec 2026, S-38):
  - a quick share request for a site that is turned off is accepted and shown to the owner, so approving it can only fail ("Turn the site on before sharing it.");
  - after an approved call fails, `approval_status` tells the AI app only `failed`, not why.
- **Change:**
  - refuse the request up front with the same reason, and keep the check when the owner approves, because the site can be turned off in between;
  - return the reason of a failed approval through `approval_status`: a closed-set code or the supervisor's own sentence, never a secret or strangers' text (S-39).
- **Files:** `internal/supervisor/approvals.go`, `internal/ipc/mcp.go`, `internal/mcp/tools.go`
- **Value / effort:** Med / S. **Earliest:** 1.2. Proposed, not decided.
