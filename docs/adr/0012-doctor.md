# ADR-0012: Doctor, fixed checks with plain answers and confirmed fixes

**Status:** Accepted (owner, 28 Nov 2026; design only, built after 1.0.0, first item on the roadmap after 1.0)
**Date:** 28 Nov 2026
**Deciders:** Owner

## Context

Doctor is the first feature after 1.0 (plan section 9, owner decisions of 17 and 21 Nov 2026). The plan describes it as checks across the whole app that name a problem in plain words and offer a fix, building on each site's health line. Its examples are:

- an app port not answering;
- the tunnel down;
- a changed `cloudflared.exe`;
- the firewall blocking a site's own traffic;
- risky files found by the exposure check.

A fix goes through the same confirmations as the rest of the panel (S-32). There is no AI: the owner dropped the AI assistant on 17 Nov 2026, so every check is a fixed rule written in code, and every message comes from the catalogue.

What already exists, and what Doctor builds on:

- **`status.get`** reports each worker's state, restarts and cleaned last error (DR-6); the tunnel state, connection counts, whether a token is set, and `repair_needed` (S-23); the update state with a closed-set problem code; `audit_ok`; the config note written when the supervisor restored the last good settings (S-41); and plain warnings.
- **`audit.list`** returns the chain check report (S-36). **`firewall.events`** and **`access.list`** page through the logs. **`config.get`** and **`config.history`** return the settings and their revisions.
- The supervisor already checks the folder ACLs at every start (S-22) and refuses to run if one is wrong, and checks `cloudflared.exe`'s hash before every launch (S-23).
- Weakening calls return `confirmation_required` with a single-use token bound to the caller, the method, the parameters and the sentences shown (ADR-0009, SE-27). Every changing call writes an audit entry (`Supervisor.record`).
- The elevated setup role's `repair` re-runs every install step except the copy: cloudflared, firewall rules, folders and their descriptors, services and their descriptors (ADR-0010). The panel's Repair button raises the Windows prompt for it.

What is missing is one place that runs all of these together, explains each answer in words, and puts the right next step beside it. Some state is not observable today: the services' identities and descriptors after install, the folder ACLs after start, the firewall block rules, free disk space, and the exposure state of folders that are already live.

Constraints:

- Security requirements win over features (rule 3). Doctor adds no elevated surface, no new outbound connection (S-42), no port (rule 6), and no method that takes a command or a path (S-31).
- Doctor must not touch rc.1 or 1.0.0. It ships as an ordinary signed update after 1.0.0.
- Nothing paid; no new dependency unless it earns its place (rule 5).

## Decision

### 1. One read-only method, fixes through methods that already exist

- **The supervisor gets one new control method, `doctor.run`.** It has no parameters, runs every check, and returns a list of results. It changes nothing on disk, in the config or in Windows, and writes no audit entry, like the other reads. In the per-method policy table (ADR-0009, SE-29) it is `Read`.
- **Doctor has no fix method of its own.** Each result that has a fix names it as an existing control call with its exact parameters, or as Repair. The control panel makes that call the way every other screen does: the same binding, the same validation in the supervisor, the same `confirmation_required` step for a weakening call, and the same audit entry. A Doctor fix cannot do anything the panel cannot already do somewhere else.
- **Repair is the only elevated step**, and it is the existing one: the panel's Repair button, the Windows prompt, `setup repair` from the installed binary only (ADR-0010). Doctor does not start setup with any other command or argument.

### 2. The checks

Each check has a fixed id, a group, a state and, when it has one, a fix. States:

- **OK**: as it should be.
- **Note**: a choice the user made that lowers protection or reach, shown so it is not forgotten (for example, a site with the firewall Off).
- **Problem**: something is broken or not as setup left it.
- **Could not check**: the check itself failed or timed out. This is never shown as OK.

The thresholds marked "measured at build time" are set from measurements then and recorded in this ADR.

| Group | Check (id) | What it reads | Problem when | Fix |
| --- | --- | --- | --- | --- |
| Services | `svc.supervisor` | Service state from the service manager (any user may query, S-20). Run by the panel itself | Not running, or the pipe does not answer | Repair |
| Services | `svc.workers` | `status.get` worker states, restarts and DR-6 detail | A worker is stopped while it should run, or has restarted more than a set number of times in the last hour (measured at build time) | Explain only; the message quotes the cleaned detail as the worker's own words (DR-6) |
| Services | `svc.identity` | Each of the three services' configuration: account `NT SERVICE\<name>`, restricted service SID, required privileges, quoted binary path in the install folder, start type, and the service descriptor compared with the SDDL setup applies (S-20, S-21) | Any field differs | Repair |
| Folders | `fs.acl` | The same check the supervisor runs at start (S-22), run again now over every folder in the plan's section 4 table: not a link or junction, the expected owner, no unexpected writer | Any folder differs | Repair |
| Folders | `fs.binaries` | `cloudflared.exe` hash (S-23), and the installed `soireehost.exe` path | `repair_needed`, or the file is missing | Repair |
| Firewall | `fw.block_rules` | The two Windows Firewall block rules setup adds (S-02): present, enabled, inbound, Block, and naming the installed program. Read only, without starting a process; how (the registry rule store or the firewall's own API) is measured at build time, with no new dependency if possible | A rule is missing or differs | Repair |
| Tunnel | `tun.state` | `status.get` tunnel state and connection counts | Tunnel-token mode with no token; a tunnel that should run has no connection for longer than a set time (measured at build time) | Token missing: open Settings at the token field. Down: explain (no internet, token revoked) |
| Tunnel | `tun.offline` | The offline switch | On (a Note) | "Go online" through `tunnel.set_offline` |
| Sites | `site.health` | Each site's health line, as today: a proxy port not answering on loopback, a static folder missing | The line reports a problem | Explain; for a missing folder, open the site |
| Sites | `site.exposure` | The exposure check, run again over each live static site with the existing time limit (ADR-0008) | Risky files found, such as `.env` or a private key | "Stop serving" through `site.set_enabled` (off) |
| Protection | `prot.waf` | Each site's firewall mode (S-14) | Detect only or Off (a Note) | "Turn on blocking" through `site.put` with Block mode |
| Protection | `prot.own_traffic` | The firewall events of the last 24 hours: one rule blocking a large share of a site's requests from many different clients (thresholds measured at build time) | The pattern is seen | Explain only, with a link to Activity filtered to that site and rule (decision 3) |
| Protection | `prot.weakened` | LAN targets, removed or weakened headers, directory listing, `/.well-known/` (the exceptions the Security screen lists) | Present (a Note) | Explain; open the site |
| Updates | `upd.health` | `status.get` update state | `failed` with a problem code; `interrupted`; `off` (a Note); no successful check for more than a set number of days while on | Failed: "Check now" through `update.check`. Interrupted: Repair (S-63). Off: "Turn on" through `update.set_check` (turning it on needs no confirmation) |
| Records | `audit.chain` | `audit.list` chain report (S-36) | A break, or an entry that could not be written | Explain only. A broken chain is evidence and is never rewritten |
| Records | `cfg.valid` | The stored settings validated again (S-41, pure validation), and the config note | Validation fails, or the supervisor restored the last good settings | Explain; open Backups, where Restore is the existing confirmed call |
| System | `sys.disk` | Free space on the volume that holds `%ProgramData%\SoireeHost` | Below a set amount (measured at build time; logs rotate with a cap, S-18, so the cause is usually elsewhere) | Explain only |
| System | `sys.outbound` | The outbound connections list (S-42) | Never a Problem; shown so the user sees Doctor added none | None |

Not checked, on purpose:

- **Reaching a site from the internet.** That needs a request out to the public address, a new outbound connection (S-42). Doctor judges the tunnel from cloudflared's own connection counts and the site from a loopback check, nothing else.
- **Anything that needs administrator rights to read.** If a fact can only be read elevated, Doctor says "Could not check" and Repair puts it right; it never asks for elevation to look.
- **The contents of a site's files beyond the existing exposure check.** Doctor does not scan for malware or read file contents.

### 3. Which checks get a fix

- **A fix that only lowers exposure or restores a protection** gets a button: stop serving a site, turn blocking on, turn the update check on, go back to how setup left the system (Repair). These are what setup or the user already chose, put back.
- **A fix that would weaken a protection is not offered as a button.** For example, the firewall blocking a site's own traffic: the cure is Detect only, Off or a rule exclusion, all of which weaken the site. Doctor explains and opens the site's firewall setting; the user makes the change there, with its normal confirmation. Owner decision 3 (28 Nov 2026).
- **Explain only** where no safe automatic step exists: a broken audit chain, a failing worker, low disk space, a tunnel down because the network is down.
- **"Go online"** exposes sites again. It is offered only because the offline switch is the user's own choice and the panel already offers it; it shows the panel's normal confirmation like any other Doctor fix.
- There is **no "Fix all"**. Each fix is one call the user chose.

### 4. Where each check runs, and with what rights

| Runs in | Account | Checks | Why there |
| --- | --- | --- | --- |
| Supervisor (`doctor.run`) | `NT SERVICE\SoireeHost`, no administrator rights | Everything except `svc.supervisor` | It already holds this state, can query its workers' services (S-20), can read the folders it checks at start (S-22), and does all validation (S-31) |
| Control panel | The signed-in user, not elevated | `svc.supervisor`: the service state from the service manager, and whether the control pipe answers | These must work when the supervisor is down, which is exactly when `doctor.run` cannot answer |
| Web worker, tunnel launcher | Unchanged | None | Doctor adds nothing to the roles that handle internet traffic |
| Setup (`repair`) | The signed-in user, elevated by the Windows prompt | None; it is only the existing fix | No new elevated surface |

- **No new role and no new pipe.** `doctor.run` is on the control pipe with its ACL (S-30) and caller check.
- **Bounded.** The whole run has a time limit (10 seconds as a starting point, measured at build time), each check its own; a check that runs out says "Could not check". At most one run happens at a time; a second call while one runs gets the same result, and calls are limited to one run every few seconds per caller.
- **The exposure re-scan** reuses the existing time-limited scan and its caps (ADR-0008, CR-5 and CR-6 apply to it as they do today).
- **The web worker's logs** are read through the existing readers with their limits (`internal/accesslog`, `internal/fwevent`, `internal/logread`), never parsed afresh.

### 5. Security

- **Every fix goes through the normal flow.**
  - The panel first shows a dialog naming exactly what the fix will do, using the same sentences the target screen uses, and runs nothing on one click.
  - A weakening call then gets the supervisor's `confirmation_required` step and its token (S-32, SE-27). The token is bound to the method and parameters, so a Doctor result cannot carry a pre-approved change.
  - The change writes the same audit entry it writes from any other screen.
  - Repair raises the Windows prompt as it does today.
- **What Doctor must never do:**
  - change anything during a check, or fix anything without the user pressing the button for that one fix;
  - weaken a protection, silently or otherwise, as a fix (section 3);
  - open a network connection other than loopback checks of the user's own configured ports;
  - start a process, ask for elevation to read, or add a method that takes a command or a path (S-31);
  - put a secret, a token, a pipe name, or anything the logs mask into a result (S-18, S-35, S-40);
  - rewrite or "repair" the audit log or the config history;
  - turn off a check that keeps failing; a check stays on.
- **Results are closed-set data.** A result is the check id, the state, a closed-set reason code, a few named parameters, and the fix as a method name plus parameters from a fixed list. The supervisor writes no sentences into it. Parameters that come from outside are the names the panel already shows (site names, folder paths, hostnames, rule ids) and the DR-6 detail; the panel renders them as text through `VisibleText` (S-34). Free text from strangers, such as paths and user agents from the logs, is never put in a result: `prot.own_traffic` reports a rule id and counts.
- **The fix list is fixed in the supervisor.** The panel accepts a fix only if its method is on Doctor's fix list, and then calls it as it would from the screen it belongs to. A result naming another method is shown as "Could not check".

Security requirements, added to plan section 5.4 when the owner accepted them (28 Nov 2026). They take the numbers after the highest in the plan (S-75); S-37 to S-39 are proposed for MCP in ADR-0011.

- **S-76** Doctor's checks are read-only. `doctor.run` changes nothing, writes no file, opens no connection beyond loopback checks of the user's own configured ports, starts no process, and needs no rights beyond those of the role running it. No Doctor check runs elevated.
- **S-77** Every Doctor fix is an existing control call or the existing Repair, chosen one at a time by the user. It shows what it will do before it runs, takes the normal S-32 confirmation when it weakens, and writes the normal audit entry. Doctor offers no fix that weakens a protection, and no "fix all".
- **S-78** Doctor results are closed-set codes with bounded parameters. They never contain a secret, a masked value, a pipe name or strangers' log text, and the control panel renders every parameter as text.

S-76 and S-77 also cover the MCP server's use of Doctor (ADR-0011): its "Doctor's checks" read tool is `doctor.run`, and any fix an AI asks for follows ADR-0011's split, so a weakening one is only an approval request.

### 6. Plain-language messages

- Every string is a key in `frontend/src/lib/i18n/en.ts` (rule 23), named `doctor.<check id>.<reason code>.title`, `.body` and `.action`, plus `doctor.fix.<fix id>` for the button and `doctor.state.<state>` for the state word. A missing key fails the frontend tests.
- Following the catalogue's rules and `design:ux-copy`: the title says what is wrong in the user's terms ("Port 3000 is not answering", not "Error"); the body says why it matters and what to do next, in one or two short sentences; buttons are verbs; no exclamation marks; no blame.
- A Note says what the choice means, without nagging: "The firewall is off for Blog. Requests reach it without inspection."
- Technical detail (rule names, service names, the DR-6 detail) goes under a "Details" toggle, labelled by where it came from.
- English only, as decided for version 1 (15 Nov 2026); keys and `{name}` parameters keep other languages possible.

### 7. The control panel

- **Where:** a Doctor screen in the left rail, between Security and Backups (owner decision 5, 28 Nov 2026). The status line gets a link "Doctor found N problems" after a run with problems.
- **Layout:** a summary line ("2 problems, 1 note, last checked 14:02"), a "Check again" button, then the groups of section 2 in order. Each row has a state icon and the state word (never colour alone), the title, the body, the Details toggle and at most one fix button. OK rows are folded into "12 checks passed" per group, opened on click.
- **When it runs:** when the screen opens and when the user presses "Check again", nothing else (owner decision 1, 28 Nov 2026).
- **While a fix runs:** the row shows progress; afterwards Doctor runs that one check's group again and shows the new state. A declined confirmation leaves the row as it was.
- **Design rules:** the existing tokens, Fluent icons and components (plan section 7, ADR-0009); keyboard reachable, with the screen reader told the result count when a run finishes; checked with `design:accessibility-review`.
- The owner approves the static screen before it is wired up, as in Phase 5.

## Tests and acceptance checks

Unit and integration (supervisor and ipc):

- `doctor.run` is `Read` in the policy table and decodes strictly.
- Each check has a table test for OK, Note, Problem and Could not check. For example:
  - a folder descriptor changed with `winsectest.SetFolderSDDL`;
  - a service descriptor that differs;
  - a tampered `cloudflared.exe`;
  - a stopped worker;
  - a broken audit chain;
  - a live folder with a planted `.env`;
  - a full test volume, or the check fed a low free-space figure.
- A run against a tree where every check fails changes nothing: the config revision, the audit log, the folder descriptors and the files under the data root are byte-identical afterwards (S-76).
- Every fix in the fix list maps to an existing method. A weakening one returns `confirmation_required` when called without a token, and every fix writes its audit entry (S-77). A test fails if the fix list gains a method marked `Weakening` in the policy table (owner decision 3).
- A canary sweep: secrets, the tunnel token as stored, pipe names and planted strangers' text (a user agent and a path in the access and firewall logs) never appear in a `doctor.run` result (S-78).
- The time limit: a check that hangs gives Could not check, and the run returns within the limit. Two concurrent calls share one run.
- No outbound connection: in the CI isolation job, a run with the network captured shows connections only to loopback.

Frontend:

- Every check id and reason code has its catalogue keys.
- Parameters render as text: a site name containing markup shows as characters (S-34).
- A fix button shows its dialog before any binding is called; a weakening fix shows the supervisor's sentences; a declined dialog calls nothing.
- The panel refuses a result whose fix method is not on the list.
- Accessibility checks on the new screen.

Installed system (CI isolation job, tag `e2e`):

- After a fresh install, every check is OK, except Notes that follow from the defaults.
- Deleting a firewall block rule, changing a folder descriptor and changing a service descriptor each make the right check a Problem. Running `setup repair` brings each back to OK.
- Stopping the supervisor service: the panel's own `svc.supervisor` check reports it, and offers Repair.

Acceptance checks for the feature:

- [ ] Each check in section 2 gives the right state in its test.
- [ ] S-76 to S-78 each map to a passing test in `docs/SECURITY_CHECKLIST.md`.
- [ ] No new elevated code path, role, pipe, port or outbound connection (reviewed with `security-review` and `differential-review`).
- [ ] The owner approves the static Doctor screen, then the wired one.
- [ ] The owner checks Doctor in the VM: a clean install shows no problem, and a removed firewall rule is found and fixed by Repair.

## Options considered

### Where the checks run

| Option | Assessment |
| --- | --- |
| Supervisor, with one panel-side check for when it is down (chosen) | Uses rights the supervisor already has, keeps validation in one place (S-31), and needs one read method. The cost: the supervisor's account must be able to read each fact; where it cannot, the result is "Could not check" |
| All in the control panel | Runs as the user, who cannot read the secrets folder's descriptor or every service's detail, and would duplicate supervisor logic in the GUI, which should hold no logic that decides safety. Rejected |
| A new elevated `doctor` role, or checks in `setup` | Sees everything, but adds an elevated surface and a Windows prompt for a read. Against least privilege. Rejected |

### How fixes run

| Option | Assessment |
| --- | --- |
| Existing calls and Repair only (chosen) | No new changing code path; every fix inherits validation, S-32 and the audit log as they are tested today |
| A `doctor.fix` method that takes a check id | One more changing method, with its own path to the same changes, which could drift from the screens' rules. Rejected |
| "Fix all" | One click for many changes, some of which expose sites again. Against S-32's one-change-one-confirmation. Rejected |

### What a result holds

| Option | Assessment |
| --- | --- |
| Codes and parameters; sentences in the catalogue (chosen) | Fits rule 23 and other languages, keeps strangers' text out, and is easy to test for completeness |
| Sentences written by the supervisor, as `Error.Message` does | Less catalogue work, but English-only text outside the catalogue, harder to keep free of outside text. Rejected for Doctor |

### When it runs

| Option | Assessment |
| --- | --- |
| On demand (chosen) | Simple; nothing runs unless the user looks |
| Also on a schedule, in the background | Catches drift sooner, but its findings need somewhere to go. That is the notifications feature (roadmap item 4), so it fits better there |

## Consequences

- Users get one screen that says what is wrong and what to do, and drift after install (a removed firewall rule, a changed descriptor) becomes visible instead of surfacing only at the next start.
- One new read method, and new read-only code in the supervisor for service configuration, firewall rules and disk space. Each new reader is Windows-specific and needs installed-system tests.
- Doctor's checks become the most useful read tool for the MCP server (ADR-0011) and the source of notifications (roadmap item 4).
- Some heuristics (worker restarts, a tunnel with no connection, the firewall blocking a site's own traffic, low disk) need thresholds; wrong ones cause false alarms, so they are measured at build time and can be tuned in later updates.

## Owner decisions (28 Nov 2026)

The owner accepted all seven recommendations ("Accept all (Recommended)", 28 Nov 2026):

1. **When Doctor runs:** on demand only, when the Doctor screen opens and on "Check again". Scheduled checks come with notifications (roadmap item 4).
2. **Which fixes get a button:** the list in section 3 (Repair, stop serving, turn blocking on, turn the update check on, check for updates now, go online), all of them only lowering exposure or restoring what setup or the user chose.
3. **Weakening fixes:** never a Doctor button. For example, when the firewall blocks a site's own traffic, Doctor explains and opens the site's firewall setting, and the user changes it there with the usual confirmation.
4. **The tray:** nothing in the tray for now; tray messages come with notifications (roadmap item 4).
5. **Where it lives in the panel:** its own Doctor screen in the left rail, between Security and Backups.
6. **A shareable report:** none in the first version. If one is added later, it is "Copy summary" with check ids and states only, and no site names, paths, hostnames, addresses or log text, so it is safe to paste into a public GitHub issue.
7. **S-76 to S-78** are accepted and added to plan section 5.4.

## Action items (at build time, after 1.0.0)

1. [x] The owner's answers to the decisions above, recorded here and in `docs/HISTORY.md` (28 Nov 2026).
2. [x] Measure the thresholds (worker restarts, tunnel without connections, own-traffic blocks, disk space, run time limit) and record them here (see "Build-time notes").
3. [x] Choose how `fw.block_rules` reads the rules without a child process and, if possible, without a new dependency. Any dependency goes through rule 5 and `docs/DEPENDENCIES.md` (the registry rule store; no dependency).
4. [x] `internal/supervisor` (Doctor checks), `internal/ipc` (`doctor.run` and its types), `internal/gui` (binding and the `svc.supervisor` check), and the frontend screen and catalogue keys, with the tests above (draft pull request 56).
5. [x] The static screen to the owner for approval (`frontend-design`, `design:ux-copy`, `design:design-critique`, `design:accessibility-review`). Approved by the owner on 29 Nov 2026 ("Approve the screen").
6. [x] Rows for S-76 to S-78 in `docs/SECURITY_CHECKLIST.md`; `docs/USER_GUIDE.md` gets a Doctor section (6 Dec 2026, with the installed-system tests).
7. [x] `code-review` at `high` and `security-review` before merging (29 Nov 2026, see "Reviews before merging"); ships as an ordinary signed update.

## Build-time notes (28 Nov 2026, draft pull request 56)

Built before 1.0.0 as a held draft on the branch of pull request 45, at the owner's request; it merges only after 1.0.0 is released.

### Thresholds

The owner's PC was busy with the 72-hour soak, so only the run time could be measured; the others are conservative starting values, to be tuned from the VM check and real use.

| Threshold | Value | Why |
| --- | --- | --- |
| Whole run | 10 s | Measured: a full run against a test supervisor with one live static site takes about 5 ms (`TestDoctorRunFindsPlantedEnv`). The limit is far above that; it bounds a slow disk or a large exposure re-scan. |
| Each check | 3 s | The exposure re-scan instead gets what is left of the run. Sites are re-scanned one after another; a site the run has no time for is "Could not check" (timeout). |
| One caller | one new run every 5 s | A call sooner gets the last result. A call while a run is going waits for it and gets its result. The panel waits out the gap before it re-runs a group after a fix. |
| Worker restarts | more than 3 in the last hour | The back-off doubles from 1 s to 1 minute, so a worker that keeps failing restarts far more often than this; a single crash and recovery does not count. The last 16 restart times are kept. |
| Tunnel without a connection | 5 minutes | cloudflared reconnects within seconds normally; the check judges only the token tunnel. |
| Firewall blocking the site's own traffic | one rule, at least 20 blocked requests from at least 5 different addresses, and at least 25% of the site's requests, in the last 24 hours | Reads at most 4 pages (2,000 events) of the firewall log and of the access log through their existing readers. A rule hit from one address is an attacker, not the site's visitors. |
| Free disk space | 1 GB | Logs are capped (S-18); below 1 GB the cause is elsewhere on the drive. |
| No update check | 3 days while the daily check is on | |

### Choices made at build time

- **`fw.block_rules` reads the firewall's local rule store in the registry** (`HKLM\SYSTEM\CurrentControlSet\Services\SharedAccess\Parameters\FirewallPolicy\FirewallRules`). Users may read it (`KR` for `BUILTIN\Users`, measured on Windows 11 on 28 Nov 2026). There is no child process and no new dependency. A rule passes only if it is enabled, inbound and Block. It must carry no field that narrows it (a port, an address, a protocol, a service), cover every profile, and name the installed program; `%VAR%` in the path is expanded. A parser for the rule strings has a fuzz target (`FuzzParseFirewallRule`). If the supervisor's account cannot read the key, the result is "Could not check".
- **`svc.identity` runs in the control panel, not in the supervisor** (section 4 placed it in the supervisor). The worker services' descriptor (`WorkerServiceSDDL`, S-20) gives the supervisor start, stop and query-status only, so it cannot read their configuration or descriptor. Interactive users have query-config and read-control on all three services, so the panel can read them as the signed-in user, without elevation (`internal/svccheck`). Giving the supervisor these rights would mean changing an S-20 descriptor, so it was not done. The comparison has no safety decision in it: it only reports, and Repair is the fix.
- **`site.exposure` has a Note besides the Problem.** Served files that look like secrets are a Problem, with "Stop serving" as the fix. Risky files that the path rules never serve, such as `.env`, are a Note ("held"): the site's own screen already lists them as a warning. Results carry a count, never the file names.
- **The fix-list test.** `site.put`, `site.set_enabled` and `update.set_check` are `Weakening` in the policy table, because some of their calls weaken. Doctor calls each only in the direction that restores a protection, so the test checks the fix calls themselves. Called with the fix's own parameters and no token, each goes through without `confirmation_required` and writes its audit entry. A second check fails if the fix list gains a method other than the six of owner decision 2.
- **The rail icon** is the existing magnifier ("search") from the Fluent set already in the panel, until the owner approves the static screen and an icon of its own (action item 5).
- **`sys.outbound`** is always OK ("listed"); the panel points to the connections list in Settings instead of copying it.

### After the differential review (28 Nov 2026)

`differential-review` found 11 points, none high; all are fixed in the draft:

- The panel checks that the service answers before it starts `doctor.run`. Before, a long run on the same connection could make the panel report "not answering" and offer Repair.
- `fw.block_rules` also reads whether Windows Firewall is on in each profile, and whether Group Policy makes it ignore local rules (`EnableFirewall`, `AllowLocalPolicyMerge`). If either is true, the result is a Problem ("firewall_off") with no button. Inbound block rules win over allow rules in Windows Firewall, so an allow rule cannot override them.
- A panic in a run clears it, so later calls are not left waiting. One caller's gap counts from the end of its run.
- The result cap fits the worst case: 256 sites with every per-site result. That result fits in one frame (`TestDoctorWorstCaseFitsAFrame`), and the checks that are not per site are never cut.
- `site.health` uses `Lstat` and does not follow a link at the site root, so a link to a network share cannot make Doctor connect anywhere.
- "Turn on blocking" reads the settings as saved right before the call, so a stale copy cannot change the site's other fields.
- `svc.identity` also checks the supervisor's own descriptor: only SYSTEM and Administrators may change the service.
- A LAN proxy target has its own reason, "lan_target". The fix list can no longer be changed from outside `internal/ipc`.
- The deviation in the fix-list test is recorded above. A frontend test now checks the parameters each fix sends.

### Not done yet

- The owner's check in the VM (acceptance checks): written as steps in pull request 56.

### Reviews before merging (29 Nov 2026)

`code-review` at `high` found four points, all fixed on the branch:

- "Open site" and "Open Activity" now open on the result's own site. Before this fix, the panel's `go` dropped the site id, so they opened on the first site (`Activity.test.ts`). Security's "Open site" button gains the same fix.
- `svc.identity` fails a callback or object ACE that grants change rights on the supervisor service. Before this fix, it skipped every ACE type except a plain allow (`TestCompare`).
- `prot.own_traffic` stays quiet for a site with no hostname or quick-share link. Before this fix, it had no requests to compare the blocks with and treated them as 100% of the site's traffic (`TestDoctorOwnTraffic`).
- The own-traffic paging is strict at page edges. That can only lower the counts; this is now recorded in the code.

`security-review` found nothing at Medium or above. All eight points checked (read-only, the limits, S-32 on every weakening call, no weakening fix, text rendering, no new elevated surface, no new outbound connection, and the S-76 to S-78 tests) were found to hold. The points it rejected are listed in pull request 56.

## For release 1.1 (6 Dec 2026)

Doctor ships in 1.1 with the MCP server (ADR-0011) and EN-32 (owner's plan of 6 Dec 2026: four smaller releases after 1.0). Pull request 56 now targets `main` and is up to date with 1.0.2's preparation.

### The merge of main

`origin/main` was merged into the branch (merge, not rebase, because pull request 58 is stacked on it). Only documents conflicted. Doctor needed no change for what main added since November:

- the update journal and its file names: Doctor's `upd.health` reads the update state from `status.get`, as before;
- `secret.remove` (EN-28): a `Change` call, not on Doctor's fix list;
- the new logo in the rail;
- the cloudflared pin: `fs.binaries` reads the pin from `internal/tunnel`.

The Wails bindings were generated again.

### EN-32: an unfinished update

A new check, **`upd.unfinished`** (group Updates), runs in the control panel.

**Why there.** `internal/setup` imports the supervisor, so the supervisor cannot use setup's names. The program folder and the Settings > Apps entry can be read by any user, so the panel reads them, as the signed-in user, without elevation.

**Shared names.** The suffixes, the program file names and the Apps entry reader are exported from `internal/setup` (`NewSuffix`, `PreviousSuffix`, `FailedSuffix`, `ProgramFileNames`, `FindUpdateLeftovers`, `AppsEntryVersion`). The stall time comes from the supervisor (`UpdateStalled`, 10 minutes).

| Found | State | Fix |
| --- | --- | --- |
| The journal, changed in the last 10 minutes | Note "updating": an update runs now | none |
| The journal, unchanged for 10 minutes | Problem "journal" | Repair |
| `.new` or `.failed` program files, with no journal | Problem "leftover", with the count | Repair |
| No Settings > Apps entry | Problem "missing" | Repair |
| The Apps entry names another version than the running supervisor's | Problem "version", with both versions | Repair |
| Not the installed copy, or something could not be read | Could not check | none |
| The supervisor does not answer | Could not check ("unavailable") | none |

Choices made at build time:

- **`.previous` files are not reported.** Setup keeps them after every update that finished, until the next one (S-63), so they are normal. The backlog item listed them; reporting them would give a false alarm after every update.
- **No duplicate rows.** When the supervisor already reports the update as interrupted (`upd.health`), the panel adds no row, so one cause is one Problem with one Repair button. If the supervisor does not answer, the panel's row stays.
- **Repair removes the leftovers,** so the fix clears what it fixes. After its install steps, when no journal is there and it was not started by apply-update, Repair deletes `.new` and `.failed` program files (`clearUpdateLeftovers`).
  - As in the rollback, a `.failed` file goes only while its original name holds a program.
  - A file in use is deleted at the next restart, which the message says.
  - The names are fixed, and the program folder is writable only by administrators (DR-9).

### Installed-system tests (CI isolation job, tag `e2e`)

`internal/e2e/doctor_test.go` runs first among the e2e tests, on the system as setup left it:

- **`TestDoctorCleanInstall`:** every check that depends only on the install is OK. If the runner's Windows Firewall is off, `fw.block_rules` must say so instead.
- **`TestDoctorFindsDriftAndRepairFixesIt`:** four changes are each found with Repair as the fix:
  - a deleted block rule;
  - the secrets folder writable by Users;
  - the web worker's service startable by Users;
  - a stray `soireehost.exe.new`.

  `setup repair` then brings all four back to OK and removes the file.
- **`TestDoctorSupervisorStopped`:** the panel's own check reports a stopped supervisor with Repair.
- **`TestDoctorMakesNoOutsideConnection`:** a Windows network trace during a Doctor run records no send outside loopback from the supervisor (`doctor.run`) or from the panel's checks. It does record the test's own loopback send, which shows the capture works (S-76).

**First run** (CI run 47652905331, 6 Dec 2026): every check passed on the real install except `svc.identity`. That includes `fw.block_rules`, read by the supervisor's restricted account, and the network trace passed too. `svc.identity` reported both worker services' descriptor as different:

- Setup applies `WorkerServiceSDDL` with `DACL_SECURITY_INFORMATION` only, so the access list reads back as `D:(...)`. The comparison expected the `D:P(...)` it was given.
- The protected and auto-inherit flags change nothing on a service, which inherits nothing. The comparison now drops them on both sides and keeps the entries and their order (`TestCompare`).
- On failure, the clean-install test logs each service's real descriptor.

The panel's checks run in the tests through `gui.DoctorLocalAt`, which takes the installed program's path. It is a package function, not a `Control` method, so Wails does not bind it, and no panel call takes a path (S-31).

### Reviews (6 Dec 2026)

**`code-review` at `high`** on the diff against `main` found three points, all fixed:

- the duplicate row above;
- `svc.workers` gives one result per worker, which the e2e helper did not allow;
- the clean-install test now only logs a per-site check that could not finish on a slow runner.

**`differential-review`** found nothing at Medium or above. Its one Low point: `installedVersion` now checks the registry error itself.

### The screen (6 Dec 2026)

After the merge, the rail carries the new logo and Updates has the EN-32 row. The owner approved the screen from the fake-mode screenshots in `docs/design/doctor-1-1/` ("Approve", 6 Dec 2026, relayed by the orchestrator session).
