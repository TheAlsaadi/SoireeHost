# ADR-0014: Tray notifications

**Status:** Accepted (owner, 28 Nov 2026; design only, built after 1.0.0 in the roadmap order of plan section 9). The toast spike ran on 29 Nov 2026 (section 6a); the owner accepted the amendment to section 6 that follows from it the same day
**Date:** 28 Nov 2026
**Deciders:** Owner

## Context

The roadmap after 1.0 (plan section 9, owner decisions of 17 and 21 Nov 2026) includes Windows notifications for site down, tunnel down, attack spike and update ready, shown by the tray, which receives them from the supervisor. The user picks which, and repeats are throttled. Two accepted records add to the list:

- ADR-0012 (Doctor) runs checks on demand only and leaves scheduled runs and tray marks to this feature.
- ADR-0011 (MCP server) says a waiting approval request marks the tray, and that notifications announce it once they exist.

What already exists:

- The control panel starts in the tray at sign-in and stays there when its window is closed (ADR-0009). Quitting it stops no site.
- The tray asks `status.get` every 5 seconds, also while the window is hidden (`internal/gui/tray.go`). The answer holds worker states, tunnel states and connection counts, `repair_needed`, the update state with a closed-set problem code, `audit_ok` and the config note.
- The control pipe carries one request and its reply at a time. The supervisor sends nothing unasked (ADR-0006, ADR-0009).
- Firewall events are read from the web worker's log through `internal/fwevent`.

What is missing: nothing tells the owner about a problem unless they open the panel, and a state that starts and ends between two looks is never seen.

Constraints: security requirements win (rule 3); nothing paid; no new dependency unless it earns its place (rule 5); one binary, no port (rule 6); no new outbound connection (S-42); nothing here changes rc.1 or 1.0.0.

Facts looked up on 28 Nov 2026, to be confirmed again at build time (rule 4):

- Microsoft's [guide for unpackaged apps](https://learn.microsoft.com/en-us/windows/apps/design/shell/tiles-and-notifications/send-local-toast-other-apps) identifies the app by an AppUserModelID (AUMID) registered under `Software\Classes\AppUserModelId`, with a display name, an icon and, for click activation, the id of a COM activator. Older desktop guidance also asks for a Start menu shortcut. The search found no statement that clicks work without a COM activator.
- A toast's [`Tag`](https://learn.microsoft.com/en-us/uwp/api/windows.ui.notifications.toastnotification.tag) and [`Group`](https://learn.microsoft.com/en-us/uwp/api/windows.ui.notifications.toastnotification.group) together identify it, so a later one can replace or remove it.
- Wails v3.1.0, already a dependency, has a notifications service (read in its source). On Windows it adds `git.sr.ht/~jackmordaunt/go-toast/v2` to the binary, writes a COM server command to `HKCU\Software\Classes\CLSID`, saves an icon under a predictable name in `%TEMP%`, puts the whole notification into the click argument, and exposes no replace or remove.

## Decision

### 1. The supervisor notices, the tray shows

- **The supervisor keeps the notices.** It already knows the state of the workers, tunnels and updates, and it runs when nobody is signed in. It turns state changes into *notices* held in memory: a bounded list (100 as a starting point), each with a sequence number, plus a random *epoch* chosen at each start. Nothing new is written to disk.
- **A notice is closed-set data:** sequence number, kind, state (`active` or `cleared`), start time, and where it applies a site id and a count. No sentences, no text from outside.
- **How the tray learns of them.** `status.get` gains two fields, `notice_epoch` and `notice_seq`. The tray's existing 5-second call reads them, and only when either changes does it call the new method **`notice.list`** (parameters: the epoch and the last sequence number it has). `notice.list` is `Read` in the policy table (ADR-0009, SE-29), decodes strictly, changes nothing and writes no audit entry. This adds no timer, no connection and no message the pipe protocol does not already allow.
- **One notice the tray makes itself:** the service is not answering, as in Doctor's `svc.supervisor`, because the supervisor cannot report it.
- **Firewall bursts** need the supervisor to count blocked requests. It reads only the new part of the firewall log, about once a minute, through `internal/fwevent` with its limits; the log is written by the web worker and stays untrusted.
- **A rolled-back update** has to survive the restart. The supervisor derives it from what setup leaves after an apply (ADR-0004, ADR-0010). If setup leaves nothing readable, it writes a closed-set result into the updates folder, which only the supervisor and Administrators can use (S-63).

### 2. What notifies

The thresholds marked "measured" are set at build time and recorded here.

| Category | Starts when | Default (owner decision 1) | Click opens |
| --- | --- | --- | --- |
| Site down | An enabled site's health line reports a problem, or the web worker is stopped while it should run, for longer than a set time (measured; starting point 2 minutes) | On | The site |
| Tunnel down | A tunnel that should run has no connection for longer than a set time (measured; starting point 2 minutes), or `repair_needed` | On | Sites, or Settings for Repair |
| Update ready | A verified update is staged (`ready`) | On | Settings, at the update |
| Update failed | An update was rolled back, is `interrupted`, or was refused by verification | On | Settings, at the update |
| SoiréeHost problem | The service is not answering, the audit chain is broken, or the supervisor restored the last good settings (S-41) | On | Security or Backups |
| Approval waiting | An MCP request is pending (ADR-0011); exists only while MCP is on | On | The approvals list |
| Attack burst | One site's firewall blocks more than a set number of requests in a set time (measured) | Off | Activity, filtered to the site |
| Doctor found a problem | A scheduled run (section 7) finds a Problem the previous run did not | On, once scheduled runs are turned on | Doctor |

Never a notification: anything the user just did (the offline switch, stopping a site, restarting a service from Repair), a tunnel that is down because the site or everything was switched off, a Doctor Note, and a single failed update check (a network error).

### 3. Fewer, not more

Visitors can cause blocked requests, so the number of notifications must not depend on how much they send.

- **Once per condition.** A condition notifies when it starts and has held for its set time. While it stays active there is no repeat.
- **Flapping.** After it clears, the same condition (category and site) does not notify again for 1 hour.
- **Recovery.** The old notification is replaced, silently, by "back to normal" (decision 5), or removed.
- **Replace, don't stack.** The toast's tag is the category and site id, so there is at most one per condition in Notification Center.
- **Bursts** count at most one per site per hour. **Approval requests** share one toast ("2 requests are waiting").
- **A total cap:** 3 toasts in 10 minutes and 20 in a day. Beyond it, one summary toast says more is waiting and is then only updated, silently. Approval requests expire after 10 minutes, so the summary names them when one is among those held back.
- **Grace period.** Nothing for the first minutes after the service starts or the PC resumes from sleep (measured), while tunnels reconnect.
- **At sign-in** the tray shows only conditions still active, as one summary if there are several. Cleared ones are not replayed.
- **No repeats across restarts of the panel.** It keeps the epoch and last sequence number shown in a per-user value; a new epoch means new numbers, and active conditions are matched by category and site.

The supervisor decides what a notice is and its debounce; the tray applies the user's choices and the toast caps.

### 4. Privacy and the lock screen

Windows may show a notification on the lock screen, keeps it in Notification Center, and lets other programs of the same user read it. So every notification is written to be safe for a stranger looking at the screen.

- **Text comes from the catalogue** (`notify.<category>.title` and `.body` in `en.ts`; the Go side reads the same catalogue at build time, or holds generated strings checked against it).
- **By default no names:** "A site stopped answering. Open SoiréeHost to see which." With the switch "Show site names" (decision 2) the user's own site name is added, passed through the same cleaning as `VisibleText` (S-34) and cut to a set length.
- **Never, with any setting:** paths, hostnames, addresses, quick share links, ports, folder paths, user agents, rule messages, the DR-6 detail, what an MCP request asks to change, secrets, or anything the logs mask. As in the MCP decision, from the logs there are summaries only: a count.
- The app does not try to override the user's lock screen setting. The user guide says where that Windows setting is.
- Notifications are local. No Windows push service, no remote image, nothing sent off the PC.

### 5. A click only opens the panel

- A notification has **no buttons and no input fields**. Its one click target brings up the control panel at a screen.
- The click argument is a screen name from a closed set, with at most a site id. It is parsed strictly; anything else opens the Sites screen.
- Opening a screen performs nothing: no fix, no approval, no install, no Repair, no confirmation token. The user does that on the screen, with its normal confirmation (S-32), and an update still raises the Windows prompt (S-64).
- No custom URI scheme is registered and toasts never use protocol activation, so no web page can trigger one.
- Any program running as the user can show a notification that looks like ours. Our notifications therefore never ask for a password, a token or an action, and the user guide says so.

### 6. The Windows side

- **API:** the WinRT toast API (`Windows.UI.Notifications`), called from a small in-house package (`internal/toast`) through `windows.NewLazySystemDLL` (rule 9). It builds the XML with `encoding/xml`, sets tag and group, shows, removes, and receives the click through the toast's `Activated` event in the running tray process. No new dependency, no child process, no PowerShell, no temporary file.
- **No COM activator** (wrong, see the amendment after section 6a). The tray runs from sign-in, so the running process handles clicks. When the user quits the panel, it removes its notifications first, so none is left that does nothing (decision 8). Scenarios that break through Do not disturb (`urgent`, `reminder`, `alarm`) are not used.
- **App identity:** the app is unpackaged, so it uses the AUMID `TheAlsaadi.SoireeHost`. Elevated setup registers it under `HKLM\Software\Classes\AppUserModelId\TheAlsaadi.SoireeHost` (display name "SoiréeHost", and an icon file in the install folder if one is needed) at install, repair and update, and uninstall removes it. The tray sets the same id on its process before creating windows. Machine-wide registration means a standard user cannot rename our identity, and the panel needs no registry write.
- **To prove first (a spike before the build, in the VM):** that registry registration alone is enough to show toasts; that `Activated` fires for a click on the banner and in Notification Center without a COM activator; and that an installed 1.x gets the registration through a normal update. If a Start menu shortcut is needed, setup adds one. If clicks need an activator, this record is amended before any code ships; the fallback is the tray balloon (`Shell_NotifyIcon`), not a command line that Windows can start.
- **If showing fails**, or the user turned our notifications off in Windows, the tray icon mark and the panel still show the state. The failure is logged once.

### 6a. Spike result (29 Nov 2026)

The code is in `build/spikes/toast/`, a `main` package of its own that no build of the app includes. It uses the standard library and `golang.org/x/sys/windows` only. It ran on the owner's PC (Windows 11 Home, build 10.0.26300), not in the VM, which was busy with the soak: no administrator rights, per user, from a process with no package identity, with Do not disturb on. The owner clicked the toasts in Notification Center (Win+N).

**Decision: own code, as chosen.** Showing, replacing, removing and receiving clicks all work from small in-house code with no new dependency. The balloon fallback is not needed. Two statements of section 6 turned out wrong, and the amendment below replaces them.

| Identity the spike registered (under `HKCU` and the user's Start menu) | Toast in Notification Center | Click received by the running spike |
| --- | --- | --- |
| Nothing | `Show` succeeds and the history counts it; `get_Setting` fails (`0x80070490`); not looked for on screen | Not tested |
| `Software\Classes\AppUserModelId\<id>` with `DisplayName` | Not seen. The platform log says "delivered" and `get_Setting` said enabled, but Windows made no notification settings key and sent no event | Not tested |
| The same plus `CustomActivator`, with the class object served by the process | Not seen, while the toasts of the next row but one, shown at the same time, were | None |
| `DisplayName`, plus a Start menu shortcut carrying the AUMID | Seen. `Dismissed` (reason 2, timed out) arrived at once, as the banner was held back | **None.** `Activated` did not fire and the toast stayed |
| `DisplayName` and `CustomActivator`, a shortcut carrying the AUMID and the activator CLSID, class object served by the process (two runs) | Seen; the shortcut's file name is the heading shown, not `DisplayName` | **Yes**, both runs: `INotificationActivationCallback.Activate` for each of four clicks, with the toast's argument, and `Activated` too (seen for the first click of each run; the spike ended before it could arrive for the second) |

Not isolated: whether the shortcut works without the registry key, and which of `CustomActivator` and the shortcut's CLSID property is the one Windows needs. Set both.

The calls, all through `combase.dll`, `ole32.dll` and `shell32.dll` loaded with `windows.NewLazySystemDLL`:

- `RoInitialize` (multithreaded), `SetCurrentProcessExplicitAppUserModelID`.
- `ToastNotificationManager`: `CreateToastNotifierWithId`, `get_History`. `XmlDocument`: `IXmlDocumentIO.LoadXml`, XML built with `encoding/xml`.
- `ToastNotification`: `CreateToastNotification`, `put_Tag`, `put_Group`, `add_Activated`, `add_Dismissed`, `add_Failed`; `IToastNotifier.Show` and `get_Setting`.
- History: `GetHistoryWithId`, `RemoveGroupedTagWithId`, `ClearWithId`.
- Clicks: `CoRegisterClassObject` (`CLSCTX_LOCAL_SERVER`, `REGCLS_MULTIPLEUSE`) for an `IClassFactory` that returns an `INotificationActivationCallback`.
- Shortcut: `IShellLinkW`, `IPropertyStore` with `System.AppUserModel.ID` (pid 5, `VT_LPWSTR`) and `System.AppUserModel.ToastActivatorCLSID` (pid 26, `VT_CLSID`), `IPersistFile.Save`.

Also learned:

- The same tag and group replace a toast, and the history count confirmed removal by tag and clearing. The count does **not** show that a toast is displayed: it counted toasts nobody could see, and `Show` succeeded for them.
- `get_Setting` can fail with `0x80070490` until Windows has recorded the app's first toast. Treat a failure as "unknown", not as "off".
- A clicked toast leaves Notification Center.
- No `LocalServer32` key was written, so Windows has no command to start once the process has ended.
- Cleanup: every key, shortcut and toast of the spike was removed and checked afterwards.
- Documentation (rule 4): Microsoft's older [desktop guidance](https://learn.microsoft.com/en-us/previous-versions/windows/desktop/legacy/hh802762(v=vs.85)) and [quickstart](https://learn.microsoft.com/en-us/windows/win32/shell/quickstart-sending-desktop-toast) require the Start menu shortcut, which matches. The newer guide for unpackaged apps cited above answered "not found" on 29 Nov 2026; look for its new address at build time.

Not tested, for the build and the VM:

- A click on the banner (Do not disturb was on).
- A button. Both clicks on the toast that had one delivered the toast's own argument. The product has no buttons.
- A click after the process ended, or after it crashed. The product removes its toasts on quit (decision 8).
- The machine-wide form: the `HKLM` key and an all-users shortcut written by elevated setup, and their arrival through a normal update.
- COM inside the Wails process (the spike serves from a multithreaded apartment of its own; the panel's main thread is single-threaded), and who may call the class object.

### Amendment to section 6 (accepted by the owner, 29 Nov 2026)

Section 6 says to amend this record before any code ships if clicks need an activator. They do.

- **A COM activator that exists only while the panel runs** replaces "No COM activator". The tray offers the class object with `CoRegisterClassObject` and handles the click in `Activate`. No `LocalServer32` key, no command line, no new dependency, so S-96 and the reason for rejecting a launchable command still hold. The `Activated` event is not used for clicks, so one click cannot navigate twice.
- **Setup adds a Start menu shortcut** that carries the AUMID and the activator's CLSID (a fixed GUID chosen at build time), beside the `AppUserModelId` key, which also gets `CustomActivator`. Setup creates no shortcut today. Uninstall removes both; repair restores both. Its file name is what Windows shows above the notifications, so it is a name the user reads (`SoiréeHost` or `soireehost`: decide at build time).
- **The argument stays untrusted.** Another program of the same user may be able to call the class object (to check at build time, with the access the process allows). The closed-set parser of section 5 is the defence: the worst a caller can do is open a screen. Add a test that the activator calls nothing but navigation, and fuzz the argument.
- **S-97** is read as: setup writing the app's identity includes the shortcut. The class object is local COM, not a network port; the security checklist row says so when it is built.
- The owner accepted this on 29 Nov 2026 ("Yes, accept"). Where section 6 differs, this amendment wins.

### 7. Scheduled Doctor runs (decision 4)

- A switch "Check automatically once a day", **off by default** (owner decision 4). The supervisor runs the same code as `doctor.run`, within the same limits, not during the grace period, and no more than once a day.
- It stays read-only: S-76 applies unchanged, nothing is fixed (S-77), and nothing runs elevated.
- It notifies only for Problems that are new compared with the previous run (check id, reason and site), in one toast with a count. The previous set is kept in memory, so after a restart an old problem can be mentioned once more.
- The switch is a supervisor setting, changed by a `Change` method with an audit entry. Turning it off needs no confirmation: it weakens no protection.
- `svc.supervisor` stays the panel's own check.

### 8. Settings and the tray

- **Settings > Notifications:** one master switch, one switch per category, "Show site names", the daily Doctor switch, a "Send a test notification" button, and a line saying Windows' own settings (Do not disturb, lock screen) apply on top.
- Display choices are per Windows user, stored under `HKCU` like the sign-in switch (ADR-0009). They decide only what this tray shows. The panel offers no way to turn approvals themselves off or to change a protection from here.
- **Tray mark:** while a condition from section 2 is active and its category is on, the tray icon carries a small mark that differs by shape, not only colour, and the menu's status line names the most urgent one. A waiting approval marks the tray even if its category is off (ADR-0011). The mark clears with the condition.
- **No quiet hours of our own** (decision 3).
- Checked with `design:ux-copy` and `design:accessibility-review`; the owner approves the static Settings section before it is wired up.

### 9. Security requirements

Added to plan section 5.4 when the owner accepted them (28 Nov 2026), and to `docs/SECURITY_CHECKLIST.md` as planned:

- **S-94** Notices are read-only, closed-set data. `notice.list` is `Read` and changes nothing; a notice holds only a kind, a state, times, a site id and counts, never a secret, a masked value or text from outside.
- **S-95** A notification is safe to show on a locked screen. Its text comes from the catalogue plus, only if the user turned it on, the user's own site name rendered as text. It never holds paths, hostnames, addresses, links, user agents, rule messages, worker detail, the content of an approval request or secrets.
- **S-96** A notification never performs or approves anything. It has no buttons or inputs; a click only opens the control panel at a screen from a closed set. No URI scheme is registered and no command line can be started through a notification.
- **S-97** Notifications add no port, outbound connection, push service, remote content, child process or elevated code path beyond setup writing the app's identity. Only elevated setup writes that identity.
- **S-98** The number of notifications is bounded whatever visitors or hosted apps do: notices are held in a bounded list, conditions are debounced and deduplicated, and toasts are capped. A scheduled Doctor run is read-only and fixes nothing.

## Tests and acceptance checks

Unit and integration:

- `notice.list` is `Read`, decodes strictly, and handles an old epoch and a sequence number from the future (S-94).
- Table tests per category with a fake clock: starts after its time, not before; once while active; flapping; recovery; grace period; nothing for the user's own actions.
- A flood of blocked requests and a worker that fails every second produce no more than the caps; the list stays bounded (S-98).
- A canary sweep over every notice and every toast XML: secrets, the stored tunnel token, pipe names, planted paths, user agents, hostnames, rule messages and DR-6 text never appear; with names off, site names do not either (S-94, S-95).
- A site name with markup, bidirectional overrides and XML characters comes out escaped and cleaned; a fuzz target for the XML builder and one for the click argument.
- The toast XML never has `actions`, inputs, `protocol` activation, an `http` source or a breaking-through scenario (S-96, S-97).
- A click argument outside the closed set opens Sites; no binding other than navigation is called (S-96).
- A scheduled run leaves config, audit log, descriptors and data files byte-identical (S-76, S-98).
- Every category and screen has its catalogue keys.

Installed system (CI isolation job, tag `e2e`; showing a toast may be impossible on Windows Server runners, so display is checked in the VM):

- Setup writes the identity key with the expected values, repair restores it, uninstall removes it; a standard user cannot change it.
- The installed panel still holds no listening socket and starts no process; `TestOutboundTraffic` still passes.

Acceptance checks:

- [ ] Each category in section 2 notifies and clears as its test says.
- [ ] S-94 to S-98 each map to a passing test or recorded check.
- [ ] In the VM: a stopped app port and a cut network each give one toast; a click opens the right screen, from the banner and from Notification Center; Do not disturb holds them back; the locked screen shows nothing but the catalogue text; quitting the panel leaves none.
- [ ] The owner approves the static Settings section, then the wired one.
- [ ] `code-review` at `high`, `security-review` and `differential-review` before merging.

## Options considered

### How the tray learns of events

| Option | Assessment |
| --- | --- |
| Counter in `status.get`, then `notice.list` (chosen) | Uses the call the tray already makes; no protocol change; up to 5 seconds late, which is fine here |
| Long-polling `notice.wait` on a second connection | Faster, but holds a pipe instance and a goroutine, needs its own cancel and timeout handling, and saves nothing while `status.get` is still polled |
| The supervisor pushes events | ADR-0006 and ADR-0009 rejected unasked messages so every reply matches its request. Rejected |
| The tray derives events from `status.get` alone | No supervisor change, but misses what happens between looks or while signed out, and cannot count firewall blocks cheaply. Rejected |

### The Windows API

| Option | Dependency | Clicks | Assessment |
| --- | --- | --- | --- |
| Small in-house WinRT toasts (chosen; spike passed, section 6a) | None | While the panel runs | Full control of text, tags and identity; needs COM calls written and tested by us |
| Wails v3.1.0 notifications service | go-toast enters the binary | Also after quit, through a COM server command | Least code, but writes a launchable command under `HKCU`, uses a temp icon file, no replace or remove. Would need rule 5 and S-75, and a command line the roles accept |
| Tray balloon, `Shell_NotifyIcon` | None | While the panel runs | Simple, no identity to register, but Wails owns our tray icon and exposes no handle (to check), so it may need a second one; little control. Fallback |
| Windows App SDK app notifications | Runtime to ship | Yes | Breaks the one-binary rule. Rejected |
| A PowerShell script | None | No | Starts a process and builds a script from data. Rejected |
| Email, phone push or webhooks | Outside service | n/a | A new outbound connection (S-42) and often paid. Rejected |

### Who throttles

| Option | Assessment |
| --- | --- |
| Debounce in the supervisor, display caps in the tray (chosen) | Conditions are judged where the state is; per-user choices stay with the user |
| Everything in the supervisor | It would need each user's preferences and what each tray showed. Rejected |

## Consequences

- The owner hears about a down site or tunnel without opening the panel, and MCP approvals are noticed before they expire.
- The supervisor gains background judging of state and a small periodic read of the firewall log; the tray gains Windows-specific code that can only be fully checked on a real desktop.
- Nothing arrives while the user is signed out or has quit the panel. That is accepted: there is no other process in the user's session, and adding one is not worth it.
- Thresholds will need tuning; wrong ones cause noise, and noise gets notifications turned off.
- Doctor (ADR-0012) is built first; MCP (ADR-0011) adds the approval category when it exists. This feature works without either.

## Owner decisions (28 Nov 2026)

The owner accepted all nine recommendations ("Accept all (Recommended)", 28 Nov 2026):

1. **What notifies by default:** site down, tunnel down, update ready, update failed or rolled back, SoiréeHost problem and approval waiting are on; attack burst is off, because blocked requests are everyday internet noise.
2. **Site names in the text:** off by default, with a "Show site names" switch.
3. **Quiet hours:** none of our own; Windows' Do not disturb does this.
4. **Scheduled Doctor runs:** a once-a-day run is offered, off by default.
5. **When a problem ends:** the old notification is replaced silently with "back to normal".
6. **After install or the update that adds the feature:** notifications are on, with the defaults of decision 1, and one line says where to change them.
7. **How toasts are made:** our own small code, no new dependency, proven by a spike first, with the tray balloon as fallback.
8. **After "Quit control panel":** no notifications, and the old ones are removed.
9. **S-94 to S-98** are accepted and added to plan section 5.4.

## Action items (at build time, after 1.0.0)

1. [x] The owner's answers, recorded here and in `docs/HISTORY.md` (28 Nov 2026).
2. [x] The spike of section 6, on the owner's PC (29 Nov 2026, section 6a).
   [x] The owner accepted the amendment (29 Nov 2026).
   [ ] Left of it: the checks section 6a lists as not tested, in the VM; the current Microsoft documentation (rule 4).
3. [ ] Measure the thresholds and record them here.
4. [ ] `internal/supervisor` (notices, scheduled run), `internal/ipc` (`notice.list`, the two status fields), `internal/toast`, `internal/gui` (tray, settings), `internal/setup` (identity), frontend and catalogue, with the tests above.
5. [ ] Rows for S-94 to S-98 in `docs/SECURITY_CHECKLIST.md`; a Notifications section in `docs/USER_GUIDE.md`.
