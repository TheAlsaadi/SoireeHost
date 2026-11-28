# ADR-0017: App runner, a pinned program under its own locked-down account

**Status:** Accepted (owner, 28 Nov 2026; design only, built last, after 1.0.0, the seventh item on the roadmap after 1.0)
**Date:** 28 Nov 2026
**Deciders:** Owner

## Context

The app runner is the last of the post-1.0 features (plan section 9, owner decisions of 17 and 21 Nov 2026). Today a proxy site forwards to a loopback port, and the owner has to keep the program behind that port running themselves: a Node or Python server started by hand in a terminal, under the owner's own account, with all of the owner's rights. It stops at sign-out, is not restarted after a crash, and anything that breaks into it through the site reaches everything the owner can reach.

The app runner starts such a program at boot, restarts it after a crash, and runs it under its own locked-down account instead of the user's.

It conflicts with **S-31**: "No method accepts a command to run or an arbitrary path to write." The owner decided on 17 Nov 2026 that **the program is chosen only in the elevated setup role**, never from the control panel, the control pipe or MCP. The panel may then only start, stop or restart an app by name.

What already exists, and what this builds on:

- **The setup role** (ADR-0010) is the only elevated code. It runs one action per Windows prompt, takes the named mutex `Global\soireehost-setup`, copies from handles it holds without write or delete sharing (DR-9), refuses links and junctions, and reports closed-set exit codes. Today none of its commands takes a path argument.
- **Confinement** (ADR-0007, `internal/winsec/confine_windows.go`): `winsec.StartConfined` creates a child suspended, puts it in a job of its own with kill-on-close, an active-process limit, a per-process memory cap and die-on-unhandled-exception, applies the child-process policy at creation, gives it no console (`DETACHED_PROCESS`), builds its environment from scratch, and passes only listed handles. UI restrictions come from the parent's job when the parent is itself in one.
- **The tunnel launcher** is the model for a role that starts a foreign program: a service of its own (`NT SERVICE\SoireeHostTunnel`), a hash check before every launch (S-23), restarts with backoff, a scrubber over the child's output, and only closed-set problem codes passed to the supervisor (rule 15).
- **Worker services** (S-20, S-21): each runs under its own virtual service account with a restricted service SID, trimmed privileges and a quoted binary path, and its service descriptor lets only the supervisor start, stop and query it.
- **Folder ACLs** are checked at every start (S-22); secrets are DPAPI-encrypted under the supervisor's account (S-40) and write-only from the panel (S-35).
- **Doctor** (ADR-0012) and **MCP** (ADR-0011) are accepted, and each new feature adds its checks and its MCP split.

Constraints:

- Security requirements win over features (rule 3). Every listener stays on loopback (S-01). No admin or control surface leaves loopback or a named pipe (rule 6).
- Nothing in this ADR touches rc.1 or 1.0.0; it ships as an ordinary signed update.
- Nothing paid. No new dependency is expected; if one is needed, rule 5 applies.
- Machine rule: everything that needs administrator rights is tested in the CI isolation job and in the owner's VM, not on the owner's PC.

### What the threat model says about an app

The plan does not defend against flaws inside hosted apps: they are "contained, not fixed" (plan section 5, threat model). The app runner is where that containment becomes real. The aim is:

1. **An app that is broken into reaches only its own folder.** It cannot read SoiréeHost's secrets, config, logs or pipes, other apps' data, or the owner's profile, and it cannot listen beyond loopback or call out to the internet unless the owner allowed that in setup.
2. **Another program running as the owner cannot change what runs.** It cannot swap the program, its code, its arguments or its environment, and it cannot squat the app's port so that the site forwards to it instead.
3. **Nothing reachable without elevation can name a program to run** (S-31 kept).

Not defended against, as elsewhere: an attacker with administrator rights, and the app's own bugs, which it keeps within its box.

## Decision

### 1. Choosing the program, only in elevated setup

#### The new setup commands

| Command | Started by | Does |
| --- | --- | --- |
| `setup app-add` | The panel's Add app window, through the Windows prompt | Validates a description, shows its own confirmation, copies and pins the app, registers its service and firewall rules |
| `setup app-update <id>` | The app's Update code or Change settings button, through the prompt | Copies the code again from the source folder recorded at add, re-pins it, and applies changed settings |
| `setup app-remove <id> [--purge]` | The app's Remove button, through the prompt | Stops and deletes the app's service, firewall rules, program copy and record; `--purge` also deletes its data folder, logs and secrets |

Every ADR-0010 rule still applies: installed binary only, the setup mutex, interrupted updates first, closed-set exit codes, the event log, no ShellExecute from setup.

#### How the choice reaches setup

ADR-0010 says no setup command takes a path. The app runner needs one narrow exception, and this ADR records it rather than working around it:

- **The panel's Add app window is a form, not a choice.** It runs unelevated, as the owner, and collects: a name, the source folder, the runtime program (for example `C:\Program Files\nodejs\node.exe`), its arguments, the port the app listens on, non-secret environment variables, the names of secret variables, whether the app may call out to the internet, and its limits. It sends **nothing** to the supervisor. There is no control, pipe or MCP method for any of it.
- **The form becomes one argument to `setup app-add`:** a JSON description, base64url-encoded so that quoting cannot split it, at most 16 KB. The panel raises the Windows prompt for the installed binary with `setup app-add --description <text>`. Nothing else is accepted on that command line.
- **Setup treats the description as hostile input.** It decodes strictly (unknown fields refused, one value per key, sizes capped) and validates it with pure code that can be fuzzed (`FuzzAppDescription`), as `internal/config` does for settings.
- **Setup shows its own confirmation**, in a plain Windows message box from the elevated process, before it changes anything:

  > Add the app "blog-api"?
  > It will run: C:\Program Files\nodejs\node.exe server.js
  > Signed by: OpenJS Foundation
  > Code copied from: C:\Users\…\blog-api (2,431 files, 48 MB)
  > Listens on: 127.0.0.1:3000
  > Internet access: blocked

  A program running as the owner can open the panel's form, or raise the prompt with its own description, but it cannot answer this box for the owner without also passing the Windows prompt, and the box names exactly what will run. Paths in the box are the canonical paths setup resolved, not the text it was given.
- **The choice takes effect only when the box is accepted.** Cancel exits with a closed-set code and changes nothing.

#### What setup validates

- **The name** is the app's id: lowercase letters, digits and `-`, 1 to 24 characters, not already used. Everything the panel and MCP see is this id.
- **The runtime program** must be:
  - a plain file (one link, not a reparse point), ending in `.exe`, resolved to its canonical path;
  - in a folder chain that no account other than SYSTEM, Administrators and TrustedInstaller can write: the same descriptor check the supervisor applies to its own folders (S-22), run over the program's folder and every parent. This holds for Node and Python installed for all users under `Program Files`; it refuses per-user installs under `AppData`, the Microsoft Store's app aliases under `WindowsApps`, and anything in the source folder itself (owner decision 3);
  - not `cmd.exe`, `powershell.exe`, `pwsh.exe`, `wscript.exe`, `cscript.exe`, `mshta.exe`, `rundll32.exe` or `regsvr32.exe`, and not `soireehost.exe` or `cloudflared.exe`. A shell as the "program" would make its arguments the real command, outside the pinning below.
- **The arguments** are a list of at most 32 strings, each at most 1 KB, with no control characters. They are passed as a list and quoted by setup's own code (`syscall.EscapeArg` rules), never joined from text.
- **The source folder** must not be, or be inside, a folder that S-11 refuses (drive roots, `Windows`, `Program Files`, `ProgramData\SoireeHost`, a profile root, `AppData`, `.ssh`) or another app's folder.
- **The port** must be 1024 to 65535, not a port SoiréeHost uses (the worker's listener, cloudflared's metrics port), not another app's port, and not already listening when setup runs.
- **Environment variables** (section 4): names from `[A-Z_][A-Z0-9_]*`, at most 32 variables, values at most 4 KB, and never a name on the loader list.
- **Limits** within the ranges in section 2.

#### Where the program lives, and how it is pinned

- **The code is copied, never run in place** (owner decision 2). The owner's source folder is writable by the owner, so by any program running as the owner. Pinning only `node.exe` would leave `server.js` and `node_modules` open to change, and those decide what runs. Setup copies the whole source folder into:

  `%ProgramFiles%\SoireeHost\apps\<id>\code\`

  with a descriptor that lets SYSTEM and Administrators write and the app's service SID only read and execute (section 2). Ordinary users get nothing. The app's working folder is this copy.
- **The copy is made safely**, as DR-9 and the `winsec.Dir` pattern (ADR-0010, security review of 20 Nov 2026) require for an elevated process reading a tree the user controls:
  - every folder and file is opened by handle relative to its parent, without following reparse points; a junction, symbolic link, mount point or file with more than one hard link anywhere in the tree stops the copy (the owner is told which entry, by its path in the box);
  - files are read from handles held without write or delete sharing, and hashed while they are copied;
  - the tree has caps: file count, total size and depth (starting points 100,000 files, 2 GB and depth 32, measured at build time against a real `node_modules`);
  - the S-12 names (`.env`, keys, `.git` and the rest) are copied too, because the app may need them, but setup lists any it finds in the confirmation box, as the exposure check does for static sites, so a stray private key is a visible choice. They are never served by SoiréeHost; the app itself decides what it serves.
- **The pin** is written to the app record (below):
  - **the runtime program:** its canonical path, its SHA-256, and, where it is Authenticode-signed, the signer's name with its issuer (as S-61 compares a publisher). A signed runtime is pinned by publisher, so a runtime update from the same publisher (Node 24.1 to 24.2) is accepted; an unsigned runtime is pinned by hash only;
  - **the code:** a manifest of every copied file's relative path, size and SHA-256, and one SHA-256 over the manifest.
- **The app record** is `%ProgramFiles%\SoireeHost\apps\<id>\app.json`, written by setup with Administrators and SYSTEM able to write it, and the supervisor and that app's service SID able to read it. It holds the id, the source folder recorded at add, the pins, the arguments, the port, the non-secret environment, the secret names, the outbound choice and the limits. **The supervisor cannot change it**; nothing reachable without elevation can.

#### What happens when the file changes

- **Before every start** the app host (section 2) checks:
  1. the runtime: the same canonical path, a plain file, and either the pinned publisher with a valid signature, or the pinned hash;
  2. the code: every file in the manifest present with its size and hash, and no file in the copy that the manifest does not list (owner decision 4 sets how much is hashed at each start).
- **On any mismatch the app does not start.** The app host reports a closed-set code (`runtime_changed`, `runtime_unsigned_now`, `code_changed`, `code_missing`); status shows "The program for blog-api changed since it was added. Run Update code in setup to accept the change." The proxy site bound to it then reports its port not answering, as today.
- **A signed runtime that the owner updated** (same publisher, new hash) starts, and the new hash is recorded in status so the panel can show "node.exe was updated (OpenJS Foundation)". The record itself changes only at the next `app-update`.
- **The owner's own code changes** are accepted only through `setup app-update <id>`, which copies again from the recorded source folder, shows the box with the number of files added, changed and removed, and re-pins. The panel offers it as "Update code".
- **The copy is ACL-protected**, so a mismatch means an administrator, an offline change or disk corruption. Repair re-applies the descriptors but never re-pins: only `app-update` accepts new code.

### 2. The account it runs under

#### A service per app, run by a new `apphost` role

- **Each app is its own Windows service**, `SoireeHostApp-<id>`, registered by setup like the worker services (S-20):
  - account: its virtual service account `NT SERVICE\SoireeHostApp-<id>`, no password, no administrator rights;
  - service SID type **restricted**, so its token is write-restricted: it can write only where its own service SID (or a world-writable place, of which the folders below have none) is named;
  - required privileges: `SeChangeNotifyPrivilege` only (the same trimming the workers get); `DropPrivileges` at start removes anything else;
  - binary: the quoted `"%ProgramFiles%\SoireeHost\soireehost.exe" apphost <id>`;
  - start type: demand. The supervisor starts it (section 5), so the offline switch, crash loops and the panel all work in one place;
  - service descriptor: the supervisor may start, stop and query it; ordinary users may query; nothing else (S-20).
- **`soireehost.exe apphost <id>` is a new role**, the counterpart of the tunnel launcher. It reads its record, runs the pin check, connects to its own pipe from the supervisor, confines itself, starts the app program with `winsec.StartConfined`, captures its output, restarts it, and reports closed-set codes.
- **The app host and the app share one account.** The app can do anything the app host can, so the app host is given nothing the app may not have: its pipe carries only its own start message (with its own secrets) and its own reports. The supervisor treats everything from that pipe as the app's own words, untrusted: closed-set codes and bounded numbers, strictly decoded. Every check that matters for security (section 3) is made by the supervisor from what Windows reports, not from what the app host says.

#### Folders and registry

| Folder | SYSTEM, Administrators | Supervisor | The app's service SID | Control users | Others |
| --- | --- | --- | --- | --- | --- |
| `%ProgramFiles%\SoireeHost\apps\<id>\` and `code\` | Full | Read | Read and execute | None | None |
| `%ProgramFiles%\SoireeHost\apps\<id>\app.json` | Full | Read | Read | None | None |
| `%ProgramData%\SoireeHost\apps\<id>\data\` (the app's working data; `HOME`, `TEMP`, `TMP`, `APPDATA`, `LOCALAPPDATA` point here) | Full | Read (for backups, ADR-0016) | Modify | None | None |
| `%ProgramData%\SoireeHost\logs\apps\<id>\` | Full | Read and delete (rotation) | Append only (the app host writes) | None (read through the panel) | None |

- Created with `winsec.CreateFolderSDDL` in one call, owners named (rules 3 and 5), and added to the supervisor's S-22 table, so a changed descriptor, a link or a junction stops the supervisor from starting that app and Doctor reports it.
- **Every existing SoiréeHost folder already grants nothing to `Users`, `Authenticated Users` or `Everyone`** (the section 4 table), and no app SID is named in any of them. So the app cannot read the config, the secrets folder, the audit log, the access and firewall logs, the pipe-name folder, or another app's folders. A test proves this for every folder (section 8).
- **The app's profile.** A virtual account gets its own profile when its service first starts; its location and contents are measured at build time. The app host points the variables above at the app's data folder instead, so a well-behaved runtime writes there.
- **Registry.** The write-restricted token cannot write anywhere in `HKLM`. The app's own `HKCU` hive belongs to its account and is the one registry place it can change; that is its own state and harmless. SoiréeHost keeps nothing in the registry except the Apps entry and service keys, which only Administrators and SYSTEM can write.
- **Pipes.** The app host's pipe admits only that app's service SID (server-side caller check, S-30 rules); the control pipe admits only control users and so refuses the app. MCP's pipe likewise.

#### The job object

The app host joins its own job, with UI restrictions, and starts the app in a nested job:

| Limit | Starting point | Set where |
| --- | --- | --- |
| Kill on job close | Always | Fixed |
| No breakaway | Always (`JOB_OBJECT_LIMIT_BREAKAWAY_OK` off) | Fixed |
| Die on unhandled exception | Always | Fixed |
| UI restrictions (desktop, clipboard, global atoms, handles, display settings, system parameters, exit Windows) | Always, from the app host's job | Fixed |
| Job memory (all of the app's processes together) | 1 GB | Setup, 128 MB to 8 GB |
| CPU (hard cap, `JOB_OBJECT_CPU_RATE_CONTROL_HARD_CAP`) | 50% of the machine | Setup, 10% to 90% |
| Active processes | 16 | Setup, 1 to 64 (owner decision 6) |

- `StartConfined` gains a job memory limit and CPU rate control beside today's per-process memory cap and active-process limit. Both are measured at build time with a runtime that tries to exceed them.
- **Child processes** (owner decision 6): Node's `child_process`, Python's `multiprocessing` and many frameworks start helpers, so the child-process policy that cloudflared gets would break common apps. The recommendation is: allowed by default, all inside the app's job, bounded by the process limit and killed with the job; a per-app setting in setup forbids them (the cloudflared policy) for apps that do not need them.
- **Nothing outlives a stop.** Stopping the service closes the app host's job, which kills every process the app started.

### 3. Network

#### Inbound: loopback only (S-01)

The app chooses its listen address in its own code, so SoiréeHost cannot simply refuse to bind it. Three layers enforce S-01 instead:

1. **A firewall rule per app.** Setup adds a Windows Firewall rule "SoiréeHost app blog-api (block inbound)", Block, inbound, any program, scoped to the service `SoireeHostApp-<id>` (the firewall's service condition, which matches every process whose token carries that service SID, child processes included). Windows Firewall does not filter loopback, so the web worker still reaches the app; nothing from the LAN or the internet does. Setup adds no allow rule (S-02). Whether the service condition matches the app's child processes is measured in CI at build time; if it does not, the rule also names the runtime program path, and the next two layers carry the rest.
2. **A listener check by the supervisor.** Every few seconds while the app runs (5 s as a starting point), the supervisor reads the TCP and UDP listener tables with owning process ids (`GetExtendedTcpTable`, `GetExtendedUdpTable`, readable by any account) and the process tree from a process snapshot, rooted at the app host's process id as the service manager reports it (`QueryServiceStatusEx`), with creation times checked so a reused id is not mistaken for the app. If any process in the tree listens on an address other than `127.0.0.1` or `::1`, the supervisor stops the app's service, records `app.listen_outside` in the audit log, and status says "blog-api tried to listen on the network, not only on this PC, so it was stopped." This reads only what Windows reports, never the app host's word.
3. **A port owner check.** A proxy site bound to an app (section 6) forwards only while the listener on `127.0.0.1:<port>` (or `[::1]:<port>`) belongs to that app's process tree. If another process holds the port when the app should start, the app is not started (`port_taken`); if the owner changes while it runs, the supervisor marks the site's health "Port 3000 is held by another program" and tells the worker to answer 502 for that site until the app holds it again. This stops another program running as the owner from squatting the port and being published under the owner's site. A check by polling leaves a window of a few seconds; it is recorded, not hidden.

The S-10 rule is unchanged: the app's port is a loopback target, and SoiréeHost's own ports stay refused.

#### Outbound

- **Blocked by default** (owner decision 5). Setup adds a second rule, "SoiréeHost app blog-api (block outbound)", Block, outbound, scoped to the service, for every remote address except loopback. An app that is broken into then cannot fetch a second stage, join a botnet, or reach the home network.
- **Allowed per app only in setup**, as a box in the Add app form, shown in setup's confirmation box ("Internet access: allowed"). Then the outbound rule is not added. Changing it is `setup app-update`, because it is a firewall change and a weakening one.
- **Loopback is not filtered**, in either direction. An app can reach other local services (a local database the owner runs, the web worker's port, cloudflared's metrics port, S-04). This is the same as any local program and is recorded.
- **S-42** changes: SoiréeHost itself still opens only the tunnel and the update check. An app with internet access allowed makes its own connections; Settings lists each such app under "Outbound connections" beside SoiréeHost's two.

### 4. Supervision

#### Start, restart and crash loops

- **At boot** the supervisor starts every app whose state is "started" (the panel's last word for it), after its own start checks and before the web worker reports ready, so a site does not report its port down for the first seconds.
- **Restarts.** The app host restarts the program when it exits, with backoff: 1, 2, 4 … 60 s, reset after it has run for 5 minutes. It reports each exit with its exit code (a number) to the supervisor.
- **Crash loop** (owner decision 10): 5 exits within 10 minutes stop the restarts. The app host reports `crash_loop` and exits; the supervisor leaves the service stopped and the app in state "crashed" until someone presses Start. Status says "blog-api keeps stopping. It was restarted 5 times in 10 minutes and is now stopped."
- **The supervisor also watches the service** through the service manager: an app host that dies is restarted by the supervisor with the same backoff, counted in the same crash loop.
- **Pin check failures** are not crashes: they stop the app until setup is run (section 1).

#### Logs (S-18)

- The app host captures the program's standard output and error through pipes it creates (`StartConfined`'s handle list), and writes them to the app's log folder: lines at most 8 KB (longer lines cut, with a marker), files rotated at a size cap (10 MB, 5 files as a starting point), control characters other than tab replaced, invalid UTF-8 replaced.
- **Exact secret values are scrubbed** from every line before it is written, as the tunnel launcher scrubs the token (rule 15): every value of a secret variable, as given and in its base64 form, becomes `[redacted]`. A line too long to scrub reliably (over 64 KB before cutting) is dropped whole (R-21). SoiréeHost cannot mask secrets the app derives or prints in other forms; the user guide says so.
- **The panel reads them** through one new method, `app.logs`, paged with the existing limits, rendered as text through `VisibleText` (S-34). The app's output is the app's words and, through the app, visitors' words: it is treated as attacker-controlled text everywhere.
- **MCP gets none of it** (S-39): only counts of lines and of restarts.

#### Environment variables and secrets

- **The environment is built from scratch**, as for cloudflared: `SystemRoot`, `windir`, `SystemDrive`, `PATH` set to the runtime's folder and `System32` only, `HOME`, `TEMP`, `TMP`, `USERPROFILE`, `APPDATA` and `LOCALAPPDATA` set to the app's data folder, `PORT` set to the app's port, then the app's own variables.
- **Non-secret variables** (names and values) are chosen in setup and kept in the app record.
- **Secret variables:** their names are chosen in setup; their values are set either in setup or from the panel (owner decision 7):
  - stored in the supervisor's secrets store, DPAPI under the supervisor's account (S-40), one entry per app and name;
  - **write-only from the panel** (S-35): "Set" or "Replace" with the date it was set, never read back; `app.secret_set` takes an app id, a name the record declares, and a value, and refuses any other name. Setting one is audited by name, never value;
  - delivered to the app host over its pipe in its start message, and from there only into the program's environment. Never on a command line, so never in a process list (as S-23 does for the token); the message type redacts the values in `String` and `GoString` (rule 12).
- **The loader list.** Some variables change what runs, not what the program does: `NODE_OPTIONS`, `NODE_PATH`, `NODE_EXTRA_CA_CERTS`, `PYTHONPATH`, `PYTHONHOME`, `PYTHONSTARTUP`, `PYTHONUSERBASE`, `PYTHONINSPECT`, `PATH`, `PATHEXT`, `COMSPEC`, `SystemRoot`, `windir` and the variables the app host sets itself. Setup refuses all of them as the app's own variables, and the panel cannot set them as secrets, so neither route can make a pinned program load unpinned code. The list is measured against each supported runtime's documentation at build time and kept in one place.
- **The app can read its own secrets**, by design; that is what they are for. It cannot read another app's (its pipe serves only its own id) or SoiréeHost's.

#### Stopping on uninstall and removal

- **`setup uninstall`** stops every app's service first (waiting for every process in its job to exit, as DR-7 does for the workers), then deletes each app's service, both firewall rules, its program folder and record. With `--purge` it also deletes each app's data folder, logs and secrets; without it they stay, as the rest of `%ProgramData%\SoireeHost` does (owner decision 11).
- **`setup app-remove <id>`** does the same for one app; the panel asks first whether to keep its data.
- **`setup apply-update`** stops the app services with the three others and starts them again after the new version's repair; `setup repair` re-applies every app's service configuration, descriptors and firewall rules from its record. Repair never copies code or re-pins.

### 5. The control panel's limits

The panel can:

- **list apps** and their state (running, stopped, crashed, blocked by a pin check, port taken), restarts, memory and CPU use, and the pins as information: runtime path and publisher, number of files, when the code was added;
- **start, stop and restart** an app by its id: `app.start`, `app.stop`, `app.restart`. Each is an ordinary changing call with an audit entry; none is a weakening action under S-32, because whether the app is reachable from the internet is decided by its site, which keeps its own enable switch and confirmations (owner decision 13);
- **set or replace a secret value** for a declared name (if owner decision 7 is accepted);
- **read the app's logs** (`app.logs`);
- **bind a proxy site to an app**: the site's target is "App: blog-api" instead of a port. The supervisor takes the port from the record. This is the existing `site.put` with a new target kind that names an app id.

The panel cannot, by any method:

- choose or change the program, arguments, working folder, code, port, environment names or values, the outbound choice or the limits;
- read a secret back;
- start setup with anything but the fixed commands above. "Add app", "Update code", "Change settings" and "Remove" open the form or a confirmation and raise the Windows prompt; every one of them ends in setup's own confirmation box.

In the S-31 policy table the new methods take only an app id (validated against the records), a page cursor, and for `app.secret_set` a declared name and a value. No method takes a command, an argument or a path.

### 6. MCP's limits

ADR-0011's split, applied to apps:

| Call | Through MCP | Why |
| --- | --- | --- |
| App list and state, restart counts, pin check result | Read | Status, with no paths beyond the id; S-39 |
| `app.stop` | Allowed directly | It takes something offline, which S-38 lets an AI do |
| `app.start`, `app.restart` | **Approval request**, decided by the user in the panel | Starting runs code and can expose a site again |
| `app.logs` | Never; counts only | The app's output is strangers' text (S-39) |
| `app.secret_set`, anything in setup | Never | S-38: no secret and no setup through MCP |

**Recommendation (owner decision 8): approval-only for start and restart, with stop allowed directly**, because stopping only reduces exposure and the AI may already take sites offline. The alternative, never offering start and restart through MCP at all, is simpler and loses little: an app that crashed is one click in the panel. If the owner wants stop treated like the other two, the choice is approval-only for all three.

### 7. Doctor checks

Added to ADR-0012's table, in a new group "Apps", one row per app. All read-only (S-76); fixes follow S-77.

| Check (id) | What it reads | Problem when | Fix |
| --- | --- | --- | --- |
| `app.state` | The app's state and restarts | Crashed (crash loop), or stopped by the listener check | Explain; "Start" through `app.start` for a crash loop only after the cause is shown |
| `app.pin` | The last pin check result | Runtime or code changed or missing | Explain only: "Run Update code in setup to accept the change" (accepting new code is never a Doctor button) |
| `app.runtime_folder` | The runtime's folder chain descriptors | Now writable by an ordinary user (the owner changed the Node folder's permissions) | Explain only |
| `app.identity` | The app service's account, SID type, privileges, binary path and descriptor | Any field differs from the record | Repair |
| `app.folders` | The app's folders against the S-22 table | Any differs | Repair |
| `app.firewall` | The app's two firewall rules (or the one, with internet allowed) | Missing or different | Repair |
| `app.listen` | The supervisor's last listener and port owner checks | Listening beyond loopback; port held by another program | Explain |
| `app.outbound` | The outbound choice | Allowed (a Note) | Explain; change it in setup |
| `app.secrets` | Declared secret names | A declared secret has no value | Open the app at its secret field |
| `app.limits` | Job accounting | Killed at the memory cap, or held at the CPU cap most of the last hour | Explain |

### 8. Security requirements

Added to plan section 5.4 when the owner accepted them (owner decision 12, 28 Nov 2026). They use S-89 to S-93, the numbers given for this feature; the other post-1.0 records take the numbers before them.

- **S-89** The program an app runs, its arguments, its code, its port, its non-secret environment variables, the names of its secret variables, its internet access and its limits are chosen only by the elevated setup role, after setup shows them in its own confirmation and the user accepts. No control, pipe or MCP method takes a program, an argument, a path or an environment variable name; the panel and MCP name an app only by its id. The loader variables (`NODE_OPTIONS`, `PYTHONPATH` and the list in ADR-0017) are refused by every route.
- **S-90** An app's code is copied by setup into a folder only SYSTEM and Administrators can write, without following links or reading files that have more than one link, and pinned by a hash manifest; its runtime must sit in a folder chain no ordinary user can write and is pinned by publisher signature or hash. Before every start the pins are checked; on any mismatch the app does not start and status says so. Only `setup app-update` accepts changed code.
- **S-91** Each app runs as its own Windows service under its own virtual service account with a restricted (write-restricted) service SID, no administrator rights, privileges trimmed, in a kill-on-close job with no breakaway, UI restrictions, and job memory, CPU and process limits. It can write only its own data and log folders, and can read none of SoiréeHost's config, secrets, logs, pipes or other apps' folders.
- **S-92** An app is reachable only on loopback: a firewall rule blocks inbound traffic to its service; the supervisor checks the app's listeners from Windows' own tables and stops an app that listens on any other address; a site bound to an app forwards only while that app's process holds the port. Outbound traffic beyond loopback is blocked unless allowed for that app in setup, and Settings lists every app allowed out.
- **S-93** App secret values are DPAPI-encrypted under the supervisor's account, write-only from the panel, and delivered only to that app's own environment at start, never on a command line. The app's output is captured with line and size caps and rotation, scrubbed of exact secret values, rendered as text, and never passed through MCP except as counts. Uninstall stops every app and removes its service, rules and program copy; data, logs and secrets go with `--purge`.

## Tests and acceptance checks

Unit (everywhere):

- The description decoder: strict decoding, size caps, every field's validation, the shell and loader lists, port collisions; a fuzz target `FuzzAppDescription` added to `build/fuzz.ps1` and the long fuzz workflow.
- The copy planner against a test tree with a junction, a symbolic link, a file with two hard links, a tree over each cap, and a source folder S-11 refuses: each is refused before anything is copied (junctions from `testutil`).
- The pin check: a changed byte, a missing file, an extra file, a runtime with a different hash, a signed runtime with a new hash from the same publisher (accepted) and from another publisher (refused).
- The restart and crash-loop state machine; the backoff reset.
- The environment builder: only the listed variables, the redirections, no inherited variable; `String` and `GoString` redact secrets; a canary sweep over logs, errors, audit entries and status for every secret value as given and as base64 (rule 16).
- The log writer: caps, rotation, control characters, invalid UTF-8, the scrubber, and a 64 KB line dropped whole.
- The policy table: `app.start`, `app.stop`, `app.restart`, `app.logs`, `app.secret_set` take only ids, cursors and declared names; a test fails if any app method gains a string field that is not one of those (S-89).
- MCP's allow-list: `app.stop` allowed, `app.start` and `app.restart` produce approval requests, `app.logs` and `app.secret_set` absent.

Installed system (CI isolation job, tag `e2e`; the runner is elevated, so nothing here runs on the owner's PC):

- `setup app-add` with a description for a test app built in the job (a small Go HTTP server, and a Node app using the runner's Node, whose folder only Administrators can write), with the confirmation box answered by a `setuptesthooks` hook (not allowed with `production`, as ADR-0010 says).
- The service exists with the right account, SID type, privileges, binary path and descriptor; the folders and rules match the tables; the site bound to the app serves through the worker.
- From inside the app (a test app with a "probe" route): opening each SoiréeHost folder and file fails; writing outside its data folder fails; connecting to the control pipe and MCP pipe is refused; connecting out to a public address fails with outbound blocked and works when allowed.
- The test app listening on `0.0.0.0`: the supervisor stops it within the check interval and writes the audit entry.
- Another process holding the port first: the app does not start (`port_taken`); a squatter taking the port while the app is down: the site answers 502.
- A code file changed in the copy (as an administrator): the app does not start and reports `code_changed`; `setup app-update` accepts it.
- The memory cap kills the app; the process limit refuses the 17th process; stopping the service leaves no process from the job.
- A crash loop stops restarts after 5 exits.
- A per-user runtime under `AppData`, `cmd.exe` as the program, `NODE_OPTIONS` as a variable, and a source tree with a junction: each refused by setup with its code.
- `setup uninstall` with and without `--purge`: no app service, rule, program copy or (with purge) data, logs or secrets left.

Owner (once, in the VM):

- Add a real Node or Python app through the panel and the Windows prompt; read setup's confirmation box; reach the site through a quick share; restart the VM and see it come back; check from the host machine that the app's port is not reachable over the VM's network.

Acceptance checks for the feature:

- [ ] S-89 to S-93 each map to a passing test or a recorded manual check in `docs/SECURITY_CHECKLIST.md`.
- [ ] No control, pipe or MCP method takes a program, argument or path (reviewed with `security-review`, `differential-review` and `sharp-edges`).
- [ ] The elevated copy is reviewed for link and race attacks (`fp-check` on any finding), as the setup snapshot was on 20 Nov 2026.
- [ ] The owner approves the static Add app and app screens, then the wired ones.
- [ ] The owner's VM check passes.

## Options considered

### Who starts the app, and as whom

| Option | Assessment |
| --- | --- |
| A service per app under its own virtual account, run by an `apphost` role (chosen) | The same isolation the workers have (S-20, S-21), from Windows itself. Each app is cut off from the others and from SoiréeHost. Costs one service per app and a new role |
| A child of the supervisor, under the supervisor's account | The app would run with the supervisor's rights, including DPAPI access to every secret and write access to the config. Breaks S-20 and S-40. Rejected |
| A child of the web worker | Puts internet-facing code next to the worker's own; a broken app could rewrite the worker's state. Rejected |
| One shared `SoireeHostApps` account for all apps | One service and simpler setup, but every app can read the others' data and secrets. Rejected |
| A scheduled task as the signed-in user | Runs with all of the owner's rights, the problem the feature exists to solve. Rejected |
| AppContainer or less-privileged AppContainer | A stronger sandbox, but loopback between the worker and an AppContainer needs a loopback exemption, and Node and Python packages often fail inside one. Worth measuring later as extra hardening for apps that work inside it; not the base design |
| Docker or WSL | Not installed by default, large, and outside SoiréeHost's confinement. Rejected |

### How the choice reaches setup

| Option | Assessment |
| --- | --- |
| The panel's form passes a description; setup validates it and shows its own confirmation box (chosen, owner decision 1) | The panel's familiar form and text, no new method on any pipe, and the decision taken in the elevated process, which names exactly what will run. Needs one narrow exception to ADR-0010's no-path rule |
| A file dialog opened by elevated setup | No argument at all, but an elevated common file dialog loads shell extensions into an administrator process and lets whoever is at the keyboard browse and open things elevated. Rejected |
| An elevated terminal only (`setup app-add --description-file …`) | The smallest code, but a poor experience for the audience. Kept as a supported route for the same command, not the main one |
| A pending request through the supervisor | Would put a program to run on the control pipe, which S-31 and the owner's decision forbid. Rejected |

### Where the code runs from

| Option | Assessment |
| --- | --- |
| Copied into `Program Files` and pinned by a manifest (chosen, owner decision 2) | Another program running as the owner cannot change what runs. Costs disk space and an elevated step for each code change |
| Run in place from the owner's folder, pinning the runtime only | No copy, edits take effect on restart, but any program running as the owner can change `server.js` and be published under the owner's site. Rejected |
| Run in place, with a hash manifest checked at each start | Detects the change but cannot stop it, and every edit by the owner would fail the check until setup runs anyway. No better than copying |

### Pin check depth at each start (owner decision 4)

| Option | Assessment |
| --- | --- |
| Hash every file at every start (recommended, if measured under 5 s for the caps) | Catches any change, including an administrator's |
| Check sizes and timestamps at each start, full hashes at add and daily | Fast, but trusts timestamps an administrator can set |
| Rely on the folder ACL alone | The S-22 check proves no ordinary user can change the copy; administrators are outside the threat model. Cheapest, weakest |

## Consequences

- The owner can run a Node or Python app as a site without keeping a terminal open, and an app that is broken into is boxed in by Windows itself, more tightly than the owner's own account.
- S-31 stays whole for every route reachable without elevation; setup gains three commands and its first path-bearing input, which is the most sensitive new code in the feature and gets the most review.
- Each code change by the owner needs the Windows prompt. That is the price of the pin; the user guide explains it.
- One more service, two more firewall rules and two more folders per app; uninstall and repair grow accordingly.
- The listener and port owner checks poll, so a misbehaving app can listen beyond loopback for a few seconds before it is stopped; the firewall rule covers that window for inbound traffic.
- Revisit: AppContainer hardening; more runtimes than Node and Python; an app that needs a LAN target (S-10's opt-in) rather than loopback.

## Owner decisions (28 Nov 2026)

The owner accepted all thirteen recommendations ("Accept all (Recommended)", 28 Nov 2026):

1. **How the program choice reaches setup.** Recommended: the panel's Add app form passes a description to `setup app-add`, and setup shows its own confirmation box naming exactly what will run, which the owner must accept. Alternatives: an elevated terminal only; a file dialog in elevated setup (not recommended).
2. **Where the code runs from.** Recommended: copied into `Program Files` and pinned; the owner's later code changes go through "Update code" with the Windows prompt. Alternative: run in place from the owner's folder (not recommended: any program running as the owner could change what is published).
3. **Runtimes installed per user** (Python or Node under `AppData`, or from the Microsoft Store). Recommended: refused, with a message to install the runtime for all users. Alternative: copy the runtime into the app's folder too.
4. **How much the pin check hashes at each start.** Recommended: every file, if the build-time measurement stays under 5 seconds for the caps; otherwise sizes at each start and full hashes at add and once a day.
5. **Internet access for apps.** Recommended: blocked by default, allowed per app only in setup and listed in Settings.
6. **Child processes.** Recommended: allowed inside the app's job, at most 16 processes, all killed with it; a per-app setting in setup forbids them. Alternative: always forbidden (breaks many Node and Python apps).
7. **Where secret values are set.** Recommended: names in setup only; values set or replaced from the panel, write-only, never read back. Alternative: values in setup only.
8. **MCP and apps.** Recommended: stop allowed directly (it reduces exposure, S-38); start and restart only as approval requests the owner decides in the panel. Alternative: start and restart never offered through MCP.
9. **Default limits.** Recommended: 1 GB memory for all of an app's processes, 50% CPU, 16 processes, and at most 4 apps.
10. **Crash loops.** Recommended: 5 exits in 10 minutes stops restarts until someone presses Start.
11. **Uninstall.** Recommended: an app's program copy, service and firewall rules are always removed; its data, logs and secrets only with "Also remove settings, the tunnel token and logs" (`--purge`), as for the rest of SoiréeHost.
12. **S-89 to S-93.** Recommended: accept them and add them to plan section 5.4 and `docs/SECURITY_CHECKLIST.md` as planned.
13. **Is starting an app a weakening action?** Recommended: no. Start, stop and restart are ordinary audited calls, because whether an app is reachable from the internet is decided by its site's own switch and confirmations.

## Action items (at build time, after 1.0.0 and after the other post-1.0 items)

1. [x] The owner's answers to the decisions above, recorded here and in `docs/HISTORY.md` (28 Nov 2026).
2. [ ] Measure: the firewall service condition with child processes, the virtual account's profile, the pin check time for a real `node_modules`, the copy caps, the job memory and CPU limits, the listener check interval, the loader list per runtime.
3. [ ] `internal/setup` (the three commands, the description, the safe copy, the confirmation box), `internal/apphost` (the new role), `internal/winsec` (job memory and CPU limits, the new folder descriptors), `internal/supervisor` (app records, service control, listener and port owner checks, crash loops, the new methods), `internal/ipc` (types with redaction), `internal/worker` (the app target kind and the 502 hold), `internal/gui` and the frontend (Add app form, app screen, catalogue keys), with the tests above.
4. [ ] Doctor's app checks (section 7) and MCP's app tools (section 6).
5. [ ] The static screens to the owner for approval (`frontend-design`, `design:ux-copy`, `design:design-critique`, `design:accessibility-review`).
6. [ ] Rows for S-89 to S-93 in `docs/SECURITY_CHECKLIST.md`; an Apps section in `docs/USER_GUIDE.md`, including what an app's secrets and logs can and cannot protect.
7. [ ] `code-review` at `high`, `security-review` and `differential-review` before merging; ships as an ordinary signed update.
