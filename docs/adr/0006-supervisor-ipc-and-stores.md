# ADR-0006: Supervisor, named pipes, stores and service setup

**Status:** Accepted by the owner on 12 Nov 2026. Amendment of 6 Dec 2026 (EN-28, `secret.remove` in the control API table): proposed, for release 1.0.2
**Date:** 12 Nov 2026
**Deciders:** Owner

## Context

Phase 2 builds the supervisor and everything that keeps the web worker's internet-facing code away from secrets and settings (plan section 4, S-20 to S-24, S-30 to S-32, S-35, S-36, S-40, S-41). ADR-0001 fixed the process model: three services under three virtual accounts, talking only over named pipes. This record fixes the details: pipe protocol and ACLs, how each side proves who it is talking to, the control API, the stores on disk, worker self-limits, and what the Phase 2 `setup install` does.

Owner decisions taken on 12 Nov 2026:

- Admin-level tests (services, accounts, ACLs) run on GitHub's Windows runners only. Nothing admin-level runs on the owner's PC in this phase.
- The control pipe admits SYSTEM, elevated Administrators and the account that ran `setup install`, and nobody else.
- When a site is added, the control panel, running as the user who owns the folder, grants `NT SERVICE\SoireeHostWeb` read access to it. The supervisor checks the folder itself before serving it.

  The supervisor needs to open the folder for that check, and a folder inside a user profile admits no service account. So the control panel adds two entries with `winsec.GrantSiteAccess`:
  - `NT SERVICE\SoireeHostWeb`: read and list, inherited by everything inside;
  - `NT SERVICE\SoireeHost`: read-attributes and read-permissions on the folder itself only. This is enough to resolve its real path and read its access list, but not to read any file.

  Added after the Phase 2 code review.

## Requirements

Functional:

- The control panel reads status and config, changes sites, sets the tunnel token, reads the audit log and rolls config back, all through `\\.\pipe\soireehost-control-<random>`.
- The supervisor stores config and secrets, starts both workers, hands the web worker its Caddy config and the tunnel launcher its token, restarts a worker that dies, and stops both before it stops.
- A worker exits when its pipe to the supervisor closes.

Non-functional:

- One supervisor, at most a handful of control-panel connections, config changes a few times a day. Latency targets are human: a change applies within a second or two.
- Every message from outside the supervisor is untrusted until decoded strictly and validated.
- No TCP port anywhere in the control path.

## Design

```
control panel (user) ──\\.\pipe\soireehost-control-*──▶ supervisor (NT SERVICE\SoireeHost)
                                                       │  config\  secrets\  logs\audit\
                         \\.\pipe\soireehost-web-*  ◀──┤  (server side, owner = supervisor SID)
web worker (NT SERVICE\SoireeHostWeb) ─────client──────┘
tunnel launcher (NT SERVICE\SoireeHostTunnel) ──client── \\.\pipe\soireehost-tunnel
```

The supervisor is the server of all three pipes. Workers and the control panel are clients.

### Pipe protocol

Byte-mode pipes. Each message is a 4-byte big-endian length followed by that many bytes of JSON, at most 1 MiB. Decoding is strict: unknown fields, trailing data, wrong types and oversized frames end the connection.

Control requests are `{"id": n, "method": "...", "params": {...}}`; responses are `{"id": n, "result": {...}}` or `{"id": n, "error": {"code": "...", "message": "..."}}`. One request at a time per connection. Error codes are a closed set (`invalid`, `not_found`, `confirmation_required`, `forbidden`, `unavailable`, `internal`); messages are plain sentences for the control panel to show as text (S-34).

Worker messages are a closed set of types: supervisor to worker `load` (Caddy JSON or tunnel token) and `stop`; worker to supervisor `hello` (role and version), `loaded`, `failed` (reason) and `status`.

### Who is on the other end

| Check | How | Defends against |
| --- | --- | --- |
| Pipe DACL (control) | `SYSTEM`, `Administrators` and the installing user's SID get read and write-data (`0x12008b`), never `GENERIC_WRITE`, whose append bit on a pipe is the right to create a new pipe instance; `NETWORK` (S-1-5-2) is denied; nothing else | Other local users (S-30), remote access, a client standing up a rogue instance of the control pipe |
| Pipe DACL (workers) | Only that worker's service SID (`NT SERVICE\SoireeHostWeb` or `...Tunnel`) gets read and write-data | Any other local process |
| Remote clients | `PIPE_REJECT_REMOTE_CLIENTS` on every instance, plus the `NETWORK` deny | SMB access to the pipe |
| Caller identity, every connection | `ImpersonateNamedPipeClient`, read the thread token's user and groups, `RevertToSelf`. Clients connect at `SecurityIdentification`, so no impersonation privilege is needed and the supervisor cannot act as the caller. The SID must be the installing user's, `SYSTEM`'s, or carry an enabled Administrators group | Anything the DACL let through by mistake |
| Server identity, every client | The supervisor creates each pipe with `FILE_FLAG_FIRST_PIPE_INSTANCE` and sets its own service SID as owner. Clients read the pipe's owner with `GetSecurityInfo` and refuse to send anything unless it is `NT SERVICE\SoireeHost`'s SID (S-1-5-80-…, computed from the service name). Only a process running as that service can own the object | Pipe squatting: a local program that creates the pipe name first to collect the tunnel token or feed a worker a hostile config. The names carry 128 random bits chosen at every start (review finding DR-1, 12 Nov 2026): any user may create a named pipe, so a fixed name could be held while the supervisor restarts and keep it from starting. The supervisor writes each name to a pipe-name file in a folder of its own under `config` (`pipe-control\control.pipe`, `pipe-web\web.pipe`, `pipe-tunnel\tunnel.pipe`). Setup creates each folder with inheritable permissions that let only the pipe's clients, SYSTEM and Administrators read the file, and the supervisor writes it as a plain new file, which it owns and which takes those permissions (it cannot pass a descriptor of its own: the OWNER RIGHTS entry refuses any descriptor given at creation); clients open that known path (SeChangeNotifyPrivilege bypasses the folder's traverse check), check the file's owner, and dial that exact name, so they never search the pipe namespace and decoys cannot get in the way |

If the supervisor cannot create a pipe because the name already exists, it logs that someone else holds the name and refuses to start.

### Control API (Phase 2 set)

| Method | Does | Notes |
| --- | --- | --- |
| `status.get` | Version, supervisor state, each worker's state and last error, config warnings | |
| `config.get` | Current config | Never contains secrets (S-40) |
| `config.history` | Revisions with time, actor and summary | |
| `config.rollback` | Restore a revision | Validated again; audit entry |
| `site.put` | Add or replace a site | Full validation, root resolved with `sitecheck.CheckRoot` and the canonical path stored; checks from the folder's access list (`winsec.GrantsRead`) that the web worker's account, or a group every service account belongs to, can read it, and says how to fix it if not; `allow_lan` needs `confirm: true` (S-32) |
| `site.remove`, `site.set_enabled` | | Audit entry |
| `secret.set` | Set or replace the tunnel token | Write-only (S-35); confirmation required when one is already set (changing the tunnel is S-32) |
| `secret.status` | Which secrets are set, and when | No values, ever |
| `secret.remove` | Delete the tunnel token (EN-28, amendment of 6 Dec 2026, release 1.0.2) | Only `tunnel_token`; every other name (the audit anchor included) is refused without being repeated. Not a weakening change, so no confirmation token; the control panel asks first. Audited as `secret.remove` before the delete, and refused if the entry cannot be written, because the token cannot be put back; a delete that then fails adds `secret.remove.failed`. `not_found` when no token is saved. What it does to the tunnel: ADR-0007 section 5 |
| `audit.list` | Page through the audit log | Includes the result of a chain check |

No method takes a command line, and the only path any method accepts is a site folder to publish, which is resolved and checked, never written (S-31). Weakening actions return `confirmation_required` until the request carries the single-use confirmation token the supervisor issued for exactly that change (ADR-0009, SE-27), and every accepted change writes an audit entry naming the caller's SID. A weakening change stands only with its entry: if the audit log cannot be written, the change is undone before any worker loads it and the call fails, and replacing the tunnel token is audited before the token is written (Phase 7 Stage 3, 21 Nov 2026) (S-32).

### Stores (all under `%ProgramData%\SoireeHost\`)

- **Config (S-41).** `config\current.json` holds `{revision, saved_at, actor, summary, config}`. A change is validated, written to a temporary file in the same folder, flushed, and moved over `current.json` with `MoveFileEx(REPLACE_EXISTING | WRITE_THROUGH)`. The previous file is copied to `config\history\<revision>.json` first, and the ten newest history files are kept. The supervisor remembers the last revision the web worker loaded. If the worker reports `failed` for a new revision, the supervisor restores the last good one, reloads it, and returns the worker's reason to the caller. The same holds when the worker dies or times out while loading a change made through the control pipe.

  At a worker's reconnect (supervisor start, or a restart after a crash) a revision the web worker refuses, hangs on past the load timeout, or dies on at two connects in a row is replaced by the last good one and audited as `config.restored` with its cause (`refused`, `timed_out`, `stopped`); one death alone keeps the revision and reports it, because it may have another cause, and a slow first load gets the same 30 seconds as a change (owner's decision of 27 Nov 2026; `TestCrashAtConnectRestoresLastGood`, `TestHangAtConnectRestoresLastGood`, `TestOneCrashAtConnectKeepsSettings`). The supervisor may only start, stop and query the worker services (S-20), so a worker that stays stuck in a load runs until it is restarted (by Windows at the next boot, or by the owner); it then loads the restored revision. Written limit (same decision): the tunnel launcher has no last-good revision of its own, so a tunnel plan it does not take is kept with a warning (`config.Validate` already enforces everything the launcher checks). This affects whether the tunnel stays up, not what is exposed. History keeps the ten newest revisions, good or not, plus the last good one; a damaged `current.json` is set aside as `history\damaged-<time>.json`, which pruning does not remove.
- **Secrets (S-40).** `secrets\<name>.bin` holds `CryptProtectData` output under the supervisor's account (not machine scope), with fixed per-purpose entropy and `CRYPTPROTECT_UI_FORBIDDEN`. `secrets\<name>.json` holds only the time it was set. The value never appears in config, logs, audit entries or errors.
- **Audit (S-36).** `logs\audit\audit.log` is JSON lines: `{seq, time, actor, action, detail, prev, hash}`, where `hash` is the SHA-256 of the entry without `hash`, and `prev` is the previous entry's hash. The file is opened for append only. `actor` is always a SID and `action` a name from a closed set; `detail` keys that name a secret (`token`, `password`, `secret`, `key`, `credential` and the like) are refused, so a secret value cannot be filed under an obvious name (SE-15). Before every append the sequence number and hash of the entry being written (the anchor) are saved in the secrets store (SE-13, see *Audit anchor* below). At start, and on every `audit.list`, the chain is verified and checked against the anchor; a break is reported (at start through `audit_ok` and the Security page; the supervisor still starts), not repaired. What this detects is listed under *Audit anchor*.

### Audit anchor (SE-13, SE-15; amendment proposed 28 Nov 2026, accepted 3 Dec 2026; downgrade amendment proposed and accepted 5 Dec 2026, PR3-3)

**Status of this section:** Accepted (owner, 3 Dec 2026): option 1 below, the anchor in the DPAPI secrets store as implemented, is the choice for 1.0.0. Options 2 and 3 are not chosen; they stay listed so a later release can add either. The downgrade amendment below (PR3-3) was accepted by the owner on 5 Dec 2026, for 1.0.1. The rest of the record stays Accepted.

The hash chain starts from a fixed genesis and uses no key, so on its own it shows edits, removals and reorderings *inside* the file, but not a file cut short, deleted, or rewritten with every hash recomputed: each of those still chains (review finding SE-13). The earlier wording, "a removal is reported", overstated it.

The anchor closes that gap with what the design already has. Before each append the supervisor saves `{seq, hash}` of the entry it is about to write as the secret `audit_anchor` in the DPAPI store (`secrets\audit_anchor.bin`, under the supervisor's account). Verification then also checks that the entry the anchor names is in the file with that hash, and that no entry follows it. Saving the anchor first means an entry anyone else adds to the file is always past the anchor; if the anchor cannot be saved, nothing is written and the change is refused like any other audit failure (S-32). When it is not, the log chains its next entry from the anchor (sequence and hash), so the break stays in the file after later appends and restarts. `audit.Open` returns `audit.ErrBroken` with a usable log and the report; the supervisor records the break in `audit_ok` and keeps running, because refusing to start would let anyone who can damage the file stop the service.

What is detected, by whom:

| Change to the log | Detected? |
| --- | --- |
| An entry edited, removed, reordered, duplicated or added in the middle | Yes, by the chain (as before) |
| Entries cut off the end | Yes: the anchor's entry is missing |
| The file deleted or replaced by an empty one | Yes: the anchor says entries were written |
| Every entry rewritten with hashes recomputed (with or without extra entries) | Yes: the anchor's entry has another hash, or entries follow it |
| Correctly chained entries added at the end by someone other than the supervisor (to blame a change on a user, say) | Yes: they follow the anchor's entry |
| The anchor deleted or damaged | Damaged or unreadable: a break at that start, and the supervisor anchors the log again with an `audit.anchored` entry (reason `unreadable`), so later starts are clean but the entry stays; a removal made at the same moment is then not reported again. Deleted with the log still there: not a break, but an `audit.anchored` entry with reason `missing` shows the gap |
| Both the log and the anchor deleted | No: this looks like a new install |
| Both rewritten so that they agree | No |
| A crash or power loss after the anchor is saved but before the entry reaches the disk | Reported as a break (the anchor's entry is missing), and it stays in the file: the log cannot tell this from a removal |
| Correctly chained entries after the anchor's entry while setup's update journal names a version below 1.0.0 (a rollback to a pre-anchor build ran it) | Accepted once, with an `audit.anchored` entry (reason `older_version`); every other row above is still detected then (see the downgrade paragraph below) |

Who can do the undetected cases: the audit folder grants the supervisor append and read, Administrators read, and SYSTEM full control; the secrets folder admits only SYSTEM and the supervisor and is checked at every start (S-22). Rewriting the log needs SYSTEM or an administrator taking ownership of the file. Forging a matching anchor needs code running as the supervisor's account (DPAPI) or as SYSTEM; deleting the anchor needs SYSTEM, or an administrator who takes ownership of the secrets folder, which the next start's S-22 check refuses unless they also restore its owner and access list. So an administrator or SYSTEM who sets out to hide changes can still do it, with effort; the anchor stops a cut, a deletion or a rehash of the log file alone. This matches S-36's aim (a record of what the control panel and the supervisor did), not protection against a machine administrator, whom the plan's threat model does not defend against (docs/PLAN.md, "Not defended against").

Upgrade: a log written before the anchor existed opens without a break. The first start writes an `audit.anchored` entry (reason `missing`, `from_seq` the last entry) and anchors the log from then on. Older entries stay as they are; their actor and action strings are unchanged, so nothing needs migrating.

Downgrade to a version without the anchor (amendment of 5 Dec 2026, post-Stage 3 review finding PR3-3). `1.0.0-rc.1` and every earlier build append to `audit.log` but never move the anchor, and a rollback restores the program and `config\`, not `secrets\`. So after an update from rc.1 that started the newer supervisor once (which anchored the log) and was then rolled back, rc.1's entries follow the anchor's entry. Applied again, the update found them, reported them as added by someone else, and chained on from the anchor, so `audit_ok` stayed false for good: a false tamper report that nothing cleared. The anchor cannot tell an older version's entries from forged ones, because both are correctly chained entries after it. Something the supervisor's account cannot write has to say that an older version may have run. Setup's update journal (`update.json` beside `soireehost.exe`) does: only Administrators can write the program folder, and its `from` field names the version being replaced while an update is under way, which is exactly when a pre-anchor version can have run since the anchor was saved.

So the supervisor reads the journal at start. When it names a `from` version lower than 1.0.0, the first release with the anchor, `audit.Open` is told (`audit.AfterOlderVersion`) and accepts entries that follow the anchor's entry and chain from it. It then anchors the log at its end with an `audit.anchored` entry (reason `older_version`, `version` the older version, `from_seq` the anchor's sequence number), so the event stays visible in the log itself and later starts are clean. Everything else is checked exactly as before, and the tests run each case with the option on (`TestOlderVersionKeepsDetection`): entries cut off the end, a deleted file, a rewrite with recomputed hashes (with or without extra entries), a changed entry and an entry removed before the anchor are all still breaks, and they stay in the file. Correctly chained entries added at the end are still caught at every start without such a journal, which is every start outside an update from a pre-anchor version (`TestAuditAfterRollbackToOlderVersion`). What the change gives up is narrow: entries added after the anchor while such an update is under way, which is also when a pre-anchor version can legitimately add them; a forger would need to write while setup has the services stopped, or be an administrator, whom the anchor does not stop anyway. The same holds for any later downgrade below 1.0.0. A downgrade by uninstalling and installing rc.1 by hand writes no journal, so it is still reported once as a break; that path needs a deliberate uninstall of a release, and no release after 1.0.0 can be followed by a pre-anchor build through an update.

Options the owner could have chosen instead of, or on top of, the implemented one (1 was chosen on 3 Dec 2026; 2 and 3 are not chosen):

1. **Anchor in the DPAPI secrets store (implemented; chosen, 3 Dec 2026).** No new mechanism, no dependency, no setup change. Limits as above.
2. **Also write the anchor to the Windows Application event log on every append (not chosen).** Clearing that log is itself logged (event 104), so an administrator could not erase the anchor's history silently, and the entries are readable without SoiréeHost. Costs: an event source must be registered by setup (an administrator step, done on CI and in the VM), the event log has its own retention limits, and every control change adds an event the owner may not want.
3. **Key the chain (HMAC with a DPAPI-protected key) instead of a plain SHA-256 (not chosen).** Stops a rehash by anyone who cannot use the supervisor's DPAPI key, but on its own still misses a cut or a deletion, so it would come on top of option 1, not instead of it. Costs: a key to protect and to keep across reinstalls, or the old log stops verifying.

Decision (owner, 3 Dec 2026): option 1 for 1.0.0. Option 2 remains the answer if the owner later wants the anchor's history to survive an administrator.

### Worker self-limits (S-21, S-24)

At the start of every role, `SetDefaultDllDirectories(LOAD_LIBRARY_SEARCH_SYSTEM32)`. The control panel's WebView2 loads under it unchanged (checked on 12 Nov 2026: the window opens and `msedgewebview2.exe` starts), so no exception for the WebView2 runtime folder is needed.

Each worker, before it touches the network or its pipe:

1. Removes every privilege except `SeChangeNotifyPrivilege` from its token.
2. Joins a new job object with kill-on-close, one active process, all UI restrictions, and a memory cap (1 GiB for the web worker, 256 MB for the tunnel launcher; cloudflared gets its own job in Phase 3).
3. Turns on the child-process mitigation policy (`ProcessChildProcessPolicy`, no child processes). The tunnel launcher skips this one step, because it must start cloudflared; its job allows six processes instead (itself, the token tunnel's cloudflared and one cloudflared for each of up to four quick shares, ADR-0007). The supervisor confines itself the same way (one process, no child processes, 1 GiB), which S-21 does not ask of it.

A worker that cannot apply a limit exits instead of running unconfined.

### Services and setup (Phase 2 subset)

`soireehost.exe setup install`, run elevated:

- Copies itself to `%ProgramFiles%\SoireeHost\soireehost.exe`.
- Creates `%ProgramData%\SoireeHost\{config,config\pipe-control,config\pipe-web,config\pipe-tunnel,secrets,logs,logs\audit,logs\web,logs\tunnel,updates}` with protected (non-inherited) DACLs, from the folder table in `internal/supervisor` (`Paths.Folders`), which the supervisor also checks at every start:

  | Folder | Access |
  | --- | --- |
  | `config` | SYSTEM full, Administrators full, supervisor modify |
  | `config\pipe-control`, `config\pipe-web`, `config\pipe-tunnel` | SYSTEM full, Administrators full, supervisor modify, and read for that pipe's clients (the control users, the web worker, the tunnel launcher). The supervisor writes each pipe-name file as a plain file that takes these permissions: the OWNER RIGHTS entry refuses any descriptor a creator passes (DR-1) |
  | `secrets` | SYSTEM full and owner, supervisor modify; no one else (the S-22 check allows only these two) |
  | `logs\audit` | SYSTEM full, Administrators read, supervisor append and read |
  | `logs\web` | SYSTEM full, Administrators read, supervisor read, web worker modify |
  | `logs\tunnel` | SYSTEM full, Administrators read, supervisor read, tunnel launcher modify |
  | `updates` | SYSTEM full, Administrators read, supervisor modify |

- Registers the three services:
  - **Binary path.** Quoted, with the role as the argument.
  - **Accounts.** `NT SERVICE\SoireeHost`, `...Web` and `...Tunnel`, with no password.
  - **SID type.** Restricted service SID.
  - **Privileges.** Required privileges limited to `SeChangeNotifyPrivilege`.
  - **Start type.** Supervisor automatic, with recovery restarts and pre-shutdown notification. The two workers manual.
  - **Worker service security descriptors.** The supervisor's SID may start, stop and query; Administrators and SYSTEM have full control; interactive users may only query (S-20).
- Creates each missing folder with its final descriptor in the same call (`CreateDirectory` with security attributes), so a new folder never carries `%ProgramData%`'s permissions, even briefly. Otherwise a standard user could race setup to plant a file such as `control-users.json` (Phase 2 security review).
- Gives every folder an explicit owner: Administrators, or SYSTEM for `secrets`.
- Writes `control-users.json` as a new file, so it always takes the config folder's descriptor.
- Refuses to install over an existing `%ProgramData%\SoireeHost` that is a link or junction, that another account owns, or that holds any link, hard-linked file or entry owned by anyone but Administrators, SYSTEM or a SoiréeHost service. A standard user can create folders in `%ProgramData%`, so one could pre-create this folder with a planted config before the first install. Whether the folder exists is decided by creating it, so no gap is left between a check and the creation (DR-8).
- Refuses to install from a folder that anyone but the person running setup, Administrators, SYSTEM or TrustedInstaller could change, and holds the program open without write or delete sharing from the start, copying from that handle (DR-9).
- Records the installing user's SID in `config\control-users.json`, which the supervisor reads and only setup writes.

`setup uninstall` stops and deletes the three services and removes the program folder. With `--purge` it also removes `%ProgramData%\SoireeHost`. It first waits for every service process to exit, and keeps the folder if one does not (DR-7). It then takes ownership of every entry by walking the tree through open handles: each entry is opened relative to its parent's handle without following reparse points, and its descriptor is set on that handle, so a junction swapped in during the walk is never entered (`winsec.WalkTree`). It skips re-permissioning any file with more than one hard link, so a link planted in a log folder cannot carry the change to its target, and simply unlinks those.

Phase 6 adds:
- the Windows prompt;
- the Apps entry;
- firewall rules (in Phase 3);
- repair;
- self-delete;
- unpacking cloudflared (in Phase 3).

Note, 19 Nov 2026: ADR-0010 (accepted 19 Nov 2026) designs these Phase 6 additions, and ADR-0004 the update path.

### Lifecycle

1. **Supervisor start.**
   1. Verify every folder of the table: it must exist, must not be a link or junction, must be owned by SYSTEM, Administrators or the supervisor, and only the accounts the table names may change it; otherwise refuse to run (S-22; every folder, not only config and secrets, owner decision of 13 Nov 2026, review findings R-03 and R-25).
   2. Verify the audit chain.
   3. Load the config.
   4. Create the three pipes.
   5. Start both worker services through the service control manager.
   6. Wait up to 30 seconds for each to say `hello`.
   7. Send each its `load`.
2. **A worker's pipe closes, or the worker service stops.** Mark it down, restart it with backoff (1, 2, 4 … 60 seconds; the delay goes back to 1 second only after the worker has stayed connected for a minute), and record each restart in the audit log as `worker.restart`, because the supervisor may only read the worker's own log folder (review finding R-24, 14 Nov 2026). A load that is waiting when the worker goes away, or that gets no answer in time, counts as refused, so the change is undone (S-41, review finding R-22).
3. **Supervisor stop or pre-shutdown.** Send `stop` to both workers, close open control connections, stop both services, wait up to 10 seconds, then exit.
4. **Supervisor crash or kill.** The pipes close, both workers see end-of-file and exit; Windows recovery restarts the supervisor, which starts them again.

## Trade-offs

- **Length-prefixed JSON over a pipe, rather than gRPC or protobuf.** JSON reuses the strict decoding already used for config and needs no new dependency or code generator. The API is small, so a schema compiler would buy little.
- **Supervisor as the server of every pipe.** Workers never accept a connection, and a single owner check on the client side answers "is this really the supervisor". The cost: a worker started before the supervisor has its pipe up fails and is retried, which only the supervisor does anyway.
- **Identification-level impersonation, rather than reading the client's process token.** A non-admin service cannot open another user's process token. Identification level gives the SID and groups without the right to act as the caller.
- **The control panel grants folder access (owner decision).** It avoids a Windows prompt per site, because only the folder's owner can change its ACL without elevation. The supervisor still checks, through `sitecheck.CheckRoot`, everything that S-11 and the blocked-folder rules require. A folder the user does not own needs the user to fix access themselves; the error says how.
- **The installing user is the elevated token's user.** With over-the-shoulder elevation (a different admin types their password), that admin is recorded instead of the desktop user. Accepted for version 1; rerunning setup from the right account fixes it.

## Revisit later

- Several control-panel users picked at install (owner chose installing user only for now).
- AppContainer for the web worker (ADR-0001).
- A second machine-scope DPAPI key for backups (Phase 6/7, with backup export).

## Action items

1. [x] Owner: accept or amend this record. Accepted 12 Nov 2026.
2. [x] Phase 2: CI job on an admin runner that installs, runs the isolation checks, and uninstalls. Green on 12 Nov 2026 (run 43281534909).
