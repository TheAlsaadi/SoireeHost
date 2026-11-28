# ADR-0016: Scheduled backups of settings and site folders, with confirmed restore

**Status:** Proposed (owner decisions pending; design only, built after 1.0.0)
**Date:** 28 Nov 2026
**Deciders:** Owner

## Context

Scheduled backups are on the roadmap after 1.0 (plan section 9, owner decisions of 17 and 21 Nov 2026): backups "of settings and site folders to a folder the user picks, keeping the last few copies. Secrets are never included (S-40); restoring is a weakening action (S-32); the supervisor needs read access to site folders."

What exists today:

- **Settings history (S-41, ADR-0006).** The supervisor keeps `config\current.json`, the ten newest earlier revisions and the last one the web worker loaded. The Backups screen lists them; Restore is `config.rollback`, which confirms weakening changes (S-32) and is audited. This history sits on the same disk in the same folder tree, and `setup uninstall --purge` removes it.
- **Export and import.** `config.export` returns the settings without secrets; the control panel saves them as the signed-in user. `config.import` always needs confirmation, validates everything, re-checks every static folder, keeps the current tunnel settings and quick shares, and brings in static sites switched off unless the same folder is live now.
- **Site folders.** The web worker has inheritable read access. The supervisor's entry is on the folder itself only (SE-07), so **it cannot read the files inside**; the exposure scan runs in the web worker.
- **Secrets (S-40).** `secrets\<name>.bin` is DPAPI-encrypted under the supervisor's account on this machine.

What the owner would lose today if the disk failed or the PC were replaced: the settings, and any site folder they keep nowhere else.

Constraints:

- Security requirements win (rule 3). In particular S-31 (no method accepts an arbitrary path to write), S-40 (secrets never appear in backups) and least privilege (S-20, S-22).
- Nothing paid; no new dependency unless it earns its place (rules 5, S-75); no new outbound connection (S-42), port (rule 6) or elevated surface.
- Nothing here touches rc.1 or 1.0.0.

Two points in the roadmap text conflict with these, and this record proposes alternatives: a user-picked destination written by a service is an arbitrary path to write (S-31), and read access to site folders for the supervisor would give the account that holds the secrets a walk through folders that other programs can write to.

## Decision

### 1. What is backed up

| Item | Included | Notes |
| --- | --- | --- |
| Settings (`config.Config`, as `config.export` returns it) | Always | With the revision, the app version and the time |
| Static site folders | Only those the owner chooses, one by one | Off by default |
| Files in those folders under an S-12 never-serve name, or that the exposure check identifies as a private key or environment file | No | Counted and listed in the backup's report, so the owner knows to keep them elsewhere (owner decision 5) |

**Never included, encrypted or not (S-40):** the tunnel token and any other stored secret (including a later Funnel sign-in key and site password hashes), DPAPI blobs, the backup keys in the clear, pipe names, `control-users.json`. Also not included: access, firewall and audit logs (the audit chain is evidence, not something to restore), downloaded updates, program files, and the data of proxied apps. Proxy sites keep their data in the app's own folders and databases, which SoiréeHost does not know; the screen says so plainly.

**What comes back on another PC, or after a reinstall:**

| Comes back | Does not |
| --- | --- |
| Sites with their names, hostnames, firewall modes, limits and headers; update setting | The tunnel token: paste it again from the Cloudflare dashboard. DPAPI ties it to the old machine, and it is not in the backup anyway |
| Files of the chosen static folders, into a folder the owner picks | Other secrets set on the old PC (Funnel sign-in, site passwords): set them again |
| | Tunnel settings and quick shares: `config.import` keeps this PC's, as today; quick share links are temporary |
| | Folder permissions: granted again when the site is added or switched on from the panel |
| | Backup settings and the passphrase: choose them again |
| | Settings history, logs and the audit log |

Static sites arrive switched off, and each is checked for exposed files when switched on, as with any import today.

### 2. Who copies, and with what rights

| Step | Runs in | Account | Why |
| --- | --- | --- | --- |
| Schedule, settings, writing the archive, retention, verification | Supervisor | `NT SERVICE\SoireeHost` | Already holds the settings and the secrets store |
| Reading chosen site folders | New role `soireehost.exe backup`, its own service | `NT SERVICE\SoireeHostBackup` | Reads exactly the chosen folders; cannot read secrets or config |
| Copying a finished archive to the owner's folder, and writing restored files | Control panel or tray | The signed-in user, not elevated | Writes only what the user can already write; no service gets a user-chosen path |
| Web worker, tunnel launcher | Unchanged | | Nothing added to the roles that handle internet traffic |

- **The backup service** is a worker like the others: manual start, restricted service SID, only `SeChangeNotifyPrivilege`, started and stopped only by the supervisor (S-20), the S-21 limits (job object, no child processes, memory cap), a pipe of its own with a random name (DR-1), and the same inbound block rule (it is the same program). It opens no network connection. It runs only while a backup of files is in progress.
- **It writes nowhere.** It sends file names and bytes to the supervisor in bounded chunks; the supervisor writes the archive. It needs no write access to any folder.
- **Folder access is opt-in.** Choosing a site for backup makes the control panel add an inheritable read entry for the backup SID, through the SE-07 handle-based grant; unchoosing removes it. Sites not chosen are unreadable to it.
- **Walking a folder.** Through `os.Root` under the canonical root, after `sitecheck.CheckRoot` again. No link or junction is followed, files with more than one hard link are skipped, and names are checked with `sitecheck.NamePath`. Cloud placeholder files that cannot be read are skipped. Every skipped file makes the backup "complete with omissions", never silently complete.
- **Not a snapshot.** A shadow copy needs administrator rights. A file that changes while read is read again once, then reported.
- **New folder** in the plan's section 4 table, checked at start (S-22): `%ProgramData%\SoireeHost\backups\`, owner Administrators, SYSTEM full, Administrators read, supervisor modify. Plus a pipe-name folder for the backup pipe.
- **Arriving by update.** The new folder and service are created by setup. At build time, check against ADR-0010 whether an ordinary update runs a setup new enough to create them. If not, an updated install keeps backups unavailable, saying "Run Repair", until they exist; a missing backups folder must not make the update roll back.

### 3. Where backups go

- **Always:** the protected local folder. This protects against mistakes and a damaged config, not against a failed or stolen disk; the screen says so.
- **Optionally:** one folder the owner picks for a second copy (another drive, a network share, or a synced folder such as OneDrive) (owner decision 3). The path is a per-user preference of the control panel, not a supervisor setting. The tray reads each finished archive from the supervisor through the control pipe and writes it there as the user: to a `.partial` name, flushed, hashed against the supervisor's value, then renamed. It deletes only files it recognises as this installation's own backups, beyond the retention count.
- The consequence: the second copy is made while the owner is signed in. Missed copies are made at the next sign-in, and the screen shows the date of the newest second copy.
- **No archive leaves the protected folder unencrypted.** The supervisor refuses to hand one out until a passphrase is set, and then hands out only encrypted ones (S-102). A synced folder sends the file to a provider and to every device on that account; encryption is what keeps site data and settings private there. File names carry only the date and a random part.
- The chosen folder's permissions are the user's business and are not changed. If it lies inside a published site folder, the panel refuses it.

### 4. Format and integrity

- **One file per backup**, `soireehost-<UTC time>-<random>.shbackup`: a small fixed header (magic, format version, flags, the wrapped key bundle when there is one), a payload, and an authentication tag over everything before it.
- **Payload:** a tar stream (`archive/tar`) of `config.json`, the site files under `sites/<site id>/`, and a manifest naming every entry with its size and SHA-256, plus the omissions. Only regular files; no links, devices or extended records that change names.
- **Authentication:** HMAC-SHA-256 with a random key made on first use and kept in the secrets store. It is checked over the whole file **before any byte is parsed**. A plain hash would catch damage but not a rewritten file.
- **Encryption** (when a passphrase is set, for every archive, local ones included): the payload is encrypted to a key whose public half is enough to make backups; the private half and the HMAC key form the key bundle, kept in the secrets store and also stored in each header wrapped by the passphrase (a slow, salted key derivation). The recommended building block is the `age` format and library (owner decision 8), subject to S-75. The tag covers the ciphertext.
- **The passphrase** is set like a secret: write-only (S-35), never stored, at least 12 characters, typed twice, redacted wherever its type could be printed. Changing it needs confirmation; older backups still open with the old one. **A lost passphrase means a backup cannot be opened on another PC**, and the screen says this before saving it.
- **A tampered or foreign file** is refused with a plain reason. On this PC the stored key must verify it; otherwise the panel asks for its passphrase, which unwraps that file's bundle and verifies it. A passphrase proves the file was made by someone who has it, nothing more, so a restore still passes every check below.
- **A verified archive is still untrusted input:** strict decoding, caps on header size, entry count, entry size, total size and path length, names checked with `sitecheck.NamePath`, entries not in the manifest refused, and fuzz targets for the header, the manifest and the extractor. The settings inside pass `config` validation again (S-41).

### 5. Schedule and retention

- **When:** once a day while backups are on, at a time the supervisor picks (default 03:00 local), and on "Back up now". If the PC was off, one run starts a few minutes after the supervisor does. Never two at once; a run has a time limit (measured at build time).
- **Settings are on by default** (local copy only); site folders and the second copy are off until chosen (owner decision 6).
- **Nothing new, nothing written:** if the settings and every file are unchanged (compared with the last manifest by name, size and hash), the run is recorded as checked and no copy is made.
- **Retention:** the newest 7 backups. The newest complete one is never deleted to make room, and an old one is deleted only after the new one has been written, flushed, read back and verified.
- A backup with omissions counts as made, is shown as such, and does not push out the last complete one.

### 6. Disk space

- A total cap for the local backups folder (default 2 GB, adjustable) and a minimum of free space to keep on the volume (measured at build time).
- Before a run, the size is estimated from the chosen folders; a run that would break either limit does not start, and one that reaches a limit midway stops and removes its `.partial` file. Leftovers are removed at start.
- If one backup cannot fit under the cap, the screen says which sites are largest. Older backups beyond the retention rule are never deleted to squeeze it in.
- **Doctor (ADR-0012):** `sys.disk` is unchanged. One check is added, `backup.health`: Problem when the last run failed or no backup has been made for several days while on; Note when backups are off, no second copy exists, or the last one had omissions. Fix: "Back up now". It stays read-only and uses closed-set codes (S-76 to S-78).
- **Notifications (ADR-0014):** one kind is added, "backup failed" (including "not enough space"), through ADR-0014's list, settings and throttling; it carries a closed-set code and no path (owner decision 9).
- **MCP (ADR-0011):** at most the backup status (times, results, sizes) is readable. Reading, making a second copy, restoring, deleting and the passphrase are never offered.

### 7. Restore

- **Settings.** The panel asks the supervisor for the settings inside a chosen backup (`backup.settings`, read only: the supervisor verifies the file first), then calls the existing `config.import`. So there is **no second way to change settings**: validation, folder checks, the S-32 confirmation naming what changes, static sites switched off, the audit entry and the S-41 restore on a refused load all apply. The audit detail gains the backup's id and time.
- **Site files.** Never written over a live folder and never by a service. The owner picks a new or empty folder; the panel, as the user, writes the files there through `os.Root`. Nothing is published: the owner then points the site at that folder, or copies files back, and the exposure check runs as usual. The supervisor audits that the files of a backup were read out.
- **A file from outside** (new PC, second copy): the panel reads it as the user and sends it to the supervisor in bounded chunks, into a temporary place under the backups folder, within the space limits. The supervisor verifies it as in section 4, then it behaves like a local one.
- The settings history and its Restore stay as they are, on the same screen.

### 8. Control calls

| Method | Policy (SE-29) | Notes |
| --- | --- | --- |
| `backup.status`, `backup.list` | Read | Closed-set results; no secret |
| `backup.run` | Change | Rate limited; audited |
| `backup.configure` | Change; **Weakening** when it adds a site folder or removes the passphrase | Site ids only; no path |
| `backup.passphrase` | Weakening when one is already set | Write-only; audited before it is written |
| `backup.settings`, `backup.read` | Read | By backup id; `backup.read` returns encrypted archives or, for a restore of files, verified entries; reading out is audited |
| `backup.upload` | Change | Bounded chunks; supervisor-chosen names |
| `backup.delete` | Change | By id; audited |

No method accepts a path or a command (S-31). The backup settings live in the supervisor's config; `config.import` and a settings rollback keep the current ones, as with the tunnel settings, so an imported file cannot start reading a folder or turn backups off. A new config field must not stop an older program from reading settings after an update is rolled back; how is settled at build time.

### 9. The control panel

The Backups screen keeps Export, Import and Earlier versions, and gains: backups on or off, the list with date, size, contents and state, "Back up now", the site folders to include, the second-copy folder, the passphrase, and Restore on each row. All text from catalogue keys, outside text through `VisibleText` (S-34). The owner approves the static screen before it is wired up.

## Security requirements (proposed)

Added to the plan's section 5.5 and `docs/SECURITY_CHECKLIST.md` only when the owner accepts them.

- **S-99** A backup holds only the settings and the files of the site folders the owner chose. It never holds a secret, a DPAPI blob, an unwrapped backup key, a pipe name or a log, and it leaves out never-serve names, private keys and environment files, reporting each omission.
- **S-100** Site files are read only by an unprivileged role of its own, which can read only the chosen folders, follows no link out of them, cannot read secrets or settings, writes no file and opens no network connection. No service writes to a user-chosen path, and no control method accepts one.
- **S-101** Every archive is authenticated, and verified whole before any of it is parsed or restored. One that fails is refused. A verified archive is still read strictly, within fixed limits, and its settings pass the normal validation.
- **S-102** No archive leaves the protected folder unencrypted. Copies outside it are written by the signed-in user's process. The passphrase is write-only and never stored; the keys are kept in the secrets store.
- **S-103** Restoring settings goes only through the confirmed, audited import (S-32). Restoring files writes only into a new or empty folder the user picks, as that user, never over a live site, and publishes nothing by itself.

## Tests and acceptance checks

Unit and integration:

- A canary sweep: a planted tunnel token (as stored), passphrase, keys and pipe names appear in no archive (decrypted too), report, log or audit entry (S-99).
- Planted `.env`, private key, `.git`, junction out of the root, hard link and unreadable file in a site folder: none is in the archive, each is reported (S-99, S-100).
- Every flipped byte, truncation, appended data, swapped header and foreign key is refused before parsing (S-101). Fuzz targets for header, manifest and extractor; hostile tar entries (`..`, absolute, reserved names, links, oversize, too many).
- Without a passphrase `backup.read` returns no archive; with one, no plaintext marker is in the bytes returned (S-102).
- Restore: `config.import` is called and returns `confirmation_required`; file restore refuses a non-empty folder, a link and a published folder (S-103).
- Policy table and strict decoding for each new method; none has a path parameter.
- Schedule with a fake clock: missed run, overlapping run, unchanged run. Retention never removes the last complete backup, including when a run fails at each step. Space limits with a low free-space figure; `.partial` cleanup after a kill.
- Round trip: back up, restore on a fresh data root with the passphrase, compare settings and file hashes.

Installed system (CI isolation job, tag `e2e`):

- The backup account cannot read `secrets`, `config` or a site folder that was not chosen, and cannot write any site folder or the backups folder (S-100).
- It has no listening socket and makes no connection; it cannot start a child; the supervisor alone can start it (S-20, S-21).
- A standard second user cannot read the backups folder (S-22).
- Update from the previous release, then Repair if needed, then a backup; uninstall removes the service.

Acceptance:

- [ ] S-99 to S-103 each map to a passing test in `docs/SECURITY_CHECKLIST.md`.
- [ ] No new elevated code path, port or outbound connection (`security-review`, `differential-review`).
- [ ] The owner approves the static screen, then the wired one.
- [ ] In the VM: a scheduled backup runs, a second copy appears in the chosen folder, and a clean second install restores settings and files from it.

## Options considered

### Who reads the site files

| Option | Assessment |
| --- | --- |
| A backup role of its own (recommended) | Smallest rights: sees only chosen folders, no secrets, no network. Cost: a fourth service, pipe and setup step |
| The supervisor (the roadmap's wording) | Least code. But the account that holds every secret would walk folders other programs can write to, and needs inheritable read on them; one path mistake puts what it can read into an archive. Rejected unless the owner prefers fewer parts |
| The web worker | Already has the read access. But it faces the internet: if taken over it could poison backups so that bad content returns with a restore, and it would do heavy work in the serving process. Rejected |
| The tray, as the user | No new access at all, but backups happen only while signed in, and it reads with all of the user's rights. Rejected for making backups; used for the second copy |

### Writing the second copy

| Option | Assessment |
| --- | --- |
| Tray, as the user (recommended) | Keeps S-31; works with other drives, shares and synced folders under the user's own rights. Only while signed in |
| Supervisor writes to a configured path | Runs while signed out, but needs a method that sets a path to write (S-31), grants on user folders, and often cannot reach shares or synced folders. Rejected |
| Local folder only, owner copies by hand | Simplest and leaks nothing, but misses disk failure unless the owner remembers. Offered as the default state |

### Format and protection

| Option | Assessment |
| --- | --- |
| Authenticated container, `age` encryption (recommended) | One format, reviewed encryption, public-key backups so the passphrase is not kept. A new dependency to audit |
| The same with a construction built on the standard library | No dependency, but our own streaming encryption to get right and review |
| Plain zip with a hash | Opens anywhere, but anyone can rewrite file and hash, and cloud copies are readable. Rejected |
| Signing each archive with a key pair | Lets others verify without a secret, which nothing needs; HMAC is enough |

### Scope of each copy

Full copies are chosen: simple to verify and restore, and static sites are usually small. Incremental or deduplicated backups save space but add much code, and one damaged part breaks many backups. Paid or built-in cloud upload is out (nothing paid, S-42).

## Consequences

- The owner can recover settings and chosen sites after a mistake, and, with a second copy and the passphrase, after losing the PC.
- A fourth service and pipe to install, update, check in Doctor and test. The CLI gains the `backup` role.
- A passphrase the owner must keep; the app cannot recover it.
- Large folders or tight limits mean failed runs; limits and times need measuring.
- Proxied apps' data is not covered. A later app runner (ADR-0017) might name data folders; that needs its own decision.
- The roadmap's wording in plan section 9 ("the supervisor needs read access to site folders") changes if decision 2 is accepted.

## Owner decisions needed

1. **Site folders:** include them at all in the first version? *Recommended: yes, chosen site by site, off by default. The alternative is settings only first, which needs no new service.*
2. **Who reads site files:** *Recommended: a new, locked-down backup service. Alternatives: the supervisor (fewer parts, weaker separation).*
3. **A second copy outside the protected folder** (other drive, network share, OneDrive or similar): *Recommended: allow one folder, copied by the tray while you are signed in, always encrypted.*
4. **Passphrase and encryption:** *Recommended: required before any copy leaves the PC's protected folder; once set, local backups are encrypted too. A lost passphrase cannot be recovered.*
5. **Secret-looking files in site folders** (`.env`, private keys, `.git` and the other never-served names): *Recommended: leave them out and list them. The alternative, including them only in encrypted backups, saves more but puts credentials in every copy.*
6. **Schedule and retention:** *Recommended: daily, keep 7, "Back up now" button; settings backups on by default, everything else off.*
7. **Space limit:** *Recommended: 2 GB for local backups by default, adjustable, and never filling the disk below a floor measured at build time.*
8. **Encryption library:** *Recommended: `age` (free, open source), if its licence and dependency audit pass at build time; otherwise the standard library.*
9. **Notifications:** *Recommended: a "backup failed" notification, on by default.*
10. **S-99 to S-103:** *Recommended: accept them.*

## Action items (at build time, after 1.0.0)

1. [ ] The owner's answers, recorded here and in `docs/HISTORY.md`; S-IDs into the plan and checklist.
2. [ ] Check how an update creates the new folder and service (ADR-0010), and the settings field's effect on update rollback.
3. [ ] Check and audit the encryption building block (rules 4, 5, S-75).
4. [ ] Measure time limits, free-space floor, entry and size caps.
5. [ ] `internal/backup` (format, schedule, retention), the `backup` role, supervisor, ipc, setup, winsec, gui and frontend, with the tests above; `docs/THREAT_MODEL.md` and `docs/USER_GUIDE.md`.
6. [ ] Static screen approval; `code-review` at `high` and `security-review`; ships as an ordinary signed update.
