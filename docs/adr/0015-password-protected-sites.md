# ADR-0015: Password-protected sites, a login page with signed session cookies

**Status:** Proposed (design only, built after 1.0.0, fifth item on the roadmap after 1.0)
**Date:** 28 Nov 2026
**Deciders:** Owner

## Context

Password-protected sites are item 5 on the roadmap after 1.0 (plan section 9, owner decisions of 17 and 21 Nov 2026): a free way to keep a site private without a domain for Cloudflare Access. The owner wants to put a password, or a few named accounts, in front of a site, so that only friends who know it can open the site through the tunnel. The plan already says:

- only a strong password hash is stored, encrypted, never on disk where the web worker can read it;
- the per-client rate limit slows guessing, and access logs already drop the `Authorization` header (S-18);
- to settle: the browser's own prompt or a login page.

What exists today, and what this builds on:

- **The request path** (ADR-0005, ADR-0008). The web worker runs embedded Caddy with SoiréeHost's own handlers, in this order: security headers, rate limit, guard, request body limit, firewall (Coraza with the CRS), then `file_server` or `reverse_proxy`. One rate limiter per site is shared by its tunnel and quick share routes and kept across reloads (S-15); IPv6 clients are counted per /64.
- **The client address** is `CF-Connecting-IP`, trusted only because cloudflared on loopback is the worker's sole client; every other forwarded-for header is dropped (S-05).
- **TLS.** Visitors reach Cloudflare's edge over HTTPS (a `trycloudflare.com` address for quick share, the owner's hostname in tunnel-token mode). cloudflared carries the request over its encrypted connection and hands it to the worker in plain HTTP on loopback. The worker never sees TLS.
- **Secrets** (S-35, S-40). `internal/secrets` keeps each secret as a DPAPI blob under the supervisor's account, with SoiréeHost's entropy value, in the secrets folder that only SYSTEM and the supervisor can open (S-22). The control panel can set or replace a secret and see when it was set, never read it back. `secret.set` is write-only and its parameter type redacts the value in `String`/`GoString`; replacing a set secret needs a confirmation token (S-32). The site config (`internal/config`) holds no secret; the tunnel token is the only secret today.
- **The web pipe** carries the config from the supervisor to the worker in memory (`ipc.WorkerMsg`), and the exposure scan request and its report (ADR-0008).
- **Caddy 2.11.9** (the pinned version) has `basic_auth` with bcrypt and argon2id hashes. `golang.org/x/crypto` is already in the module graph (indirect), with `argon2`.
- **Weakening and audit** (S-32, ADR-0009). Weakening calls return `confirmation_required` with a single-use token bound to the caller, the method, the parameters and the sentences shown. Every changing call writes an audit entry.
- **Doctor** (ADR-0012, accepted) and the **MCP server** (ADR-0011, accepted): Doctor's checks are read-only (S-76) and its fixes are existing calls (S-77); through MCP an AI reads and reduces exposure only, and never carries a secret or a call that sets one (S-38).

Constraints:

- Security requirements win over features (rule 3). The feature adds no port, no listener and no outbound connection (S-01, S-42).
- Nothing paid (budget rule). The owner has no domain.
- No new dependency unless it earns its place (rule 5).
- It must not touch rc.1 or 1.0.0. It ships as an ordinary signed update after 1.0.0.

Not defended against, as in the threat model: a compromise of Cloudflare. Cloudflare terminates TLS, so it sees every password and cookie in any option below. A friend who shares the password is outside what a password can stop.

## Decision

### 1. Mechanism: a SoiréeHost login page with a signed session cookie

A new Caddy handler, `http.handlers.soireehost_auth`, written in-house like the rate limiter and the firewall module. When a site is protected, a visitor without a valid session gets a small login page; a correct password sets a signed session cookie, and later requests carry the cookie instead of the password. The hash is checked once per sign-in, not once per request.

The comparison and the reasons are in "Options considered". In short: HTTP Basic auth cannot limit guessing well (every request carries the password, so every request is a bcrypt or argon2 check), cannot sign anyone out, and shows the browser's bare prompt; Cloudflare Access is free for up to 50 users but needs a hostname in a Cloudflare zone, which the owner does not have (the same reason S-17 is out of scope).

### 2. What the owner sets

Per site, in the config (no secret in it):

- `protection`: `{"mode": "off" | "password" | "accounts", "session_days": 1-30}`, default `off`, `session_days` 7 (owner decision 4).
- **Shared password** (`password`): one password for everyone; the login page asks only for the password.
- **Named accounts** (`accounts`): up to 10 accounts, each with a name (1 to 32 characters from letters, digits, `.`, `-`, `_`; case-insensitive and unique per site) and its own password. The login page asks for name and password. Removing one friend's account leaves the others working, and the logs say which account signed in (owner decision 1).
- The config lists account names and when each was set. The password hashes and the site's session key are secrets (section 4).

Password rules (owner decision 3): 12 to 128 characters, any characters, no composition rules (NIST SP 800-63B); refused if it equals the account name, the site name or a hostname of the site, or is on a short built-in list of the most common passwords. The panel offers **Generate**, which makes a 20-character random password from an unambiguous alphabet with `crypto/rand` and shows it once to copy.

Protection covers every route of the site: its tunnel hostnames, its quick share link, and later its Funnel address (ADR-0013). There is no route that skips it.

### 3. The request path

The handler order becomes:

1. security headers;
2. rate limit;
3. guard;
4. **password protection** (only on a protected site);
5. request body limit;
6. firewall;
7. `file_server` or `reverse_proxy`.

- **After the guard**, so the S-12 and S-13 path rules still refuse bad requests first and the login code only sees clean targets.
- **Before the firewall**, so a stranger without a session never reaches the CRS. A protected site then costs a guesser almost nothing in firewall CPU (ADR-0008 section 5). Signed-in friends' requests still pass the firewall in the site's mode: protection is no reason to lower it.
- **Its own routes.** The handler owns two paths: `GET` and `POST /__soireehost/login`, and `POST /__soireehost/logout`. They shadow the same path in the site's own content; `Warnings()` notes a static site with a top-level `__soireehost` folder, and the exposure scan reports it. The login `POST` body is read by the handler itself, capped at 4 KiB, as `application/x-www-form-urlencoded` with strict decoding (fuzz target). It does not pass the CRS; the page is SoiréeHost's own fixed code.
- **Without a valid session**, a `GET` or `HEAD` for any other path answers **401** with the login page, `Cache-Control: no-store`, and the original target as the return path; every other method answers 401 with a fixed short body. Nothing of the site is served, and no response from the site leaks through (fail closed, S-85).
- **With a valid session**, the request goes on down the chain. For a proxy site, the handler removes its own cookie from the `Cookie` header before the app sees it, and drops any incoming `X-SoireeHost-*` header. It passes no identity header to the app in the first version (owner decision 9).
- **The login page** is one embedded HTML file with embedded CSS, no script, no outside resource, and its own `Content-Security-Policy: default-src 'none'; style-src 'self'; form-action 'self'; frame-ancestors 'none'` (the style is served from the handler's own path). Its text is fixed English with the site's name inserted as escaped text by `html/template`. It has a field for the name (accounts mode), the password, a hidden form token, and a "Sign in" button. Error text is one fixed sentence for every failure: "That did not work. Check the details and try again."
- **The return path** after sign-in is accepted only if `sitecheck.ParseTarget` accepts it and it starts with a single `/` (not `//` or `/\`); otherwise it is `/`. There is no open redirect.

### 4. Hashes and keys: where they live

- **The supervisor hashes.** The panel sends the plain password once, in a new write-only call (section 7); the supervisor validates it, hashes it with **argon2id**, and stores the result. The plain password is never stored, never logged, never written to the audit log, and its parameter type redacts it in `String`/`GoString` (rule 12). The supervisor drops its copy as soon as the hash is made; Go cannot guarantee the memory is wiped, which is recorded as a limit.
- **Parameters** (owner decision 2): argon2id, 64 MiB of memory, 3 passes, 1 lane, a 16-byte salt from `crypto/rand`, a 32-byte output, stored as a PHC string (`$argon2id$v=19$m=65536,t=3,p=1$...`). That is RFC 9106's second recommended option with one lane, and above OWASP's current minimums. Measured at build time: one check should take about 0.2 to 0.5 s on the owner's PC; if it is over 1 s the passes drop to 2 and this ADR records the figure. The PHC string carries its parameters, so they can be raised later; an older hash is upgraded only when the owner sets that password again, because the worker never writes secrets.
- **Storage.** Each site's hashes and its session key are one secret in the existing DPAPI store, named `siteauth_<n>` where `<n>` is the site's id in the store's name rule (`^[a-z][a-z0-9_]{0,31}$`). It holds a small strictly-decoded JSON document: the session key, a key generation counter, and the hash per account. It sits in the secrets folder, which the web worker's service account cannot open (S-20, S-22). It is never in the config, its history, an export, a backup (ADR-0016), a log or a crash report (S-40).
- **The session key** is 32 random bytes per site, made by the supervisor when protection is turned on. It is replaced, which signs everyone out, when: a password is replaced, an account is removed, protection is turned off, or the owner presses **Sign everyone out**.
- **To the worker, in memory only.** The supervisor sends the hashes and the key to the web worker in the web-pipe load message, in a separate field of `ipc.WorkerMsg` whose `String`/`GoString` redact it, next to the config, never inside the Caddy JSON written anywhere. The worker holds them in memory for the site's handler and never writes them to disk. Caddy's admin API stays off (S-04), so no one can read the loaded config back.
- **Why the worker holds the hash.** A compromised web worker already sees every password a visitor types and serves every file of the site, so the hash in its memory adds little; the alternative, a supervisor that checks passwords for the worker over the pipe, would put internet-driven argon2 load and plain passwords into the more privileged process (see "Options considered").
- **Rollback** (S-41): config revisions hold account names, not hashes. Rolling back to a revision with an account whose hash is gone leaves that account unable to sign in, and the panel says so; rolling back to a revision where the site is unprotected is weakening (section 7).
- **Fail closed.** If protection is on and the worker has no hash or no key for the site (a missing or unreadable secret, a decode failure, an account with no hash), the site answers 503 with a fixed body to every request, and `status.get` and Doctor report it. It never serves open.

### 5. Sign-in, guessing limits and lockout

- **One check per attempt, same answer every time.** An attempt with an unknown account name is checked against a fixed dummy hash with the same parameters, so time does not say whether the name exists. The argon2 outputs are compared with `subtle.ConstantTimeCompare`. Every failure gives the same status (401), page and sentence.
- **Who is counted.** The client address is Caddy's client IP from `CF-Connecting-IP` (S-05), IPv6 grouped by /64 as in the rate limiter. This trust holds only because cloudflared on loopback is the worker's sole client; any new route (the Funnel launcher, ADR-0013) must hand the worker the client address in the same trusted way, or every visitor counts as one client and one guesser locks everyone out of signing in. That is a condition on ADR-0013, recorded there at build time.
- **Per client address** (owner decision 5): at most 5 failed sign-ins in 15 minutes. After that, that address gets 429 with `Retry-After` for every sign-in attempt until 15 minutes after its last failure, without any argon2 check. A success clears that address's count.
- **Per site**: after 50 failed sign-ins in an hour from all addresses together, the site accepts at most one sign-in attempt every 10 seconds, from anyone, until the hour has passed with fewer. This slows guessing spread over many addresses without letting strangers lock friends out for long.
- **Never a permanent lockout.** All limits are time-limited and held in the worker's memory, kept across reloads like the rate limiter and reset when the worker restarts (a stranger cannot restart it). A friend who is already signed in keeps working throughout, because a valid session needs no sign-in. The panel can clear a site's counters ("Clear sign-in limits"), which is audited.
- **CPU and memory.** At most 2 argon2 checks run at once in the worker (128 MiB against the 1 GiB job cap, S-21); an attempt waits up to 5 seconds for a slot, then gets 503 with `Retry-After: 5`. The site's normal rate limit (S-15) still applies to every request first.
- **Doctor and notifications** see failure counts only (section 9).

### 6. The session cookie and CSRF

- **The cookie**: `__Host-soireehost_auth`, with `Secure`, `HttpOnly`, `SameSite=Lax`, `Path=/` and no `Domain`, and `Max-Age` of the site's `session_days`. The `__Host-` prefix makes the browser refuse it without `Secure` and on any other host. `Secure` is right even though the worker sees plain HTTP: the browser talks HTTPS to Cloudflare on every route. `Lax`, not `Strict`, so a friend who opens a shared link from a chat app arrives signed in; only top-level `GET` navigations carry it from other sites.
- **The value**: version, site id, account name (empty in shared-password mode), key generation, issue time and expiry, then an HMAC-SHA256 over all of it with the site's session key, base64url. The handler checks the MAC in constant time, then the site id, the key generation, the expiry and that the account still exists. Sessions are not kept in memory, so they survive a worker restart; they end at expiry, when the key changes, or when the account is removed. Each hostname gets its own cookie, so a friend signs in once per address (the tunnel hostname and the quick share link are separate).
- **No sliding renewal** in the first version: a session lasts `session_days` from sign-in, then the friend signs in again.
- **Sign out**: `POST /__soireehost/logout` clears the cookie. A link at the top of the site is not injected; the site's own pages can carry a form or link to it, documented in the user guide.
- **CSRF on the login and logout forms.** Both accept a `POST` only when:
  - `Origin` is `https://` plus the request's own Host, or, with no `Origin`, `Sec-Fetch-Site` is `same-origin`; a request with neither is refused;
  - and the form carries a token equal to the one in a short-lived `__Host-soireehost_form` cookie (same flags, `SameSite=Strict`, 10 minutes) set with the login page (double submit). This stops login CSRF, where another page signs a visitor in to the attacker's account.
- **What the site's own app does with its own forms** is unchanged and remains the app's job.

### 7. The control panel and the control API

- **Where:** the site's settings get a **Password** section next to Firewall: Off, Shared password or Named accounts; the account list with names and when each password was set (never the hash); Set or Replace password, Generate, Add account, Remove account, Sign everyone out, Clear sign-in limits; session length.
- **New control methods** on the control pipe, validated in the supervisor (S-31), strict decoding, with policy-table entries (ADR-0009):
  - `site.auth_set` sets the mode and session length, and sets or replaces one password (`site`, `account`, `password`); the password field is write-only and redacted;
  - `site.auth_remove_account`;
  - `site.auth_signout` (rotate the key);
  - `site.auth_clear_limits`;
  - `site.auth_status` (read): mode, account names, set times, whether the secret is present and complete, recent failure counts.
- **Confirmation and audit (S-32, S-88).** These are weakening and need the confirmation token, and their audit entry names them in `weakening`:
  - turning protection off, or moving from accounts to a shared password;
  - adding an account to a protected site (one more way in);
  - replacing a password, as `secret.set` already treats replacing a secret;
  - lengthening `session_days`;
  - rolling back to a revision where a site is less protected than now.
- **Not weakening, no confirmation, still audited:** turning protection on, removing an account, signing everyone out, shortening sessions, clearing limits (audited, not confirmed: it only undoes a delay).
- **Audit entries** hold the site, the account name and the action, never the password, the hash or the key.
- **A password is never shown again** after it is set, as with S-35. Generate shows the new password once, before it is sent.
- Strings come from the catalogue and outside text goes through `VisibleText` (rule 23, S-34).

### 8. The firewall and the exposure check

- **The firewall is unchanged.** Signed-in requests are inspected in the site's mode. Protection does not soften the Off and Detect only warnings (S-14), and the panel does not suggest lowering the firewall because a site is protected.
- **The exposure check is unchanged** (ADR-0008 section 9). A protected site with a `.env` or a private key still needs the same confirmation to go live: friends, a leaked password or a shared link can all reach the files. The dialog does not say "protected, so this is fine".
- **Warnings** gain a note for a protected site with no account that can sign in (section 4, fail closed).

### 9. Logging, Doctor and MCP

- **Logs.** The access log gains one field, `auth`, from a closed set: `none` (site not protected), `session` with the account name, `signin_ok` with the account name, `signin_failed`, `limited`, `unavailable`. The account name is logged only for a successful sign-in or a valid session; a failed attempt logs no name, because a typo'd name can be a friend's password typed into the wrong field. The password, the cookie value, the form token and the login body are never logged. S-18 already keeps `Cookie`, `Set-Cookie` and `Authorization` out and masks every query value. The activity view filters by these outcomes.
- **Doctor** (ADR-0012) gets one check, `prot.password`, read through `site.auth_status`: a Note for a protected site (so it is not forgotten), a Problem when a protected site has no account that can sign in or its secret is missing or incomplete (the site is answering 503), and a Note for a high recent failure count. Its fix opens the site's Password section; Doctor never sets, replaces or removes a password and adds nothing to its fix list (S-77).
- **MCP** (ADR-0011). Through MCP an AI may read whether a site is protected, its mode, the number of accounts, and counts of failed sign-ins. It never sees account names (the owner's friends' names), hashes, keys or passwords, and no MCP tool sets, replaces, removes or reveals a password, adds an account, signs anyone out, or turns protection on or off, not even as an approval request (S-38, S-88). Taking a site offline stays the way an AI reduces exposure.

### 10. Optional extras: decisions, not defaults

Neither is in the first version unless the owner decides so.

- **Per-path exceptions** (owner decision 6). A short list of path prefixes that skip the password on one site, such as `/.well-known/` or a public `/status`. Risk: a prefix match is easy to get wrong across decoding forms (SE-25); it would use one `sitecheck.Path`, match on whole segments, and be weakening to add. Recommendation: not in the first version.
- **Expiring links** (owner decision 7). A link that signs a friend in until a given time without the password: the panel makes a URL with a token MACed with the site's key and an expiry, the handler turns it into a normal session and redirects at once to the same path without the token (so it leaves the address bar and the `Referer`). Risk: links live on in chat histories and browser history until they expire; the access log already masks query values (S-18). Recommendation: not in the first version; if added later, at most 7 days, revocable through Sign everyone out, and making one is weakening.

### 11. Security requirements (proposed)

Added to plan section 5.2 once the owner accepts them. They take the numbers S-84 to S-88, reserved for this feature.

- **S-84** Passwords for protected sites are hashed by the supervisor with argon2id (64 MiB, 3 passes, 1 lane, 16-byte random salt) and stored only as a DPAPI secret in the secrets folder, with the site's session key. The plain password is write-only: never stored, logged, audited or read back. Hashes and keys reach the web worker only in memory over the web pipe, never in the config, its history, an export, a backup or a file the worker can read.
- **S-85** A protected site fails closed. Without a valid session, every route of the site (tunnel, quick share, later Funnel) serves only the login page; if the hashes or key cannot be loaded, it answers 503. A proxied app never receives the session cookie.
- **S-86** Sign-in guessing is limited per client address (`CF-Connecting-IP` under S-05, IPv6 per /64) and per site, with uniform answers and timing for unknown accounts and wrong passwords, a cap on concurrent hash checks, and time-limited lockouts that never end a valid session.
- **S-87** Sessions are `__Host-` cookies with `Secure`, `HttpOnly`, `SameSite=Lax` and a bounded lifetime, signed with HMAC-SHA256 under a per-site key that changes when a password is replaced, an account is removed, protection is turned off, or the owner signs everyone out. Login and logout `POST`s need a same-origin `Origin` or `Sec-Fetch-Site` and a double-submit form token; the return path is relative only.
- **S-88** Turning protection off, adding an account, replacing a password, lengthening sessions and rolling back to a less protected revision need the S-32 confirmation and are audited by account name only. Logs record sign-in outcomes, never a password, cookie, form token or login body. Doctor and the MCP server never set, replace, remove or read a password, hash or key.

## Tests and acceptance checks

Unit (worker, `internal/worker` or a new `internal/siteauth`):

- The handler order: a protected site's unauthenticated request never reaches the firewall or the file server (a recording handler below sees nothing); a guard-refused path is refused before the login code runs.
- Fail closed: no hash, no key, a truncated secret, an account without a hash, and a decode error each give 503 to every path, and never the site's content (S-85).
- Every route: the same site on a tunnel hostname and on its quick share hostname both require sign-in.
- Cookies: flags and prefix on every `Set-Cookie`; a tampered MAC, another site's cookie, an old key generation, an expired cookie and a removed account are each refused; a valid one passes; for a proxy site the upstream sees no `__Host-soireehost_*` cookie and no incoming `X-SoireeHost-*` header (S-87).
- CSRF: login and logout `POST`s with a foreign `Origin`, with no `Origin` and `Sec-Fetch-Site: cross-site`, with neither header, and with a wrong or missing form token are refused.
- Return paths: `//evil.example`, `/\evil`, `https://...`, encoded variants and control characters all become `/` (table test plus fuzz).
- Guessing limits with a fake clock: the 6th failure from one address in 15 minutes is 429 without a hash check; IPv6 addresses in one /64 share a count; the site-wide slow-down starts at 50; a signed-in session keeps working during both; limits survive a reload and clear on success (S-86).
- Uniform answers: unknown account and wrong password give byte-identical responses, and both run one argon2 check (counted through a test hook).
- Concurrency cap: a third concurrent check waits, and after 5 seconds gets 503.
- Fuzz targets: the login form decoder, the cookie decoder, the return-path check, and the secret document decoder.

Supervisor and ipc:

- `site.auth_set` hashes with the stated parameters (parse the PHC string), stores only the hash, and refuses passwords outside the rules; a weak or common password is refused.
- Policy table: each method has its entry; each weakening change in section 7 returns `confirmation_required` without a token, and each changing call writes its audit entry (S-88).
- Key rotation on replace, remove, protection off and sign everyone out: a cookie made before stops working after.
- Canary sweep: a marker password, its hash and the session key never appear in the config, its history, an export, the audit log, the access log, `status.get`, `site.auth_status`, `doctor.run`, the MCP tools' results, error messages or `String`/`GoString` of any message type (S-84, rule 12, rule 16).
- The web worker's service account cannot open the `siteauth_*` secret files (CI isolation job, as for the tunnel token).
- Rollback to an unprotected revision needs confirmation.

Frontend:

- The Password section: strings in the catalogue; account names render as text; the password field is never filled from the backend; Generate uses `crypto.getRandomValues` and shows the password once; weakening actions show the supervisor's sentences.

Installed system (CI isolation job, tag `e2e`):

- A protected site through the real worker: unauthenticated request gets the login page; signing in sets the cookie; the site then serves; signing out ends it; the access log holds `signin_ok` with the account name and no password.

Acceptance checks for the feature:

- [ ] S-84 to S-88 each map to a passing test in `docs/SECURITY_CHECKLIST.md`.
- [ ] No new port, listener, outbound connection, role or elevated code path (reviewed with `security-review` and `differential-review`); no new direct dependency beyond `golang.org/x/crypto` moving from indirect to direct, recorded in `docs/DEPENDENCIES.md` with `govulncheck`.
- [ ] Measured argon2 time and memory on the owner's PC recorded here.
- [ ] The owner approves the static Password section and the login page, then the wired ones.
- [ ] The owner checks it in the VM over quick share from a phone: the login page appears, a wrong password is refused, five wrong ones lock that phone out for 15 minutes while a signed-in browser keeps working, and the right password opens the site.

## Options considered

### Mechanism

**Option A: HTTP Basic auth through Caddy's `basic_auth`.**

| Dimension | Assessment |
| --- | --- |
| Complexity | Low: an existing Caddy handler with argon2id or bcrypt hashes |
| Cost | Free |
| Guessing limits | Weak. Caddy counts nothing; the only limit is the site's rate limit of 300 a minute, about 430,000 guesses a day per address |
| CPU | Every request carries the password, so every request is a hash check unless Caddy's cache is on, which keeps a map keyed on the password in memory |
| User experience | The browser's bare prompt, no site name, no way to sign out short of closing the browser, and some in-app browsers handle it badly |

Pros: least code; a standard every browser knows; nothing to sign. Cons: no real lockout, per-request hashing, no sign-out or session lifetime, the password travels with every request, and a weak story for friends on phones.

**Option B: a SoiréeHost login page with a signed session cookie (chosen).**

| Dimension | Assessment |
| --- | --- |
| Complexity | Medium: a new handler, a form, a cookie format, limits and CSRF checks, all in-house and testable |
| Cost | Free |
| Guessing limits | Strong: per address and per site, with lockouts and uniform answers |
| CPU | One hash check per sign-in; strangers never reach the firewall |
| User experience | A plain page with the site's name, a session that lasts days, sign-out, and named accounts |

Pros: real brute-force control, sign-out and key rotation, cheap requests after sign-in, a better page for friends. Cons: more code, which means more to test and fuzz; a login form brings CSRF and open-redirect questions, answered in section 6.

**Option C: Cloudflare Access.**

| Dimension | Assessment |
| --- | --- |
| Complexity | Low for SoiréeHost once set up (S-17: check the `Cf-Access-Jwt-Assertion` token), high for the owner (a Zero Trust account and policies) |
| Cost | Zero Trust's free plan covers up to 50 users, so the plan itself costs nothing |
| Availability | Needs a hostname in a zone on the owner's Cloudflare account. Quick share (`trycloudflare.com`) cannot carry an Access application. The owner has no domain, and buying one breaks the budget rule |
| Security | The strongest: sign-in at Cloudflare's edge, one-time codes by email, nothing reaches the PC before sign-in |

Pros: best protection, no password store on the PC. Cons: unusable today. Kept for later as roadmap item 11 and S-17, when a domain is available; this feature does not replace it.

### Where the password is checked

| Option | Assessment |
| --- | --- |
| In the web worker, hashes in memory (chosen) | The worker already handles the login body in plain text; holding the hash adds little to what a compromised worker gets. Keeps argon2 load in the confined, memory-capped process |
| In the supervisor, asked over the web pipe | Hash never in the worker, but the plain password still crosses the pipe, and internet-driven argon2 load and memory land in the more privileged process with the secrets. A compromised worker could also use it as an unlimited oracle. Rejected |

### Hash

| Option | Assessment |
| --- | --- |
| argon2id (chosen) | Memory-hard, current recommendation (RFC 9106, OWASP); in `golang.org/x/crypto`, already in the module graph |
| bcrypt | Fine and simpler, but not memory-hard, and it truncates input at 72 bytes |
| scrypt | Memory-hard, but argon2id is the better-studied current choice |

### Session state

| Option | Assessment |
| --- | --- |
| Signed cookie, stateless (chosen) | Survives worker restarts, nothing to store, sign-out of everyone through key rotation |
| Random session id with a table in worker memory | Lets one session be ended alone, but every restart signs everyone out and the table needs its own limits. Not needed for a few friends |

## Consequences

- The owner can share a site with a few friends for free, over quick share or a tunnel, without a domain.
- One new Caddy handler, one new secret per protected site, five new control methods, one access-log field and one Doctor check. The handler parses outside input (the form, the cookie, the return path) and gets fuzz targets.
- A protected site costs strangers almost nothing in firewall CPU, which also makes it harder to slow the PC down through that site.
- Passwords still pass through Cloudflare, and a compromised web worker could read them as they arrive; both are inside the existing threat model.
- The ADR-0013 Funnel route must give the worker a trusted client address, or the per-address limits fall back to the per-site one.
- What we will revisit: per-path exceptions and expiring links (section 10), an identity header for proxied apps, sliding sessions, and Cloudflare Access once a domain exists.

## Owner decisions (pending)

Each has a recommendation; nothing is built until the owner answers.

1. **One shared password, named accounts, or both.** Recommended: both, per site, with named accounts limited to 10. A shared password is simplest; named accounts let the owner remove one friend without changing everyone's password and show who signed in.
2. **Hash and parameters.** Recommended: argon2id, 64 MiB, 3 passes, 1 lane, adjusted only if one check takes over 1 s on the owner's PC.
3. **Password rules.** Recommended: 12 to 128 characters, no composition rules, refuse common passwords and the site's own names, and offer Generate.
4. **Session length.** Recommended: 7 days by default, settable from 1 to 30 days per site, with no sliding renewal; lengthening it is a weakening change.
5. **Guessing limits and lockout.** Recommended: 5 failures per address in 15 minutes, then 15 minutes of 429 for that address; above 50 failures an hour across all addresses, one attempt every 10 seconds for the site; never a permanent lock; signed-in friends unaffected.
6. **Per-path exceptions.** Recommended: not in the first version.
7. **Expiring links.** Recommended: not in the first version; if added later, at most 7 days and revocable.
8. **What counts as weakening.** Recommended: the list in section 7 (off, accounts to shared password, adding an account, replacing a password, longer sessions, rollback to less protection) needs confirmation; turning protection on, removing an account, signing everyone out and shorter sessions do not.
9. **An identity header for proxied apps** (such as `X-SoireeHost-User: alice`). Recommended: not in the first version; incoming headers of that name are dropped either way.
10. **S-84 to S-88.** Recommended: accept, and add them to plan section 5.2 and `docs/SECURITY_CHECKLIST.md` as planned.

## Action items (at build time, after 1.0.0)

1. [ ] The owner's answers to the decisions above, recorded here and in `docs/HISTORY.md`.
2. [ ] Measure argon2id time and memory on the owner's PC and record them here.
3. [ ] Move `golang.org/x/crypto` to a direct dependency: reason, licence (BSD-3-Clause) and a `govulncheck` run in `docs/DEPENDENCIES.md` (rule 5).
4. [ ] `internal/config` (the `protection` field, validation, warnings, weakening rules), `internal/secrets` (the `siteauth_*` document), `internal/ipc` (methods, redacted types, the web-pipe field), `internal/supervisor` (hashing, rotation, audit), `internal/worker` (the handler, limits, login page), `internal/gui` and the frontend, with the tests above.
5. [ ] The login page and the Password section to the owner for approval (`frontend-design`, `design:ux-copy`, `design:accessibility-review`).
6. [ ] Doctor's `prot.password` check (ADR-0012) and the MCP read fields (ADR-0011), after those features exist.
7. [ ] Rows for S-84 to S-88 in `docs/SECURITY_CHECKLIST.md`; a "Password-protected sites" section in `docs/USER_GUIDE.md`, including the sign-out form and the note that Cloudflare sees passwords.
8. [ ] `code-review` at `high`, `security-review` and `differential-review` before merging; ships as an ordinary signed update.
