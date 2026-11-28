# ADR-0013: Permanent free address through Tailscale Funnel

**Status:** Proposed (design only; built after 1.0.0, third item on the roadmap after 1.0)
**Date:** 28 Nov 2026
**Deciders:** Owner

## Context

Today SoiréeHost offers two ways online (ADR-0007):

- **Quick share.** A random `trycloudflare.com` address with no account, which changes whenever the tunnel restarts (S-51).
- **Tunnel-token mode.** A permanent address, but only for a hostname on a domain in the user's Cloudflare account. The owner has no domain, and buying one is ruled out by the budget rule (plan section 12, Domain). Tunnel-token mode with a real hostname is still not verified.

The plan's third item after 1.0 (section 9, owner decisions of 17 and 21 Nov 2026) is a permanent free address through Tailscale Funnel: `<node>.<tailnet>.ts.net`, served from a new role like the tunnel launcher that embeds Tailscale's Go library (`tsnet`) and forwards to the web worker on loopback, so the firewall still sees every request. The plan lists five things to settle first:

- a third outbound connection (S-42);
- Funnel only, so that no other tailnet device reaches it (S-01);
- the Tailscale sign-in key stored like the tunnel token (S-40);
- the dependency audit (S-75);
- Funnel's current bandwidth limits and free-plan terms.

This record settles them. It is the design stage only: no code, and rc.1 and 1.0.0 are unaffected.

### Facts checked on 28 Nov 2026 (rule 4)

**Funnel** (`tailscale.com/docs/features/tailscale-funnel`, last validated by Tailscale on 20 Jan 2026):

- Funnel is **available on all plans**, including the free Personal plan. It is still marked **beta**.
- Requirements: Tailscale 1.38.3 or later, MagicDNS on, HTTPS certificates on, and a `funnel` node attribute in the tailnet policy file. Turning Funnel on for a tailnet is done once, in a browser, by the tailnet's owner; Tailscale then issues certificates and adds the attribute (by default for `autogroup:member`).
- Limits:
  - DNS names only under the tailnet's own `ts.net` domain;
  - **ports 443, 8443 and 10000 only**;
  - **TLS only**, terminated on the user's device: the Funnel relay passes the encrypted TCP stream and cannot read it;
  - traffic is subject to **"non-configurable bandwidth limits"**, whose size Tailscale does not publish.
- Frequent certificate requests can hit Let's Encrypt's rate limits, which Tailscale warns can mean a wait of about 34 hours.
- The relay hides the device's IP address from visitors.

**Free plan** (Tailscale blog "pricing v4", 8 Apr 2026; pricing FAQ):

- One free **Personal** plan, up to **six users**, unlimited user devices.
- It is for **non-commercial use only**.
- Third-party pages quote a cap on tagged devices; Tailscale's own pricing page did not load for this check, so that number is not confirmed. This design uses no tags, so the cap does not apply.
- **Nothing in this design costs money.** A user who wants to use Funnel commercially would need a paid Tailscale plan; SoiréeHost says so and offers no paid route.

**`tsnet`** (module `tailscale.com`, checked through the Go module proxy and a probe build with Go 1.27.4):

- **Newest stable release:** `v1.106.1`, tagged 24 Nov 2026 (`ca97d565`); `v1.107.0-pre` is a pre-release and not used.
- **Licence:** BSD-3-Clause (`LICENSE` in the module), compatible with Apache-2.0.
- **Dependency tree:**
  - Importing `tailscale.com/tsnet` on `windows/amd64` links 367 non-standard packages from **37 modules**. Among them are gVisor's network stack, `wireguard-go`, `wireguard/windows`, `wintun`, `goupnp`, `go-proxyproto`, `certstore` and `golang.org/x/oauth2`. `go mod tidy` puts 611 modules in the build list, most of them test-only, such as the AWS SDK.
  - Building with Tailscale's feature tags `ts_omit_logtail,ts_omit_portmapper,ts_omit_ssh,ts_omit_taildrop,ts_omit_clientupdate,ts_omit_webclient,ts_omit_debug` cuts this to **34 modules** and drops `goupnp` and the port mapper. Two packages remain in name only: `logtail` and the `portmapper` type stubs.
  - A probe binary linking only `tsnet` is 29.7 MB, or 27.5 MB with those tags. SoiréeHost already links `x/net`, `x/crypto` and `x/sys`, so its own growth will be smaller; the size is measured at build time.
- **`govulncheck`:** "No vulnerabilities found", both with and without the feature tags (28 Nov 2026).
- **API, as read in `tsnet/tsnet.go` at v1.106.1:**
  - `ListenFunnel("tcp", ":443", tsnet.FunnelOnly())` returns a TLS-terminating listener. Connections arrive only from the internet, never from the tailnet.
  - `Store ipn.StateStore` replaces the default state file.
  - `Dir` holds the rest. Its comment says logs are uploaded to `log.tailscale.com` unless that is turned off.
  - `Port` is the WireGuard UDP port (0 picks one at random).
  - `Hostname`, `Ephemeral`, `AdvertiseTags` and `RunWebClient` (off by default) set how the node presents itself.
  - Sign-in goes in this order: `AuthKey`, then the `TS_AUTHKEY` and `TS_AUTH_KEY` environment variables, then an OAuth client secret (`ClientSecret` or `TS_CLIENT_SECRET`) that mints a key, then workload identity federation. With none of these, tsnet gives a **login URL** that someone opens in a browser.
  - `tsnet` uses a **userspace TCP/IP stack**. It needs no TUN or Wintun driver and no administrator rights, so its listeners never appear in the Windows socket tables.
- **Knobs** (`envknob`):
  - `TS_NO_LOGS_NO_SUPPORT` stops the log upload;
  - `TS_DISABLE_PORTMAPPER` turns off UPnP, NAT-PMP and PCP;
  - `TS_DEBUG_ALWAYS_USE_DERP` opens no UDP socket at all, so every packet goes over Tailscale's DERP relays on TCP 443.

**Keys** (`tailscale.com/docs/features/access-control/auth-keys`, validated 30 Jun 2026; `.../key-expiry`, 5 Jan 2026; `.../oauth-clients`):

- **Auth keys** are available on all plans, and expire after 1 to 90 days (90 by default).
  - A **one-off** key is revoked automatically after first use. Tailscale warns that **reusable** keys are "very dangerous if stolen".
  - A device signed in with a key belongs to the user who made the key, unless the key carries tags.
- **Node keys** expire after **180 days** by default (the tailnet owner can set 1 to 180 days). When one expires, the node drops off until someone signs it in again. The tailnet owner can turn expiry off per device in the admin console. A tagged device has expiry off by default.
- **OAuth clients** never expire, can be revoked, and can mint auth keys for tags. Their API tokens last one hour.

**Comparisons:**

- **ngrok's free plan** (ngrok's "free plan limits" docs, checked 28 Nov 2026) gives one automatic dev domain that stays the same across restarts, with:
  - 1 GB of outgoing data a month;
  - one user, and up to three tunnels per agent;
  - a warning page shown to browser visitors (suppressed for 7 days after a click);
  - custom domains only on paid plans.
- **A Cloudflare named tunnel** is what tunnel-token mode already runs. It is free, but it needs a domain on Cloudflare, which costs money.

### Constraints

- Security requirements win over features (rule 3). Nothing listens beyond loopback (S-01, rule 6), there is no port forwarding (S-03), secrets are encrypted with DPAPI (S-40), and there is no telemetry (S-42).
- Nothing paid (budget rule).
- One binary (conventions), so `tsnet` is linked in, not shipped beside it.
- Nothing elevated runs on the owner's PC (machine rule). The installed checks run on a CI runner or in the VM.
- No AI features.

## Decision

### 1. A new role, `soireehost.exe funnel`, under its own service identity

- **Service.** Setup installs `SoireeHostFunnel`, a third worker service beside `SoireeHostWeb` and `SoireeHostTunnel`:
  - it runs as the virtual account `NT SERVICE\SoireeHostFunnel` with a restricted service SID and only `SeChangeNotifyPrivilege`;
  - its binary path is quoted;
  - its security descriptor lets `NT SERVICE\SoireeHost` start, stop and query it, and ordinary users only query (S-20).

  It is a separate account, not the tunnel launcher's, so the Tailscale node's keys are out of reach of cloudflared, the web worker and the supervisor alike.
- **Confinement** (S-21, as for the other workers): at start the role drops privileges, turns on the no-child-process policy, and joins a kill-on-close job with UI restrictions and a memory cap (to be measured; 256 MB is the starting guess). DLL loading is restricted to System32 (S-24).
- **`tsnet` runs in-process.** No child process, no `tailscaled`, no Tailscale CLI, and no Wintun or TUN driver: `tsnet`'s userspace network stack needs none of them, and no administrator rights. The role is built with the feature tags in Context (no log upload, no port mapper, no SSH, no Taildrop, no client updates, no web client, no debug handlers). Before `tsnet` starts, it also sets `TS_NO_LOGS_NO_SUPPORT=true` and `TS_DISABLE_PORTMAPPER=1` in its own process, so that a later Tailscale release that drops or renames a tag still cannot upload logs or ask the router to forward ports (S-03, S-42).
- **Fixed settings.** Nothing comes from the user except the choices in section 5:

  | Setting | Value | Why |
  | --- | --- | --- |
  | `Hostname` | `soireehost` (owner decision 7) | The address does not reveal the PC's own name |
  | `Store` | DPAPI-backed `ipn.StateStore` (section 3) | Keys never sit on disk in clear |
  | `Dir` | `%ProgramData%\SoireeHost\funnel` | The only folder `tsnet` may write |
  | `Ephemeral` | false | A permanent address must survive restarts |
  | `RunWebClient` | false | No management page on the tailnet |
  | `AdvertiseTags` | none | The device belongs to the user who signs in; no tailnet policy edits needed |
  | `Port` | 0, unused under DERP-only (section 4) | |
  | `Logf` | discarded | Backend logs are verbose debugging text |
  | `UserLogf` | scrubbed, to `logs\funnel\funnel.log`, rotated (10 MB, 3 kept) | Never passed on (section 6) |
  | `ControlURL` | Tailscale's default | A self-hosted control server (Headscale) has no Funnel |

- **One listener, Funnel only.** The role calls `ListenFunnel("tcp", ":443", tsnet.FunnelOnly())`. Connections come only through Tailscale's Funnel relays, from the public internet; other devices on the user's tailnet cannot reach the node at all, because the userspace stack has no other listener. The TLS configuration offers ALPN `http/1.1` only. With no extra listener, nothing on the tailnet can reach the PC through SoiréeHost, which keeps S-01's intent on the tailnet side.

### 2. How traffic reaches the web worker (S-01, S-05, S-06, S-14)

- **Dedicated loopback listener.** The web worker gets one extra Caddy server for Funnel, as it already has for each quick share. It listens on `127.0.0.1:<funnel port>`, from a new own-port range checked by `config.Validate` (8888 by default, outside the quick-share range 8788–8887; R-06).
- **Its only route** matches the node's `ts.net` hostname and runs the chosen site's normal handler chain: path rules (S-11 to S-13), the Coraza firewall in the site's mode (S-14), limits (S-15), headers (S-16) and logging (S-18).
  - Every other Host, and every request before the hostname is known, gets the same 404 as the main listener (S-06).
  - The main listener never serves the `ts.net` hostname.
- **The funnel role does not parse HTTP.** For each connection accepted from `ListenFunnel` (already TLS-terminated by `tsnet`) it:
  1. dials `127.0.0.1:<funnel port>`;
  2. writes a PROXY protocol v2 header carrying the visitor's address as `tsnet` reports it;
  3. copies bytes both ways, with an idle timeout and a cap on open connections (256 to start, measured at build time).

  The role's only job is moving bytes, so the code that faces the internet stays small and fuzzable.
- **Client address** (owner decision 8). The Funnel server in the worker takes the PROXY header through Caddy's `proxy_protocol` listener wrapper, accepted only from `127.0.0.1`, and requires it: a connection without one is closed.
  - On this server `CF-Connecting-IP` and every other forwarded-for header are dropped, so neither a visitor nor cloudflared's convention can set the client address there.
  - The per-client rate limit (S-15) and the logs then see real visitor addresses.
  - A local program could connect to the loopback port and claim an address. That is the same residual risk S-05 accepts for cloudflared on loopback, and it cannot reach anything a visitor cannot.
  - If the visitor address `tsnet` reports turns out to be the relay's, not the visitor's, at build time, this is reported to the owner before any code lands.
- **Exposure check.** Turning Funnel on for a site runs the same exposure check as going live (ADR-0008) and lists its findings in the confirmation dialog. A site Off in the firewall shows its standing warning there too.
- **Worker start check.** The web worker's socket check (S-01) still runs, and the new listener is loopback by construction: its address is built by code, never read from config.

### 3. Node state, keys and certificates (S-22, S-40)

- **The folder.** Setup creates `%ProgramData%\SoireeHost\funnel` in one call (`winsec.CreateFolderSDDL`, convention rule 3):
  - owner SYSTEM;
  - full control for SYSTEM and `NT SERVICE\SoireeHostFunnel`;
  - read-control only for `NT SERVICE\SoireeHost`, so the supervisor can run its S-22 check of this folder at every start;
  - no Administrators, no Users, no OWNER RIGHTS write.

  It joins the folder table in plan section 4 and the S-22 check.
- **The state store.** A SoiréeHost `ipn.StateStore` keeps each state key as one file, encrypted with DPAPI under the funnel account (the same calls as `internal/secrets`), written atomically. It holds the machine key, the node key and the rest of the node's profile.
- **Certificates: ACL only.** As read in `feature/acme/certstore.go` at v1.106.1, `tsnet` keeps certificates in the state store only on Kubernetes. Everywhere else, including with a custom store, it writes the certificate, its private key and the ACME account key as plain files in `Dir\certs`.
  - So those keys are protected by the folder ACL alone (SYSTEM and the funnel account), not by DPAPI. Anyone who can read them is already SYSTEM or an administrator, which the threat model does not defend against.
  - This is a stated exception to "keys are DPAPI-encrypted" (owner decision 12). The alternative is to ask Tailscale upstream to use the state store for certificates on every platform, and switch once it lands.
  - With log upload off, `Dir` holds nothing but `certs`, and a test checks that.
  - The role reuses a stored certificate until it is close to expiry and never asks for one at each start, so restarts cannot hit Let's Encrypt's rate limit.
- **Never stored, never shown:** node keys, certificate keys and any auth key never appear in config, logs, audit details, crash output or backups (S-40). Scheduled backups (ADR-0016) never include this folder; a restored PC signs in again.
- **Sign-out** (owner decision 9). The role logs the node out through `tsnet`, then deletes every state file. SoiréeHost holds no Tailscale API credential, so it cannot remove the device from the user's admin console. The panel says so and names the page where the user removes it.

### 4. Outbound connections and their confinement (S-42, S-02, S-03)

Funnel adds a **third outbound connection** to the tunnel and the update check. S-42 is amended to list it, and Settings lists all three.

- **What it talks to:**
  - Tailscale's control plane (`controlplane.tailscale.com`, TCP 443);
  - Tailscale's DERP relays (`derp*.tailscale.com`, TCP 443), which carry all packets to the Funnel ingress nodes.
  - DNS lookups go through the Windows DNS client service, not the role.
- **DERP only, no UDP** (owner decision 4). The role runs with `TS_DEBUG_ALWAYS_USE_DERP=true`, so `tsnet` opens no UDP socket at all: no WireGuard port and no STUN.
  - This trades speed for a property that can be tested: the funnel role has **no socket of any kind** in the Windows TCP and UDP tables except outbound TCP to port 443. That is S-01, checked the same way as for cloudflared.
  - The launcher-style listener check (ADR-0007 section 2) runs on the role's own process ID at start and every 30 seconds. Any listener or UDP socket makes the role stop serving Funnel and report `unexpected_socket`.
  - The knob is a debug knob, not a promised API, so a test pins its effect at every `tsnet` upgrade (the upstream watcher brings each one, S-65).
- **Firewall rules** (owner decision 5). Setup adds two outbound block rules scoped to the service, with fixed arguments as in ADR-0007 section 10:
  - `SoireeHost funnel block outbound udp` (`dir=out action=block protocol=UDP service=SoireeHostFunnel`);
  - `SoireeHost funnel block outbound tcp except 443` (`dir=out action=block protocol=TCP remoteport=1-442,444-65535 service=SoireeHostFunnel`).

  Block rules override allow rules, so a later mistaken allow changes nothing. Loopback traffic to the web worker is not filtered by Windows Firewall. The existing inbound block rule for `soireehost.exe` (S-02) already covers this role, because it is the same program. Remote addresses are not pinned: Tailscale's relay addresses change without notice.
- **No port mapping, ever.** The port mapper is compiled out and its knob set, so SoiréeHost never asks the router to open a port by UPnP, NAT-PMP or PCP (S-03). A test asserts that `goupnp` is not linked.
- **What Tailscale learns.** Tailscale's control plane learns the PC's public address, the node name, its OS and Tailscale version, as for any Tailscale device. The user guide says so. Request contents stay encrypted end to end between the visitor and the PC.

### 5. Sign-in and enrolment, with no browser in the service

The service never opens a browser and never sees the user's Tailscale password. The user links **their own** Tailscale account in one of two ways (owner decision 2):

- **A. Login link (recommended).**
  1. The user presses "Sign in to Tailscale" in the panel. The supervisor sends the role a plan with `signin: true`.
  2. `tsnet` starts with no key and produces a login URL. The role learns it from `tsnet`'s local client (the IPN bus `BrowseToURL` field, not log text) and checks it against `^https://login\.tailscale\.com/a/[0-9a-f]{6,64}$`.
  3. The panel shows it as text, with Copy and a locally generated QR code (S-34). The user opens it in their own browser, signs in to Tailscale there and approves the device.

  The link is single-use and expires; it only goes to pipe clients the S-30 ACL already admits. No key passes through SoiréeHost.
- **B. One-off auth key (fallback).**
  - The user creates a **one-off, non-reusable** key in the Tailscale admin console and pastes it into the panel's write-only field (S-35).
  - `secret.set` for `funnel_auth_key` checks its shape first: `tskey-auth-` and the documented character set, no whitespace, a bounded length. It refuses `tskey-api-` (API access tokens), `tskey-client-` (OAuth client secrets) and anything else, with "This is not a Tailscale auth key. Create a one-off auth key on the Keys page of the Tailscale admin console."
  - The supervisor stores it in its DPAPI secrets and hands it to the role in the next plan only (redacted by `String` and `GoString`, convention rule 12).
  - It **deletes** the key as soon as the role reports the node registered, or after 24 hours unused. The key is never placed in an environment variable, so `TS_AUTHKEY` stays unset.
  - SoiréeHost cannot tell a reusable key from a one-off one by its text, so the field's help says to create a one-off key and the guide shows how.
- **Refused:** OAuth client secrets, workload identity, reusable keys by intent, and tags. An OAuth client never expires and can mint keys for the whole tailnet: far more power than serving one site needs.
- **Enabling Funnel for the tailnet.** If the tailnet has not turned on MagicDNS, HTTPS or the `funnel` attribute, `ListenFunnel` fails. The role reports `funnel_not_enabled` (or `https_not_enabled`), with the enable link `tsnet` gives when it matches `^https://login\.tailscale\.com/f/[a-z]+\?node=[A-Za-z0-9]{1,64}$`, and otherwise the fixed admin console page. The user does this once in their browser.
- **Key expiry** (owner decision 3).
  - The role reports the node key's expiry time.
  - Status shows it ("Your Tailscale sign-in expires on 27 May 2027"); Doctor and notifications (roadmap items 1 and 4) warn 14 days ahead.
  - After expiry, status says "Signed out by Tailscale. Sign in again to bring the permanent address back."
  - SoiréeHost does not turn key expiry off; the guide explains that the user can do it for this device in the admin console, and what that trades.

### 6. What the role tells the supervisor (rule 15, R-21)

- **New worker role.** `funnel` joins the typed worker messages (ADR-0007 section 8). `DecodeWorkerMsg(data, "funnel")` accepts only:

  | Type | Direction | Payload |
  | --- | --- | --- |
  | `hello` | role → supervisor | `role: funnel` |
  | `load` | supervisor → role | `FunnelPlan`: `offline`, `enabled`, `target_port`, `signin`, `signout`, `auth_key` (redacted in `String`/`GoString`) |
  | `loaded`, `failed` | role → supervisor | fixed sentences |
  | `status` | role → supervisor | `FunnelReport`: `state` (`signed_out`, `awaiting_login`, `starting`, `serving`, `reconnecting`, `stopped`, `refused`), `hostname`, `login_url`, `enable_url`, `key_expiry`, problem codes from a closed set, `since` |
  | `stop` | supervisor → role | |

- **Validated twice.** The role and then the supervisor validate every field:
  - `hostname` must match `^soireehost(-[0-9]{1,3})?\.[a-z0-9-]{1,63}\.ts\.net$` and pass `config.ValidateHostname`;
  - each URL must match its pattern from section 5;
  - anything else is dropped and reported as `bad_report`.
- **Never passed on.** `tsnet`'s log text goes only to `logs\funnel\funnel.log`. Before writing, every line is scrubbed of any auth key (`tskey-` followed by its characters, as stored, convention rule 16), capped at 64 KB per line, and a line over the cap is dropped whole. The supervisor never receives `tsnet`'s words, only codes; it also checks every reason it receives against any auth key it holds, as it does for the tunnel token.
- **The hostname lives in memory.** The supervisor holds it as runtime input and passes it to `worker.BuildCaddyJSON` for the Funnel route, as it does a quick-share hostname (ADR-0007 section 4). The address is stable, but the node's state is its source of truth: if the user renames the tailnet or the node in the admin console, the new name arrives in the next report and the route follows.

### 7. Turning it on, and the offline switch (S-32, S-36)

- **Config.** `"funnel": {"site_id": "...", "port": 8888}`. Its presence means one site is published through Funnel (owner decision 6). New control methods, each going through the normal validated, versioned and audited change path:

  | Method | Weakening (S-32)? | Audit |
  | --- | --- | --- |
  | `funnel.signin {method}` (link or stored key) | Yes: it links this PC to an outside account | `funnel.signin` |
  | `funnel.enable {site_id}` | Yes: it publishes a site at a permanent public address | `funnel.enable` with the site and the exposure check's finding count |
  | `funnel.disable` | No | `funnel.disable` |
  | `funnel.signout` | No | `funnel.signout` |

- **The confirmation.** `funnel.enable` returns `confirmation_required` with a single-use token bound to the caller, method, parameters and the sentences shown (ADR-0009, SE-27). The sentences:
  - "This puts *site* on the public internet at a permanent address, *hostname*. Anyone who finds the address can reach it, and it does not change when the PC restarts."
  - "Search engines and scanners find new addresses quickly: every certificate is published in public logs."
  - "Tailscale's free plan is for personal, non-commercial use. Funnel is in beta and its speed is limited by Tailscale."
  - the exposure check's findings, if any.
- **Changing the site** published through Funnel is disable plus enable, and needs the confirmation again.
- **Offline switch.** `tunnel.set_offline` stops Funnel too. The plan carries `offline: true`, the role closes its Funnel listener and stays signed in, so going back online is quick. Nothing is reachable from the internet while the switch is on.
- **Rollback.** A rollback to a revision that turns Funnel on, or publishes a different site through it, needs confirmation and is audited as a weakening (the SE7-1 rule in ADR-0007 section 6). The automatic restore of the last good revision (S-41) never turns Funnel on.
- **Status.** `status.get` gains `funnel`:
  - `state`, `hostname`, `site_id`, `key_expiry`, warnings as sentences;
  - `login_url` and `enable_url` only while they apply;
  - `permanent: true`, with the label "Permanent public address through Tailscale."

  It never carries a secret.

### 8. How it differs from quick share

| | Quick share | Tailscale Funnel |
| --- | --- | --- |
| Address | Random, changes at every restart | Permanent `soireehost.<tailnet>.ts.net` |
| Account | None | The user's own free Tailscale account |
| Program | cloudflared, run as a confined child | `tsnet`, linked in, confined role, no child |
| TLS | Ends at Cloudflare's edge | Ends on the PC; the certificate key is in the funnel folder (ACL only) |
| Sites | Up to 4 at once | One (owner decision 6) |
| Limits | Cloudflare's quick-tunnel terms; for testing (S-51) | Tailscale's unpublished Funnel bandwidth limit; beta; non-commercial |
| Client address | `CF-Connecting-IP` from cloudflared | PROXY v2 header from the role |
| Labelled | Temporary, for testing | Permanent and public |
| Weakening to start | Audited | Confirmed and audited |

Both can run at the same time, for the same site or different ones.

### 9. Failure modes

| Failure | What the user sees | Behaviour |
| --- | --- | --- |
| No internet, or Tailscale's control plane or DERP unreachable | `reconnecting`: "Can't reach Tailscale. The address comes back when the connection does." | `tsnet` retries; the role reports with backoff |
| Node key expired | `signed_out`: sign in again | Funnel listener closed; nothing served |
| Device removed or disabled in the admin console | `signed_out` | State deleted on the next sign-in |
| Funnel, HTTPS or MagicDNS not enabled for the tailnet | `funnel_not_enabled` with the enable link | Nothing served until fixed |
| Let's Encrypt rate limit (stored certificate lost) | `cert_rate_limited`: "Tailscale can't issue a certificate yet. Try again in a day." | Retry with backoff; stored certificates prevent this in normal use |
| Funnel bandwidth limit reached | Slow site; no signal from Tailscale | Documented; not detectable |
| Funnel withdrawn or the free plan changed | `funnel_unavailable` | Quick share still works; the guide says so |
| DPAPI decryption fails (profile reset, moved disk) | `state_unreadable`: sign in again | Unreadable state deleted, never sent anywhere |
| Unexpected socket in the role | `refused` | Funnel listener closed and the role restarted; refused again after 3 tries |
| Web worker down | Visitors get a closed connection | The role keeps the node up; site health shows the worker |
| `soireehost` name taken in the tailnet | Address is `soireehost-1.<tailnet>.ts.net` | Shown as is; hostname pattern allows it |
| Tailnet or node renamed | New address in status | Route follows the next report |

### 10. Security requirements S-79 to S-83

Proposed for plan section 5 (a new "Tailscale Funnel (after 1.0)" block in 5.1), to be added when the owner accepts them:

- **S-79** The funnel role runs `tsnet` in its own process under its own virtual service account, confined like the other workers, with no child process, no TUN or Wintun driver and no administrator rights. It is built without log upload, the port mapper, SSH, Taildrop, client updates, the web client and debug handlers. It opens no listener and no UDP socket in Windows, and its only Funnel listener is Funnel-only, so no tailnet device reaches it.
- **S-80** Funnel traffic reaches the web worker only through its dedicated loopback Funnel listener. Its only route is the node's `ts.net` hostname, which runs the site's full handler chain (path rules, firewall, limits, headers, logging). It requires a PROXY v2 header from loopback for the client address and drops every forwarded-for header, `CF-Connecting-IP` included. The exposure check runs before a site goes on Funnel.
- **S-81** The Tailscale node state (machine and node keys) is encrypted with DPAPI under the funnel account. It sits in a folder that only SYSTEM and that account can open, which also holds `tsnet`'s certificate files (protected by that ACL; owner decision 12). The supervisor checks the folder at every start. An auth key, if used, is write-only, shape-checked (API tokens and OAuth secrets refused), never in an environment variable or on a command line, and deleted once the node is registered. `tsnet`'s text never reaches the supervisor, and its log file is scrubbed.
- **S-82** The funnel role's outbound traffic is TCP to port 443 only, enforced by firewall block rules bound to its service and by DERP-only operation. It never uploads logs and never asks the router to open a port. Settings lists Funnel as a third outbound connection (S-42 amended).
- **S-83** Signing in to Tailscale and publishing a site through Funnel are weakening actions: they take the S-32 confirmation, show the exposure check's findings, and are audited, as is a rollback that turns Funnel on. Signing out and turning Funnel off are audited. The offline switch stops Funnel. Status labels the address as permanent and public.

## Tests and acceptance checks

**Unit and fuzz (ordinary CI, no network):**

- `FunnelPlan` and `FunnelReport` decoding for the `funnel` role only. Each pipe's decoder refuses the other roles' messages (SE-21 pattern). `FunnelPlan`'s `String` and `GoString` print no key.
- Fuzz targets:
  - the report validator (hostname and both URL patterns);
  - the auth-key shape check: `tskey-api-`, `tskey-client-`, a tunnel token, whitespace and overlong input are all refused;
  - the PROXY v2 writer and the worker's reader round trip.
- The log scrubber: a canary auth key swept as stored, lines over 64 KB dropped whole (rule 15, rule 16).
- `config.Validate`: the Funnel port joins the own-port set, no proxy target may use it, and only one `funnel` block is allowed. Fuzzed with the existing config targets.
- Weakening: `funnel.enable` and `funnel.signin` without a token return `confirmation_required`; a token bound to another site is refused; a rollback that turns Funnel on needs confirmation and an automatic restore does not turn it on.
- Worker: the Funnel server 404s every Host but the reported hostname, closes a connection without a PROXY header, ignores `CF-Connecting-IP` and `X-Forwarded-For`, and runs the firewall (a CRS test payload blocked through the Funnel route).
- The DPAPI state store: round trip, atomic write, and a corrupt file reported as `state_unreadable`.
- A dependency test: the linked package list contains no `goupnp`, no `portmapper` implementation and no `ssh`/`taildrop` packages.

**In-process, with a stand-in (ordinary CI):**

- The role runs against Tailscale's in-repository test control server (`tstest/integration/testcontrol`), if its licence and footprint allow; otherwise against a fake `ipn` local client. It checks sign-in by link, sign-in by key (key deleted after registration), state written only through the store, signout deleting the state, and the offline switch closing the listener.
- The socket check: a stand-in that opens a UDP socket is refused with `unexpected_socket`.

**Installed system (CI isolation job only, convention: never on the owner's PC):**

- Setup creates `SoireeHostFunnel` with its descriptor and the `funnel` folder with the expected owner and DACL. The supervisor's S-22 check passes, and fails after the folder is changed.
- The two outbound block rules exist, bound to the service, with no allow rule.
- The role's process shows no listener and no UDP socket in the Windows tables. A full TCP connect scan of the runner's own addresses finds nothing new (the ADR-0007 substitute).
- A canary auth key is swept from process command lines, environments, config, logs and audit details.
- `TS_DEBUG_ALWAYS_USE_DERP` still yields no UDP socket on the pinned `tsnet` version (pins the debug knob at every upgrade).

**Live Funnel (manual, recorded in `docs/SECURITY_CHECKLIST.md`):**

- A live Funnel needs a real Tailscale account and its sign-in, which CI cannot do without storing a credential. So the live check runs in the owner's VM, with the owner signing in through the login link:
  - the site loads from a phone on mobile data;
  - a CRS test payload is blocked and logged with the phone's address;
  - another device on the owner's tailnet cannot reach the node;
  - turning the offline switch on takes the address down;
  - signing out removes the state.

**Dependency audit (S-75):** `supply-chain-risk-auditor` on the `tsnet` tree with the feature tags; `govulncheck -tags no_fs_access,<ts_omit tags>` in CI; a row in `docs/DEPENDENCIES.md` with the reason, the version, BSD-3-Clause, and the module count.

## Options considered

### How to reach Funnel: embedded `tsnet` role (chosen), the Tailscale Windows client, or `tsnet` inside the tunnel launcher

| Dimension | Own `tsnet` role | Tailscale client (`tailscaled` + CLI) | `tsnet` in the tunnel launcher |
| --- | --- | --- | --- |
| Rights | Virtual account, no admin | `tailscaled` runs as LocalSystem with the Wintun driver | Tunnel account |
| Exposure | Funnel-only listener inside the role | The whole PC joins the tailnet as a full device | Same as own role |
| Packaging | Linked in (one binary) | A second installer beside SoiréeHost | Linked in |
| Key separation | Own account and folder | Tailscale's own state, outside our ACLs | Keys share an account with cloudflared's token |
| Confinement | Same job and policies as other workers | None we control | The launcher's job allows child processes for cloudflared |
| Cost | Free | Free | Free |

The Tailscale client breaks "one binary", runs as LocalSystem, and puts the whole PC on the tailnet, against S-01's intent and S-20. Putting `tsnet` in the tunnel launcher saves a service but mixes two outside accounts' credentials under one identity, and a flaw in either stack would reach both. A separate role wins (owner decision 1).

### Permanent address without a domain: Funnel (chosen), a Cloudflare named tunnel, or ngrok's free plan

| Dimension | Tailscale Funnel | Cloudflare named tunnel | ngrok free plan |
| --- | --- | --- | --- |
| Cost | Free (Personal plan, non-commercial) | Free tunnel, but **needs a domain, which costs money** | Free, paid to remove limits |
| Address | `soireehost.<tailnet>.ts.net`, permanent | Any hostname on the domain | One dev domain under ngrok's, stable |
| Limits | Unpublished bandwidth cap; beta | Generous | 1 GB a month out; one user |
| Visitor experience | Direct | Direct | Warning page for browser visitors |
| Where TLS ends | On the PC | Cloudflare's edge | ngrok's edge |
| Embedding | BSD-3 Go library, 34 modules | Already embedded (cloudflared) | `ngrok-go` library or the closed agent; a third provider's terms |
| Fit with our firewall | Every request through the web worker | Already does | Would |

A named tunnel is already built (tunnel-token mode) and stays the route for anyone with a domain; for the owner it costs money, so it is not the answer. ngrok's warning page and 1 GB a month make a site unusable for ordinary visitors, and it would add a third provider's account and agent. Funnel is the only free permanent address that fits.

### Transport: DERP only (chosen) or direct UDP

Direct WireGuard over UDP is faster and is Tailscale's normal path, but `tsnet` then binds a UDP socket on all addresses and sends STUN. Those would show as a non-loopback endpoint, as QUIC would have for cloudflared (ADR-0007), and would need inbound UDP to work well. DERP only keeps the role at outbound TCP 443 and nothing else, which the S-01 check can test. Funnel traffic already passes through Tailscale's relays, so the extra hop costs less than it would for tailnet traffic. Revisit with measurements (owner decision 4).

### Client address: PROXY v2 header (chosen), an HTTP header added by the role, or none

- **An HTTP header** would make the role parse and rewrite HTTP, a second HTTP parser facing the internet.
- **None** would make every Funnel visitor look like `127.0.0.1`: one shared rate-limit bucket (S-15) and useless logs.
- **PROXY v2** is a fixed binary prefix, already implemented by Caddy's listener wrapper and by `go-proxyproto` (already in `tsnet`'s tree), and the role stays a byte copier.

### Sign-in: login link (chosen), one-off auth key (fallback), OAuth client (refused)

The login link means SoiréeHost never holds a Tailscale credential. An auth key helps where the user prefers pasting. An OAuth client secret never expires and can mint keys for the tailnet, so storing one would make SoiréeHost's secrets folder far more valuable for no gain.

## Trade-offs and limits

- **Tailscale is trusted** for the address, the relays and the certificate. It cannot read traffic (TLS ends on the PC), but it could stop serving the address. The threat model adds "a compromise of Tailscale" beside "a compromise of Cloudflare" as not defended against.
- **Beta and unpublished limits.** Funnel can change or end; the bandwidth cap is unknown and unmeasurable from outside. Quick share and tunnel-token mode stay.
- **Non-commercial.** Free-plan users may not run a business site through it. SoiréeHost states this and checks nothing.
- **The certificate key is on the PC**, unlike quick share, where TLS ends at Cloudflare. It is protected by the folder ACL (owner decision 12), and an attacker with administrator rights is out of scope.
- **Public certificate logs.** The `ts.net` name appears in Certificate Transparency logs when its certificate is issued, so scanners find it within minutes. That is said in the confirmation; the firewall in Block mode is the answer.
- **Debug knob.** DERP-only uses `TS_DEBUG_ALWAYS_USE_DERP`, not a stable API. The installed-system test pins its effect at each upgrade, and if it stops working, Funnel stays off and the role reports `refused`.
- **Size.** The binary grows by tens of megabytes, to be measured.
- **Doctor** (ADR-0012) gets new checks later: `funnel.signed_in`, `funnel.key_expiry` and `sys.outbound` listing three connections. They are added with Doctor's own rules (S-76 to S-78), not here.

## Consequences

- **Easier:**
  - the owner gets a permanent public address for nothing;
  - the roadmap's "permanent address" no longer waits on a domain;
  - the firewall, limits and logs apply unchanged.
- **Harder:**
  - a third worker service, a third outside account, a large new dependency tree tracked by the upstream watcher;
  - a manual live check, because CI cannot sign in.
- **Revisit:**
  - direct UDP, once a UDP-aware exposure check exists;
  - more than one site (ports 8443 and 10000, or a second node);
  - Funnel's terms at every `tsnet` upgrade.

## Owner decisions (to be asked)

Each has a recommended option; nothing is decided until the owner answers.

1. **Where `tsnet` runs.** (a) Its own role and service account, `SoireeHostFunnel` (**recommended**); (b) inside the tunnel launcher; (c) the Tailscale Windows client instead of `tsnet`.
2. **How the user signs in.** (a) The login link shown in the panel, with a one-off auth key as a fallback (**recommended**); (b) the login link only; (c) the auth key only. OAuth clients and tags are refused in every option.
3. **Tailscale key expiry (180 days by default).** (a) Leave the tailnet's setting alone, show the date, warn 14 days ahead, and explain in the guide how to turn expiry off for this device (**recommended**); (b) tell the user to turn expiry off during setup.
4. **Transport.** (a) DERP only, no UDP socket at all, outbound TCP 443 only (**recommended**); (b) direct UDP allowed, relying on the inbound block rule.
5. **Outbound firewall rules for the funnel service.** (a) Setup adds the two block rules (all UDP, all TCP except port 443) (**recommended**); (b) no outbound rules.
6. **How many sites on Funnel.** (a) One site on port 443 in the first version (**recommended**); (b) up to three, on 443, 8443 and 10000 (addresses with port numbers).
7. **The node's name.** (a) Fixed `soireehost`, so the address never shows the PC's name (**recommended**); (b) the PC's name; (c) a name the user types, validated as a DNS label.
8. **Visitor address.** (a) The role sends a PROXY v2 header and the worker trusts it from loopback only (**recommended**); (b) no visitor address (all Funnel visitors share one rate-limit bucket).
9. **Sign-out.** (a) Log the node out and delete its state, and tell the user to remove the device in the admin console (**recommended**); (b) keep the state for a later sign-in.
10. **Free-plan terms in the panel.** (a) The confirmation and the guide say Funnel is beta, speed-limited, and for non-commercial use on the free plan (**recommended**); (b) only the guide says so.
11. **Funnel and quick share together.** (a) Independent: both may run at once (**recommended**); (b) one or the other.
12. **Certificate keys.** `tsnet` writes the TLS certificate key and the ACME account key as plain files in its folder (outside Kubernetes it ignores a custom state store for them). (a) Accept folder-ACL protection for those files as a recorded exception, and ask Tailscale upstream to store certificates in the state store on every platform (**recommended**); (b) do not build Funnel until upstream changes that.
13. **Security requirements.** Accept S-79 to S-83 into plan section 5, and amend S-42 to list Funnel as a third outbound connection (**recommended**).

## Action items (at build time, after 1.0.0 and after Doctor and the MCP server)

1. [ ] The owner's answers to the decisions above, recorded here and in `docs/HISTORY.md`; status to Accepted.
2. [ ] Re-check every fact in Context: the newest `tsnet` release, Funnel's terms and limits, the free plan, the knobs and feature tags (rule 4).
3. [ ] Confirm that `tsnet` reports the visitor's address (not the relay's) on Funnel connections, and that the DERP-only knob carries Funnel; report to the owner if either fails.
4. [ ] `supply-chain-risk-auditor` pass, `govulncheck`, and the `docs/DEPENDENCIES.md` row (S-75); measure binary growth and the role's memory.
5. [ ] `internal/funnel` (role, state store, byte copier, scrubber), `internal/ipc` (role messages), `internal/config` (block and own port), `internal/worker` (Funnel server), `internal/supervisor` (methods, plan, status), `internal/setup` (service, folder, firewall rules), with the tests above.
6. [ ] Panel: the sign-in card, the Funnel switch on a site, the confirmation and status, with the static screen to the owner for approval (`frontend-design`, `design:ux-copy`, `design:accessibility-review`).
7. [ ] Rows for S-79 to S-83 in `docs/SECURITY_CHECKLIST.md`; plan section 4's folder table; `docs/THREAT_MODEL.md` (Tailscale as a trusted party); `docs/USER_GUIDE.md` gets a Funnel section.
8. [ ] The live check in the owner's VM, recorded.
9. [ ] `code-review` at `high` and `security-review` before merging; ships as an ordinary signed update.
