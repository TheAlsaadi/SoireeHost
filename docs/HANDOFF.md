# Hand-over

Status for fresh sessions after the first release, 7 Dec 2026 (the soak, rc.1, 1.0.0, 1.0.1 and 1.0.2 are over; their record is in `docs/HISTORY.md`). Read this after `CLAUDE.md`, then load the `soireehost-conventions` skill before changing code. Keep it short and current; delete it when it stops earning its place.

## 1. Current state (7 Dec 2026)

- Phases 0 to 7 are done. Released: **`v1.0.0`** (5 Dec 2026), **`v1.0.1`** (6 Dec 2026, tag on `f9c3fda`) and **`v1.0.2`** (published 6 Dec 2026, 2026-12-06T12:36:00Z): https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.2. Tag `v1.0.2` on `78691a3`, release run 47647999462. `releases/latest` names 1.0.2.
- **S-64 is Pass** (6 Dec 2026): the owner's in-app update from 1.0.0 to 1.0.1 kept the site, token and settings (`docs/SECURITY_CHECKLIST.md`, `docs/HISTORY.md`, 1.0.1). No result of the in-app update from 1.0.1 to 1.0.2 or of the EN-34 check is recorded in the repository.
- **1.1.0 is prepared** (7 Dec 2026): Doctor with EN-32 (pull request 56), the MCP server, off by default (58), the owner's VM checks (92: S-37 and S-77 Pass) and Doctor's stopped-service wording (93). Notes: `docs/release-notes/v1.1.0.md`; checklist: `docs/RELEASE_CHECKLIST.md`; pre-tag checks: `docs/HISTORY.md` ("1.1"). **Next:** the owner tags `v1.1.0` on the merge commit of the preparation pull request (after its CI is green and the release gate passes on it), approves the `release` environment, publishes the draft, then runs the in-app update from 1.0.2 to 1.1.0 on their PC, then the real AI app check with Claude Desktop (S-38, Partial until then; steps in pull request 58).
- **Open:**
  - EN-36 (approval requests in plain words, proposed) and the rest of `docs/BACKLOG.md`;
  - MCP revision 2026-07-28 (it has no `initialize`) is left for later; 1.1 offers 2025-03-26 to 2025-11-25 (ADR-0011, build record);
  - the quick share time in the VM was 7m22s on battery (38 s in CI); look again on a plugged-in PC if the VM allows (VirtualBox stalls with Memory integrity on).
- The VM "SoireeHost-check" is restored to its "clean" snapshot and powered off. Evidence of the VM checks is on the owner's PC under `C:\Users\moham\SoireeHost-review-artifacts` (`rc1-vm`, `v1-vm`).

## 2. After 1.0.0

ADR-0011 to ADR-0017 (`docs/adr/`) are all **Accepted** (owner, 28 Nov 2026), as designs. The owner chose four smaller releases (6 Dec 2026; `docs/HISTORY.md`, 1.1), each an ordinary signed update:

| Release | Items | ADR | State |
| --- | --- | --- | --- |
| 1.1 | Doctor and EN-32; MCP server | 0012, 0011 | Merged (pull requests 56, 58, 93); VM checks passed (92); prepared for the tag |
| 1.2 | Tailscale Funnel (perhaps a private tailnet mode) | 0013 | **The next build**, after 1.1 is published; see the upstream issue below |
| 1.3 | Notifications; password-protected sites | 0014, 0015 | Design; toast spike passed 29 Nov 2026 (`build/spikes/toast/`); amendment to ADR-0014 section 6 (shortcut and in-process click handler) accepted by the owner |
| 1.4 | Scheduled backups; app runner | 0016, 0017 | Design |

- **Funnel:** ADR-0013 needs an issue on `tailscale/tailscale` about where certificate keys are stored. Existing issue [#4597](https://github.com/tailscale/tailscale/issues/4597) covers it, so the draft is a comment for it: `docs/upstream/tailscale-cert-key-storage.md`. Tailscale issue drafted; the owner posts it. It is a public post: get the owner's go-ahead first.

General enhancement backlog: [docs/BACKLOG.md](BACKLOG.md), after 1.0.0.

## 3. Owner decisions on record

All decisions are in `docs/HISTORY.md`. The ones that bind the steps above:

- 21 Nov 2026: soak in the VM, long fuzz in CI, private vulnerability reports, `1.0.0-rc.1` as a pre-release, no paid audit, S-17 (Cloudflare Access) out of scope for 1.0.
- 28 Nov 2026: `v1.0.0-rc.1` is tagged on the tip of `main` at tag time, so it has the SE-03 fix, provided that is the only program change since the soaked `03f57bb` (`docs/HISTORY.md`).
- 28 Nov 2026: rc.1 takes no other fix; SE-02, SE-04, SE-06, SE-08, SE-09, SE-13, SE-15, UPD-1 and the Low findings are fixed after the tag, before 1.0.0. The seven Medium findings and UPD-1 are known issues in the rc.1 notes.

## 4. How to work here

- **Standing go-ahead (owner, 20 Nov 2026):** merge on green, change repository settings and run workflows without asking. Hand back credentials, administrator steps on the owner's PC, releases and other irreversible or serious matters.
- **Ask before any administrator step on the owner's PC**, and never install the services there. Use CI runners or the VM.
- **Before every commit:** `gitleaks dir --redact . >/dev/null 2>&1 && git commit …` (chained with `&&`, never piped). CI scans the full history. Use `set -o pipefail` with pipes.
- **No AI attribution** in commits, pull requests or release notes. Nothing paid.
- `main` requires 8 checks and auto-merge is on, so `gh pr merge --auto --merge` waits for green CI. Before pushing to an open pull request, check it is not already merged.
- **How the old account worked:** one orchestrator session started fresh sessions with narrow briefs, at most 4 at once, and checked usage between batches. Each session's model fit its task: Haiku for mechanical or read-only work, Sonnet for well-scoped changes with tests, Opus for security, design, fuzz triage and release decisions. Keep each context small.
- **VM notes:** VirtualBox normally runs on Hyper-V on this PC: snapshot with the VM powered off; a restart in the VM can hang on a black screen, and a reset recovers it.
- The Workflow tool was not available; the fp-check skill's stop hook looped after use.
- Release prerequisites exist: update-signing key `229bc25eefe83c4a` (two offline backups with the owner), the `release` environment and its secret, the tag ruleset.
