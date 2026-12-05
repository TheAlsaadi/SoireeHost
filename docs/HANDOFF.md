# Hand-over

Status for fresh sessions after the first release, 5 Dec 2026 (the soak, rc.1 and 1.0.0 are over; their record is in `docs/HISTORY.md`). Read this after `CLAUDE.md`, then load the `soireehost-conventions` skill before changing code. Keep it short and current; delete it when it stops earning its place.

## 1. Current state (5 Dec 2026)

- Phases 0 to 7 are done and **`v1.0.0` is released** (5 Dec 2026): https://github.com/TheAlsaadi/SoireeHost/releases/tag/v1.0.0. Tag on `ed3c5c4`, release run 47524432375. `releases/latest` names 1.0.0.
- **Open for 1.0.1:**
  - the in-app update check, 1.0.0 to 1.0.1 (**S-64**, Partial until then; `docs/RELEASE_CHECKLIST.md`, "After publishing", on a PC or VM running 1.0.0: Check now finds it, Install update raises one prompt, the panel reopens, settings kept);
  - the post-Stage-3 review ([docs/reviews/2026-12-05-post-stage3-review.md](reviews/2026-12-05-post-stage3-review.md)): its five Low findings, PR3-1 to PR3-5, are fixed in pull request 81 (merged 5 Dec 2026, `0833f60`), which also holds the final `docs/release-notes/v1.0.1.md` and the 1.0.1 release checklist. ADR-0006's downgrade amendment (PR3-3) was accepted by the owner on 5 Dec 2026. **Next:** the owner tags `v1.0.1` on the `main` commit that records that acceptance, once its CI is green (`docs/RELEASE_CHECKLIST.md`);
  - EN-34 and EN-35 (`docs/BACKLOG.md`), found when rc.1 was upgraded on the owner's PC; and the rest of the backlog;
  - the quick share time in the VM was 7m22s on battery (38 s in CI); look again on a plugged-in PC if the VM allows (VirtualBox stalls with Memory integrity on).
- **Held, now allowed after 1.0.0** (section 2): drafts [56](https://github.com/TheAlsaadi/SoireeHost/pull/56) (Doctor) and [58](https://github.com/TheAlsaadi/SoireeHost/pull/58) (MCP server, stacked on 56).
- The VM "SoireeHost-check" is restored to its "clean" snapshot and powered off. Evidence of the VM checks is on the owner's PC under `C:\Users\moham\SoireeHost-review-artifacts` (`rc1-vm`, `v1-vm`).

## 2. After 1.0.0

ADR-0011 to ADR-0017 (`docs/adr/`) are all **Accepted** (owner, 28 Nov 2026), as designs. Build them in this order (`docs/PLAN.md`, Phase 7, "After 1.0"); each ships as an ordinary signed update:

| Order | Item | ADR | State |
| --- | --- | --- | --- |
| 1 | Doctor | 0012 | Built, in draft pull request 56 |
| 2 | MCP server | 0011 | Built, in draft pull request 58 |
| 3 | Tailscale Funnel | 0013 | **The next build**; see the upstream issue below |
| 4 | Notifications | 0014 | Design; toast spike passed 29 Nov 2026 (`build/spikes/toast/`); amendment to section 6 (shortcut and in-process click handler) accepted by the owner |
| 5 | Password-protected sites | 0015 | Design |
| 6 | Scheduled backups | 0016 | Design |
| 7 | App runner | 0017 | Design |

- **Doctor (56):** `code-review` at `high` and a security review done, CI green, and the screen approved by the owner on 29 Nov 2026 (the pull request's text, written before the approval, still lists it as awaiting). Left, from its description: installed-system tests (tag `e2e`) with the no-outbound capture, and the owner's VM check.
- **MCP server (58):** all seven slices built (stdio role, fourth pipe with allow-list, summary-only read tools, audited reduce tools, approval requests in the panel, the off-by-default switch, docs), `differential-review` done, CI green including isolation (run 46225014815). Left, from its description: the VM check that setup turns MCP off, and a test with a real AI app against an installed copy.
- **Merge order:** 56, then 58. `v1.0.0` is released, so they may go in once each is based on `main`, up to date and green. Do not merge them before the 1.0.1 fixes unless the owner says so.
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
