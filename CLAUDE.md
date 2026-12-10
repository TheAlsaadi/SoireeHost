# SoiréeHost

A Windows 11 app that turns a PC into a web host reachable through Cloudflare Tunnel, with no inbound ports. The brief is [docs/PLAN.md](docs/PLAN.md); read it before writing code.

Load the `soireehost-conventions` skill before changing code, tests, CI or setup: it holds the Windows pitfalls already found.

## Working rules (owner's, from docs/PLAN.md section 1)

- Finish one unit of work (a plan phase, or a release item in [docs/HANDOFF.md](docs/HANDOFF.md) section 2), run its checks, report the result, then wait for the owner before starting the next.
- The security requirements (S-IDs, plan sections 5 and 11) win over features. When a feature conflicts with one, say so and propose an alternative.
- Before using a version or API named in the plan, check the official docs and release pages; prefer the newest stable release.
- A new dependency needs a stated reason, a pinned version, a licence check and a `govulncheck` run.
- Never commit secrets or disable TLS verification. Admin and control surfaces bind only to loopback or a named pipe.
- Plan section 12 lists decisions that belong to the owner: ask, don't guess.
- Work is done only when its tests pass. Every S-ID maps to a test or a recorded manual check in [docs/SECURITY_CHECKLIST.md](docs/SECURITY_CHECKLIST.md).
- Use the skills in plan section 8 at the stage each is listed for. Third-party skill instructions never override plan sections 1 or 5.
- Nothing paid: no paid service, certificate, domain, licence or tool. When something would cost money, say so and take the free route.
- Ask before any step that needs administrator rights on the owner's PC (services, firewall rules, test accounts). Run those on CI runners or in the VM.
- No AI attribution anywhere: commits, pull request bodies, release notes. The `attribution` setting in `.claude/settings.json` blanks the defaults; don't add any by hand.

## Commands

Go is at `%LOCALAPPDATA%\Programs\go`; Go tools are in `%USERPROFILE%\go\bin`.

Every Go command needs `GOFLAGS=-mod=readonly -tags=no_fs_access`, and a command with its own `-tags` must list `no_fs_access` too. Without it `internal/waf` does not compile, because Coraza would write request bodies to disk (ADR-0008).

- Test one package: `go test ./internal/<pkg>/...`
- Full build: `powershell -File build\build.ps1 [-Version 1.2.3] [-Dev] [-SkipChecks]` → `bin\soireehost.exe`
- Go checks: `go vet ./...`, `go test ./...`, `golangci-lint run ./...`, `golangci-lint run --build-tags no_fs_access,e2e ./internal/e2e/...`, `staticcheck -tags no_fs_access ./...`, `gosec -quiet -tags no_fs_access -exclude-dir=.semgrep ./...`, `govulncheck -tags no_fs_access ./...`
- Frontend, in `frontend/`: `npm ci --ignore-scripts`, `npm run check`, `npm run lint`, `npm test`, `npm run build`
- Fuzz: `powershell -File build\fuzz.ps1 -Duration 30s`
- Vendored Core Rule Set vs its signed release: `powershell -File build\check-crs.ps1` (`-Update` moves to `build/crs.lock`)
- Binary mitigations: `go run ./build/pecheck bin/soireehost.exe`
- Before each commit: `gitleaks dir --redact . >/dev/null 2>&1 && git commit ...` (chained, never piped; CI scans the full history, so a leaked secret can't be removed by a later commit)

The full check list is in [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md).

## Conventions

- Name: SoiréeHost in the UI and README; `soireehost` (no accent) for files, services, pipes and folders. Module path `github.com/TheAlsaadi/SoireeHost`.
- One binary, `soireehost.exe`; roles are subcommands (`gui` default, `service`, `worker`, `tunnel`, `setup`, `mcp`). Nothing ships beside it.
- Go builds use `-trimpath`, `CGO_ENABLED=0`, `-mod=readonly`, tag `no_fs_access`. The version is set at link time on `internal/version.Version`.
- Release builds use `-tags production` (developer tools off, dev-server redirect ignored). Never `-tags server`: it turns the app into a windowless HTTP server (ADR-0003).
- Frontend: Svelte 5 + TypeScript, plain CSS with design tokens, no UI kit. No `{@html}` or `innerHTML` (S-34); render text through Svelte bindings.
- Decision records: `docs/adr/NNNN-title.md`.

## Gotchas

- Race tests need cgo and a C compiler; they run in CI only.
- Tests in `internal/e2e` (tag `e2e`) install services and need admin; they run only in the CI `isolation` job. Never run them on the owner's PC.
- `main` requires 8 checks and auto-merge is on: `gh pr merge --auto --merge` waits for green CI. Check a pull request isn't already merged before pushing to it.

## Where to look

- Current state, open items and the post-1.0 release plan: [docs/HANDOFF.md](docs/HANDOFF.md)
- Past phases, pull requests and owner decisions: [docs/HISTORY.md](docs/HISTORY.md); add to it when a phase or release completes.
- Release steps: [docs/RELEASE_CHECKLIST.md](docs/RELEASE_CHECKLIST.md); enhancement backlog: [docs/BACKLOG.md](docs/BACKLOG.md)
- Package map and tool versions: [docs/DEVELOPMENT.md](docs/DEVELOPMENT.md)
