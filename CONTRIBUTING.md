# Contributing to EvoRegistry

Thank you for your interest in contributing to **EvoRegistry**!

## Core Principle: Zero External Dependencies (MIT-Only Redline)

EvoRegistry is released under the [MIT License](./LICENSE) and strictly enforces a **zero-third-party-dependency** standard-library design (`go.mod` contains only `module` and `go 1.24.0`).

- Do **not** add non-MIT dependencies.
- Before proposing any external module, open an issue explaining why a pure Go standard-library implementation is impractical.
- GitHub Actions workflows must pin third-party actions to full commit SHAs.

## Development Workflow

```bash
# 1. Static checks (Windows, Linux, macOS)
go vet ./...

# 2. Full test suite with race detector (Windows: add -p 2)
go test -race -count=1 ./...

# 3. Native Go fuzzing targets (10s each)
make fuzz

# 4. Rebuild static binary
make build

# 5. Rebuild documentation portal locally (optional)
go run ./scripts/build_pages.go -out _site
```

## Pull Request Checklist

- [ ] Changes keep `go.mod` free of unauthorized third-party dependencies.
- [ ] Unit tests cover happy paths, boundary conditions, and failure/fail-closed paths (repo target: `>= 80%` statement coverage).
- [ ] `go vet ./...` and `go test -race -count=1 ./...` pass cleanly.
- [ ] Relevant documentation in `docs/manual/{en,zh-CN}/` and `README*.md` is updated when CLI flags, API routes, or config keys change.
- [ ] Commit messages follow Conventional Commits (`feat:`, `fix:`, `docs:`, `chore:`, `test:`).
