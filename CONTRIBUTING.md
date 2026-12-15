# Contributing to mcpfence

Thanks for helping. False-positive reports are as valuable as new rules: a linter people mute
protects nobody.

## Setup

```bash
git clone https://github.com/victorbarrera1/mcpfence
cd mcpfence
uv venv && uv pip install -e . pytest ruff   # or: python -m venv .venv && pip install -e . pytest ruff
pytest -q
ruff check . && ruff format --check .
```

mcpfence has no runtime dependencies. Please keep it that way.

## Branches

The project uses git flow:

- `main` holds released versions, each tagged `vX.Y.Z`.
- `develop` collects finished work for the next release.
- Work happens on `feature/<topic>` or `fix/<topic>` branches from `develop`, merged back
  with `git merge --no-ff` through a pull request.
- Releases go through `release/X.Y.Z`; urgent fixes to a release through `hotfix/X.Y.Z`.

Open pull requests against `develop`.

## Commits

Small commits, one topic each, in the form `type(scope): description`, with types `feat`,
`fix`, `docs`, `test`, `refactor`, `chore`, `ci` and `style`. The history so far is written in
Spanish; English is just as welcome.

## Adding a rule

1. Register it with `rule(...)` in the right module under `src/mcpfence/checks/`, with a
   short `fix` line. Ids are stable once released.
2. Add tests for the bad case and for at least one look-alike that must not fire.
3. Run `mcpfence rules --markdown > docs/rules.md`.
4. If it applies, add a case to `examples/vulnerable-project` and keep
   `examples/safe-project` clean.

A rule should point at something a reviewer would actually change. Every rule must work from
the files alone: no network access and no running the code it reads.

## Fake secrets in tests

Build fake credentials at runtime (see `tests/helpers.py`) so secret scanners and GitHub push
protection never see a realistic token in the repository.
