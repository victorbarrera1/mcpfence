## What changes

Before:

After:

## Checklist

- [ ] Branch from `develop`, pull request against `develop`
- [ ] Tests for the new behavior, including a case that must not fire
- [ ] `pytest -q` and `ruff check .` pass
- [ ] `docs/rules.md` regenerated if rules changed
- [ ] `CHANGELOG.md` updated under "Unreleased"
- [ ] No real secrets in tests or examples
