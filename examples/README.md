# Examples

- `vulnerable-project/` collects the mistakes mcpfence looks for: unpinned servers, a key in
  plain text, a filesystem server on `/`, a privileged container, `curl | sh`, bypassed
  permissions, a download-and-run hook, Codex with no sandbox, and an `AGENTS.md` with hidden
  Unicode instructions. Every secret in it is fake.
- `safe-project/` does the same work the safe way and scans clean.

```bash
mcpfence examples/vulnerable-project
mcpfence examples/safe-project
```
