# Security policy

## Supported versions

Security fixes go into the latest release.

## Reporting a vulnerability

Please do not open a public issue. Use GitHub's
[private vulnerability reporting](https://github.com/victorbarrera1/mcpfence/security/advisories/new)
for this repository, with the mcpfence version, the input file (or a minimal version of it)
and what happened.

You can expect a first answer within a week. Once a fix is released, the advisory is
published with credit, unless you prefer otherwise.

## Scope

In scope: anything that makes mcpfence run code, open a network connection or write outside
`-o` during `scan`; crashes or hangs on crafted input; secrets printed without redaction.

A missed detection (a risky config that mcpfence does not flag) is welcome as a normal issue,
using the false negative template, unless the example itself is sensitive.

`mcpfence inspect` runs the server you name, by design. Problems caused by that server are out
of scope.
