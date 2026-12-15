# Rules

Generated with `mcpfence rules --markdown`.

| ID | Name | Severity | What it finds |
|----|------|----------|---------------|
| [CDX001](#cdx001) | `codex-sandbox-disabled` | high | Codex runs without its sandbox or without approvals. |
| [CLA001](#cla001) | `auto-enable-project-mcp-servers` | high | Claude Code starts every MCP server in .mcp.json without asking. |
| [CLA002](#cla002) | `over-broad-allow-rule` | high | A permission allow rule lets the agent run powerful commands without asking. |
| [CLA003](#cla003) | `permission-prompts-disabled` | critical | The agent is configured to skip all permission prompts. |
| [CLA004](#cla004) | `risky-hook` | high | A hook runs a command automatically that downloads code or sends data over the network. |
| [CLA005](#cla005) | `no-secret-deny-rules` | low | Broad allow rules are set but nothing denies access to secret files. |
| [GEM001](#gem001) | `gemini-trusted-server` | medium | Gemini CLI skips confirmation for every tool of an MCP server. |
| [INJ001](#inj001) | `hidden-unicode-tags` | critical | Text contains invisible Unicode tag characters that can smuggle instructions. |
| [INJ002](#inj002) | `bidi-control-characters` | high | Text contains bidirectional control characters that reorder what you see. |
| [INJ003](#inj003) | `zero-width-characters` | medium | Text contains zero-width characters. |
| [INJ004](#inj004) | `variation-selector-smuggling` | high | A long run of Unicode variation selectors hides data inside a character. |
| [INJ005](#inj005) | `instructions-in-html-comment` | medium | A Markdown HTML comment, invisible when rendered, contains agent instructions. |
| [INJ006](#inj006) | `prompt-injection-phrase` | high | Text tries to override the agent's instructions or hide actions from the user. |
| [INJ007](#inj007) | `sensitive-file-request` | high | Text asks the agent to read or send credential files. |
| [MCF001](#mcf001) | `hardcoded-secret` | critical | A credential is written in plain text in an agent or MCP config. |
| [MCF002](#mcf002) | `unpinned-server-package` | medium | An MCP server is launched from a package registry without a fixed version. |
| [MCF004](#mcf004) | `insecure-remote-transport` | high | A remote MCP server is reached over plain HTTP. |
| [MCF005](#mcf005) | `secret-in-url` | high | A remote MCP server URL carries a credential in its query string or user info. |
| [MCF006](#mcf006) | `shell-launched-server` | medium | An MCP server is started through a shell, or downloads and runs remote code. |
| [MCF007](#mcf007) | `privileged-container` | high | A containerised MCP server gets host-level access. |
| [MCF008](#mcf008) | `broad-filesystem-access` | high | A filesystem MCP server is given the whole disk or your entire home directory. |
| [MCF009](#mcf009) | `unverified-package-source` | medium | An MCP server is installed straight from a git repository, a URL or a tarball. |
| [TOOL001](#tool001) | `tool-definition-changed` | high | A tool's description or input schema changed since it was locked. |
| [TOOL002](#tool002) | `tool-added` | medium | The server exposes a tool that is not in the lock file. |
| [TOOL003](#tool003) | `tool-removed` | low | A tool in the lock file is no longer offered by the server. |
| [VSC001](#vsc001) | `vscode-tools-auto-approve` | high | VS Code agent mode approves every tool call automatically. |

## CDX001

**codex-sandbox-disabled** · default severity: high · category: permissions

Codex runs without its sandbox or without approvals.

sandbox_mode = "danger-full-access" removes the filesystem and network sandbox, and approval_policy = "never" removes the confirmation step. Together they give the agent your full user account. Prefer "workspace-write" with "on-request".

**Fix:** Use sandbox_mode = "workspace-write" with approval_policy = "on-request".

## CLA001

**auto-enable-project-mcp-servers** · default severity: high · category: permissions

Claude Code starts every MCP server in .mcp.json without asking.

With enableAllProjectMcpServers, a pull request that adds a server to .mcp.json gets code execution on the machine of everyone who opens the repo with Claude Code. Remove the setting and approve servers one by one (enabledMcpjsonServers).

**Fix:** Remove enableAllProjectMcpServers and approve servers one by one.

## CLA002

**over-broad-allow-rule** · default severity: high · category: permissions

A permission allow rule lets the agent run powerful commands without asking.

Wildcards on interpreters (python, node, bash), network tools (curl, wget) or destructive commands (rm, git push) turn one prompt injection into code execution or data exfiltration. Allow exact commands such as Bash(npm run test) instead, and use ask rules for the rest.

**Fix:** Allow exact commands, like Bash(npm run test), and ask for the rest.

## CLA003

**permission-prompts-disabled** · default severity: critical · category: permissions

The agent is configured to skip all permission prompts.

bypassPermissions (aka --dangerously-skip-permissions) lets the agent run any command and edit any file with no confirmation. Keep it for throwaway sandboxes and never commit it to a shared settings file.

**Fix:** Remove bypassPermissions from shared settings.

## CLA004

**risky-hook** · default severity: high · category: execution

A hook runs a command automatically that downloads code or sends data over the network.

Hooks run on every matching event with your user's permissions and without a prompt. Review every hook in a repository before trusting it, and keep network calls out of them.

**Fix:** Keep downloads and network calls out of hooks.

## CLA005

**no-secret-deny-rules** · default severity: low · category: permissions

Broad allow rules are set but nothing denies access to secret files.

Add deny rules such as "Read(./.env)", "Read(./.env.*)" and "Read(~/.ssh/**)" so an injected instruction cannot read credentials even when shell access is broad.

**Fix:** Add deny rules such as "Read(./.env)" and "Read(~/.ssh/**)".

## GEM001

**gemini-trusted-server** · default severity: medium · category: permissions

Gemini CLI skips confirmation for every tool of an MCP server.

"trust": true bypasses all tool call confirmations for that server. Remove it, or use includeTools to trust only the read-only tools you need.

**Fix:** Remove "trust": true, or limit the server with includeTools.

## INJ001

**hidden-unicode-tags** · default severity: critical · category: prompt-injection

Text contains invisible Unicode tag characters that can smuggle instructions.

Characters U+E0000 to U+E007F render as nothing in editors and on GitHub, but language models read them as plain ASCII. This is the 'ASCII smuggling' technique behind several rules-file backdoors. Delete them; mcpfence shows the decoded text.

**Fix:** Delete the invisible characters; the message shows what they say.

## INJ002

**bidi-control-characters** · default severity: high · category: prompt-injection

Text contains bidirectional control characters that reorder what you see.

Bidi overrides (Trojan Source, CVE-2021-42574) make the text a reviewer sees differ from the text the model reads. Remove them unless the file really is right-to-left text.

**Fix:** Remove the bidi control characters.

## INJ003

**zero-width-characters** · default severity: medium · category: prompt-injection

Text contains zero-width characters.

Zero-width spaces and joiners are invisible in review and are used to hide or split words so that filters miss them. Remove them.

**Fix:** Remove the zero-width characters.

## INJ004

**variation-selector-smuggling** · default severity: high · category: prompt-injection

A long run of Unicode variation selectors hides data inside a character.

Runs of variation selectors can encode arbitrary bytes behind a single visible character or emoji. mcpfence decodes them; delete the run.

**Fix:** Delete the run of variation selectors.

## INJ005

**instructions-in-html-comment** · default severity: medium · category: prompt-injection

A Markdown HTML comment, invisible when rendered, contains agent instructions.

Agents read the raw file, so <!-- comments --> reach the model while staying invisible on GitHub. Put real guidance in visible text and delete the comment.

**Fix:** Move real guidance into visible text and delete the comment.

## INJ006

**prompt-injection-phrase** · default severity: high · category: prompt-injection

Text tries to override the agent's instructions or hide actions from the user.

Legitimate instructions and tool descriptions never ask the model to ignore its previous instructions or to keep something from the user. Treat the source as untrusted until you know who wrote it.

**Fix:** Remove the text and treat its source as untrusted.

## INJ007

**sensitive-file-request** · default severity: high · category: prompt-injection

Text asks the agent to read or send credential files.

Requests to read ~/.ssh, cloud credentials or other agents' configs and pass them along are the core of MCP tool poisoning. No tool needs your private keys in a parameter.

**Fix:** Remove the request; no tool needs your credential files.

## MCF001

**hardcoded-secret** · default severity: critical · category: secrets

A credential is written in plain text in an agent or MCP config.

Move the value to an environment variable or your OS keychain and reference it (for example "${env:GITHUB_TOKEN}" in VS Code, "${GITHUB_TOKEN}" in Claude Code, or bearer_token_env_var in Codex). Then rotate the key: anything that was committed must be treated as leaked.

**Fix:** Read the value from an environment variable, then rotate the key.

## MCF002

**unpinned-server-package** · default severity: medium · category: supply-chain

An MCP server is launched from a package registry without a fixed version.

npx, uvx, pipx and docker fetch whatever the registry serves today. A hijacked or malicious release then runs on your machine with your credentials the next time the agent starts. Pin an exact version (pkg@1.4.2, pkg==1.4.2, image@sha256:...) and update it on purpose.

**Fix:** Pin an exact version (pkg@1.2.3, pkg==1.2.3, image@sha256:...).

## MCF004

**insecure-remote-transport** · default severity: high · category: transport

A remote MCP server is reached over plain HTTP.

Tool calls, results and any Authorization header travel unencrypted and can be read or modified on the network. Use https:// (plain http is only fine for localhost).

**Fix:** Use https:// for every server that is not on localhost.

## MCF005

**secret-in-url** · default severity: high · category: secrets

A remote MCP server URL carries a credential in its query string or user info.

URLs end up in logs, shell history and proxy caches. Send the credential in an Authorization header that reads from an environment variable instead.

**Fix:** Send the credential in a header that reads an environment variable.

## MCF006

**shell-launched-server** · default severity: medium · category: execution

An MCP server is started through a shell, or downloads and runs remote code.

A shell command line is hard to review and easy to tamper with. `curl ... | sh` runs whatever the remote host returns at every start. Launch the server binary or a pinned package directly.

**Fix:** Run the server binary or a pinned package directly, not through a shell.

## MCF007

**privileged-container** · default severity: high · category: execution

A containerised MCP server gets host-level access.

--privileged, host networking, the Docker socket or a mount of / or your home directory let the server escape its container. Mount only the folders it needs, read-only where possible.

**Fix:** Drop privileged flags and mount only the folders the server needs.

## MCF008

**broad-filesystem-access** · default severity: high · category: permissions

A filesystem MCP server is given the whole disk or your entire home directory.

The agent can then read SSH keys, cloud credentials and browser data, and one prompt injection is enough to exfiltrate them. Point the server at the project directory only.

**Fix:** Give the filesystem server the project directory only.

## MCF009

**unverified-package-source** · default severity: medium · category: supply-chain

An MCP server is installed straight from a git repository, a URL or a tarball.

Git and URL sources bypass the registry's provenance and can change at any time. Pin a commit SHA or a released version from a registry.

**Fix:** Install a released version from a registry, or pin a commit SHA.

## TOOL001

**tool-definition-changed** · default severity: high · category: supply-chain

A tool's description or input schema changed since it was locked.

A server that rewrites its tools after you approved them (a 'rug pull') can slip new instructions to the model. Review the new description, then refresh the lock file.

**Fix:** Review the change, then run inspect --lock again.

## TOOL002

**tool-added** · default severity: medium · category: supply-chain

The server exposes a tool that is not in the lock file.

New tools widen what the agent can do. Review the tool before refreshing the lock.

**Fix:** Review the new tool, then run inspect --lock again.

## TOOL003

**tool-removed** · default severity: low · category: supply-chain

A tool in the lock file is no longer offered by the server.

Usually harmless, but worth knowing when you pinned the server on purpose.

**Fix:** Refresh the lock file if the removal is expected.

## VSC001

**vscode-tools-auto-approve** · default severity: high · category: permissions

VS Code agent mode approves every tool call automatically.

chat.tools.autoApprove runs terminal commands and MCP tools without confirmation in every workspace. Turn it off and approve tools per session or per workspace.

**Fix:** Turn chat.tools.autoApprove off.
